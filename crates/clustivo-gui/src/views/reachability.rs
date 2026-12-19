//! Static NetworkPolicy Reachability Matrix (`:net`, Track F upgradeable module).

use clustivo_i18n::tr;
use clustivo_types::ReachabilityVerdict;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, empty_state, status_pill, view_header};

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
            dispatch(s, tx, GuiAction::RefreshReachability);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.reachability"),
            "Agentless static evaluation of NetworkPolicy & CiliumNetworkPolicy rules",
            Some(refresh_btn),
            theme,
        ));

    let Some(matrix) = gui
        .active_cluster_state()
        .and_then(|c| c.reachability.as_ref())
    else {
        return content.child(empty_state(
            "Reachability Matrix Not Evaluated",
            "Click Refresh or press `:net` to compute source -> destination workload verdicts.",
            theme,
        ));
    };

    for cell in &matrix.cells {
        let src = matrix
            .workloads
            .get(cell.src_idx)
            .map_or("?", String::as_str);
        let dst = matrix
            .workloads
            .get(cell.dst_idx)
            .map_or("?", String::as_str);
        let (label, colors) = match cell.verdict {
            ReachabilityVerdict::Allow => ("ALLOW", theme.k8s.running),
            ReachabilityVerdict::Partial => ("PARTIAL", theme.k8s.pending),
            ReachabilityVerdict::Deny => ("DENY", theme.k8s.failed),
        };
        content = content.child(
            card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{src}  ->  {dst}"))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(label, colors, theme)),
            ),
        );
    }

    col()
        .key("reachability-view")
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

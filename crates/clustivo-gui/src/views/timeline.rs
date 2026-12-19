//! Reconstructed Change & Event Timeline view (`:timeline`, Track F upgradeable module).

use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, format_record_age, status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new("Refresh")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshActiveView);
        })
        .build(k);

    let entries = gui
        .active_cluster_state()
        .map_or(&[][..], |c| c.timeline_entries.as_slice());

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(10.0)
        .child(view_header(
            "Change & Event Timeline",
            "Chronological correlation of rollouts, Helm revisions, config edits & K8s events",
            Some(refresh_btn),
            theme,
        ));

    if entries.is_empty() {
        return content.child(empty_state(
            "No Timeline Events Yet",
            "Events and rollout revisions appear here as cluster watches stream updates.",
            theme,
        ));
    }

    for entry in entries {
        let colors = theme.status_colors(&entry.summary, entry.health);
        content = content.child(
            card_shell(theme)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(status_pill(&format!("{:?}", entry.kind), colors, theme))
                        .child(
                            text(entry.target_name.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(spacer())
                        .child(chip_pill(
                            &format_record_age(ctx.lang, entry.timestamp_epoch_ms, ctx.now_ms),
                            theme,
                        )),
                )
                .child(
                    text(entry.summary.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    col()
        .key("timeline-view")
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

//! Opt-In "Ask First" AI Agent Panel & Local Read-Only MCP status route hook (`F-15.2`, `F-15.3`).
//! Initial functional panel provided by Track R1-E1; expanded with diff approval gates in Track R1-E2.

use clustivo_i18n::tr;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let trailing = status_pill(tr(lang, "ai.ask_first_badge"), theme.k8s.pending, theme);
    let header = view_header(
        tr(lang, "ai.title"),
        tr(lang, "ai.disabled_notice"),
        Some(trailing),
        theme,
    );

    let prompt_input = TextInput::new(&gui.widgets.ai_prompt_edit)
        .placeholder(tr(lang, "ai.prompt_placeholder"))
        .label("AI Prompt")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.ai_prompt_edit)
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            let p = s.gui().widgets.ai_prompt_edit.text.clone();
            dispatch(s, tx, GuiAction::SendAiPrompt(p));
        })
        .build(k)
        .grow(1.0)
        .min_w(180.0);

    let prompt_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .child(prompt_input)
        .child(
            Button::new(tr(lang, "ai.send"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let p = s.gui().widgets.ai_prompt_edit.text.clone();
                    dispatch(s, tx, GuiAction::SendAiPrompt(p));
                })
                .build(k),
        );

    let transcript = if gui.ai_messages.is_empty() {
        empty_state(
            "Ask First Troubleshooting",
            "Secrets are redacted automatically. Every proposed mutation requires explicit human Approve/Deny.",
            theme,
        )
    } else {
        let mut msgs = col().w_full().min_w(0.0).gap(8.0);
        for (role, body) in &gui.ai_messages {
            msgs = msgs.child(
                card_shell(theme).child(chip_pill(role, theme)).child(
                    text(body.clone())
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
            );
        }
        msgs
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(prompt_bar)
        .child(transcript);

    col()
        .key("ai-panel-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec { stick_bottom: true })
        .child(body)
        .scroll_bar(k)
}

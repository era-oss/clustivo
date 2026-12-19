//! Opt-In "Ask First" AI Agent Panel (`F-15.2`):
//! - Auto-discovered ACP CLI agents + BYOK / Ollama selector (`ListAiAgents`).
//! - Secret-redacted context badge + collapsible tool call notices.
//! - Explicit Pending Action Diff Preview with `Approve` / `Deny` SafetyGuard gate!

use clustivo_i18n::tr;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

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

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(status_pill("Secrets Redacted", theme.k8s.running, theme))
        .child(status_pill(
            tr(lang, "ai.ask_first_badge"),
            theme.k8s.pending,
            theme,
        ));

    let header = view_header(
        tr(lang, "ai.title"),
        tr(lang, "ai.disabled_notice"),
        Some(trailing),
        theme,
    );

    let mut agent_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new("Discover Agents")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ListAiAgents);
                })
                .build(k),
        );
    for ag in &gui.ai_agents {
        let selected = gui.ai_selected_agent_id.as_deref() == Some(ag.id.as_str());
        let id_pick = ag.id.clone();
        agent_bar = agent_bar.child(
            Button::new(format!(
                "{}{}",
                ag.name,
                if ag.available { "" } else { " (missing)" }
            ))
            .variant(if selected {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SelectAiAgent(id_pick.clone()));
            })
            .build(k),
        );
    }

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
        .flex_wrap()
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

    let mut proposals_col = col().w_full().min_w(0.0).gap(10.0);
    for prop in &gui.ai_pending_proposals {
        let approve_id = prop.proposal_id.clone();
        let deny_id = prop.proposal_id.clone();
        proposals_col = proposals_col.child(
            card_shell(theme)
                .key(format!("ai-proposal-{}", prop.proposal_id))
                .border(1.5, theme.k8s.pending.border)
                .gap(8.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .center_y()
                        .child(status_pill("APPROVAL REQUIRED", theme.k8s.pending, theme))
                        .child(chip_pill(&prop.risk_tier, theme))
                        .child(
                            text(prop.title.clone())
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .grow(1.0)
                                .min_w(120.0),
                        ),
                )
                .child(
                    text(prop.description.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(200.0)
                                .gap(4.0)
                                .child(
                                    row()
                                        .w_full()
                                        .min_w(0.0)
                                        .child(chip_pill("Before (redacted)", theme)),
                                )
                                .child(
                                    CodeView::new(&prop.redacted_diff_before)
                                        .language("yaml")
                                        .line_numbers(true)
                                        .build(k),
                                ),
                        )
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(200.0)
                                .gap(4.0)
                                .child(
                                    row()
                                        .w_full()
                                        .min_w(0.0)
                                        .child(chip_pill("After (proposed)", theme)),
                                )
                                .child(
                                    CodeView::new(&prop.redacted_diff_after)
                                        .language("yaml")
                                        .line_numbers(true)
                                        .build(k),
                                ),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(chip_pill(&prop.command_preview, theme))
                        .child(spacer())
                        .child(
                            Button::new("Deny")
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DenyAiAction(deny_id.clone()));
                                })
                                .build(k)
                                .key("ai-deny-btn"),
                        )
                        .child(
                            Button::new("Approve & Execute")
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ApproveAiAction(approve_id.clone()));
                                })
                                .build(k)
                                .key("ai-approve-btn"),
                        ),
                ),
        );
    }

    let mut tools_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for (tool, summary) in &gui.ai_tool_notices {
        tools_row = tools_row.child(chip_pill(&format!("{tool}: {summary}"), theme));
    }

    let transcript = if gui.ai_messages.is_empty() && gui.ai_pending_proposals.is_empty() {
        empty_state(
            "Ask First Troubleshooting",
            "Secrets are redacted automatically. Every proposed mutation requires explicit human Approve/Deny.",
            theme,
        )
    } else {
        let mut msgs = col().w_full().min_w(0.0).gap(8.0);
        for (role, body) in &gui.ai_messages {
            msgs = msgs.child(
                card_shell(theme)
                    .child(row().w_full().min_w(0.0).child(chip_pill(role, theme)))
                    .child(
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
        .child(agent_bar)
        .child(h_divider(k.c.border_weak))
        .child(prompt_bar)
        .child(tools_row)
        .child(proposals_col)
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

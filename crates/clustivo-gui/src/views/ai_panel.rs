//! Opt-In "Ask First" AI Agent Panel (`F-15.2`):
//! - Auto-discovered ACP CLI agents + BYOK / Ollama selector (`ListAiAgents`).
//! - Secret-redacted context badge + collapsible tool call notices.
//! - Explicit Pending Action Diff Preview with `Approve` / `Deny` SafetyGuard gate!

use clustivo_i18n::tr;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, SettingsSubTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let ai_enabled = gui.config.ai_config.enabled;
    let is_prod = gui.is_production(gui.active_cluster.as_ref());
    let is_ro = gui.is_read_only(gui.active_cluster.as_ref());
    let active_cluster_label = gui
        .active_cluster
        .as_ref()
        .map(|cid| gui.cluster_display_name(cid))
        .unwrap_or_else(|| "production".to_owned());

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(status_pill(
            if ai_enabled {
                "AI Enabled"
            } else {
                "AI Disabled (Opt-In)"
            },
            if ai_enabled {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill("Secrets Redacted", theme.k8s.running, theme))
        .child(status_pill(
            tr(lang, "ai.ask_first_badge"),
            theme.k8s.pending,
            theme,
        ))
        .child(
            Button::new(tr(lang, "nav.settings"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSettingsSubTab(SettingsSubTab::Ecosystem),
                    );
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                })
                .build(k)
                .key("ai-open-settings-btn"),
        );

    let header = view_header(
        tr(lang, "ai.title"),
        if ai_enabled {
            "Opt-in troubleshooting with automatic secret redaction and explicit human Approve/Deny."
        } else {
            tr(lang, "ai.disabled_notice")
        },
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
        .shrink()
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
        let prod_confirm_matched = !is_prod
            || gui.widgets.confirm_input_edit.text.trim() == active_cluster_label
            || gui.widgets.confirm_input_edit.text.trim() == prop.proposal_id;
        let approve_disabled = is_ro || !prod_confirm_matched;
        let mut proposal_card = card_shell(theme)
            .key(format!("ai-proposal-{}", prop.proposal_id))
            .border(1.5, theme.k8s.pending.border)
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        tr(lang, "ai.redacted_diff_title"),
                        theme.k8s.pending,
                        theme,
                    ))
                    .child(chip_pill(&prop.risk_tier, theme))
                    .child(
                        text(prop.title.clone())
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .grow(1.0)
                            .min_w(0.0),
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
                    .shrink()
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
            );

        if is_prod {
            proposal_card = proposal_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        tr(lang, "shell.prod_badge"),
                        theme.k8s.prod_lock,
                        theme,
                    ))
                    .child(
                        text(format!(
                            "Type `{active_cluster_label}` to confirm Prod approval:"
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    )
                    .child(
                        TextInput::new(&gui.widgets.confirm_input_edit)
                            .placeholder(active_cluster_label.clone())
                            .label("Production confirmation")
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.confirm_input_edit)
                            .build(k)
                            .w(200.0),
                    ),
            );
        }

        proposal_card = proposal_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&prop.command_preview, theme))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "ai.deny_action"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DenyAiAction(deny_id.clone()));
                        })
                        .build(k)
                        .key(format!("ai-deny-btn-{}", prop.proposal_id)),
                )
                .child(
                    Button::new(tr(lang, "ai.approve_action"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(approve_disabled)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ApproveAiAction(approve_id.clone()));
                        })
                        .build(k)
                        .key(format!("ai-approve-btn-{}", prop.proposal_id)),
                ),
        );
        proposals_col = proposals_col.child(proposal_card);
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
        for (idx, (role, body)) in gui.ai_messages.iter().enumerate() {
            msgs = msgs.child(
                card_shell(theme)
                    .key(format!("ai-msg-{idx}"))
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

    let active_agent_id = gui
        .ai_selected_agent_id
        .clone()
        .or_else(|| gui.ai_agents.first().map(|a| a.id.clone()))
        .unwrap_or_else(|| "default".to_owned());
    let remembered_model = gui
        .ai_agent_models
        .get(&active_agent_id)
        .or(gui.config.ai_config.model.as_ref())
        .cloned()
        .unwrap_or_else(|| "default".to_owned());

    let mut model_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            &format!("Model ({active_agent_id}): {remembered_model}"),
            theme,
        ));
    for preset in [
        "default",
        "claude-sonnet-4",
        "gpt-4o",
        "gemini-2.5-pro",
        "llama3.2",
    ] {
        let is_active = remembered_model == preset;
        let aid = active_agent_id.clone();
        let m = preset.to_owned();
        model_bar = model_bar.child(
            Button::new(preset)
                .variant(if is_active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectAiAgentModel {
                            agent_id: aid.clone(),
                            model: m.clone(),
                        },
                    );
                })
                .build(k),
        );
    }
    let aid_custom = active_agent_id.clone();
    let aid_custom_btn = active_agent_id.clone();
    model_bar = model_bar
        .child(
            TextInput::new(&gui.widgets.ai_model_edit)
                .placeholder("custom model id")
                .label("Custom Model")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.ai_model_edit)
                .on_submit(move |s: &mut S, tx: &mut Tx| {
                    let model = s.gui().widgets.ai_model_edit.text.clone();
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectAiAgentModel {
                            agent_id: aid_custom.clone(),
                            model,
                        },
                    );
                })
                .build(k)
                .w(150.0),
        )
        .child(
            Button::new("Save Model")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let model = s.gui().widgets.ai_model_edit.text.clone();
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectAiAgentModel {
                            agent_id: aid_custom_btn.clone(),
                            model,
                        },
                    );
                })
                .build(k)
                .key("ai-save-model-btn"),
        );

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(agent_bar)
        .child(model_bar)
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

//! Opt-In "Ask First" AI Agent Panel (`F-15.2`):
//! - Auto-discovered ACP CLI agents + BYOK / Ollama selector (`ListAiAgents`).
//! - Secret-redacted context badge + collapsible tool call notices.
//! - Explicit Pending Action Diff Preview with `Approve` / `Deny` SafetyGuard gate!

use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key, tr_key_fmt};
use clustivo_types::AiActionProposal;
use rune::{El, Icon, ScrollSpec, Tx, col, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::components::status::{SafetyPillKind, StatusGlyph, safety_pill, status_pill};
use crate::components::workbench::{empty_state_with_action, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_AI;
use crate::state::{ActiveView, GuiAction, SettingsSubTab, format_utc_hms};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static ICON_SHIELD: Icon = Icon {
    name: "clustivo-ai-shield",
    view: 16.0,
    body: r#"<path d="M8 1.9L13 3.9V7.8C13 10.9 10.9 13.1 8 14.2C5.1 13.1 3 10.9 3 7.8V3.9L8 1.9Z" stroke="currentColor" stroke-width="1.35" fill="none"/><path d="M5.7 8.1L7.3 9.7L10.5 6.3" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Extracts the target Kubernetes resource name from an [`AiActionProposal`] so Production
/// typed-confirmation matches what `SafetyGuard` validates (`BUG-19`).
fn extract_proposal_target_name(prop: &AiActionProposal) -> Option<String> {
    // 1. Prefer explicit `metadata.name:` from the redacted YAML preview.
    for line in prop
        .redacted_diff_before
        .lines()
        .chain(prop.redacted_diff_after.lines())
    {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("name:") {
            let val = rest.trim().trim_matches(['"', '\'']);
            if !val.is_empty() && !val.starts_with('<') {
                return Some(val.to_owned());
            }
        }
    }
    // 2. Fallback to the resource token in `command_preview` (e.g. `kubectl delete pod prod/api-0`).
    for token in prop.command_preview.split_whitespace().rev() {
        if token.starts_with('-') {
            continue;
        }
        let candidate = token.rsplit('/').next().unwrap_or(token).trim();
        if !candidate.is_empty()
            && !matches!(
                candidate.to_ascii_lowercase().as_str(),
                "kubectl" | "delete" | "drain" | "cordon" | "scale" | "restart" | "rollout"
            )
        {
            return Some(candidate.to_owned());
        }
    }
    // 3. Final fallback to the last whitespace-delimited token of `title`.
    prop.title
        .split_whitespace()
        .last()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn proposal_is_destructive(prop: &AiActionProposal) -> bool {
    let tier = prop.risk_tier.to_ascii_lowercase();
    let cmd = prop.command_preview.to_ascii_lowercase();
    let title = prop.title.to_ascii_lowercase();
    tier.contains("high")
        || tier.contains("critical")
        || tier.contains("destructive")
        || cmd.contains("delete")
        || cmd.contains("drain")
        || cmd.contains("cordon")
        || cmd.contains("finalize")
        || title.contains("delete")
        || title.contains("drain")
        || title.contains("cordon")
}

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
                tr(lang, "ai.enabled_pill")
            } else {
                tr(lang, "ai.disabled_pill")
            },
            if ai_enabled {
                StatusGlyph::CircleFilled
            } else {
                StatusGlyph::CircleDashed
            },
            if ai_enabled {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(
            Button::new(tr(lang, "ai.open_terminal_tab"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(gui.active_cluster.is_none())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let seed = s.gui().widgets.ai_prompt_edit.text.trim().to_owned();
                    let initial_prompt = (!seed.is_empty()).then_some(seed);
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenAiTerminal {
                            agent_id: None,
                            initial_prompt,
                        },
                    );
                })
                .build(k)
                .key("ai-open-terminal-tab-btn"),
        )
        .child(
            Button::new(tr(lang, "nav.settings"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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

    let header = workbench_header(
        tr(lang, "ai.title"),
        if ai_enabled {
            tr(lang, "ai.enabled_subtitle")
        } else {
            tr(lang, "ai.disabled_notice")
        },
        Some(&ICON_AI),
        Some(trailing),
        theme,
    );

    if !ai_enabled {
        let opt_in_card = card_shell(theme)
            .key("ai-opt-in-card")
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        tr(lang, "ai.disabled_pill"),
                        StatusGlyph::CircleDashed,
                        theme.k8s.neutral,
                        theme,
                    ))
                    .child(
                        text(tr(lang, "ai.title"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    ),
            )
            .child(
                text(tr(lang, "ai.disabled_notice"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text(tr(lang, "ai.opt_in_body"))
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
                    .center_y()
                    .child(
                        Button::new(tr(lang, "ai.enable_panel_btn"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                let cur = s.gui().config.ai_config.clone();
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SaveAiSettings {
                                        enabled: true,
                                        provider: cur.provider,
                                        endpoint: cur.endpoint_url.unwrap_or_default(),
                                        model: cur.model.unwrap_or_default(),
                                        api_key: None,
                                    },
                                );
                            })
                            .build(k)
                            .key("ai-enable-opt-in-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "ai.configure_in_settings_btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetSettingsSubTab(SettingsSubTab::Ecosystem),
                                );
                                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                            })
                            .build(k)
                            .key("ai-open-settings-opt-in-btn"),
                    ),
            );

        let disabled_body = col()
            .w_full()
            .min_w(0.0)
            .padding(14.0)
            .gap(12.0)
            .child(header)
            .child(opt_in_card);

        return col()
            .key("ai-panel-view")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(disabled_body)
            .scroll_bar(k);
    }

    // Consolidated Trust Strip (§5.9): merges Secrets Redacted + RO Proxy + Ask First.
    let trust_summary = tr_fmt(
        lang,
        "ai.trust_summary",
        &[
            ("ro_badge", tr(lang, "ai.ro_proxy_badge")),
            ("ask_badge", tr(lang, "ai.ask_first_badge")),
        ],
    );
    let safety_note = row()
        .key("ai-panel-safety-context-note")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak)
        .child(
            icon(&ICON_SHIELD, 14.0)
                .color(theme.k8s.running.fg)
                .a11y_hidden(),
        )
        .child(
            text(trust_summary)
                .font(k.ty.small_medium)
                .color(theme.k8s.running.fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(tr(lang, "ai.context_file_note"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .grow(1.0)
                .min_w(160.0),
        );

    let mut agent_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "ai.discover_agents_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                if ag.available {
                    ""
                } else {
                    tr(lang, "ai.agent_missing_suffix")
                }
            ))
            .variant(if selected {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SelectAiAgent(id_pick.clone()));
            })
            .build(k),
        );
    }

    let prompt_input = TextInput::new(&gui.widgets.ai_prompt_edit)
        .placeholder(tr(lang, "ai.prompt_placeholder"))
        .label(tr(lang, "ai.prompt_label"))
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let p = s.gui().widgets.ai_prompt_edit.text.clone();
                    dispatch(s, tx, GuiAction::SendAiPrompt(p));
                })
                .build(k),
        );

    let mut proposals_col = col().w_full().min_w(0.0).gap(10.0);
    for prop in &gui.ai_pending_proposals {
        let approve_id = prop.proposal_id.clone();
        let deny_id = prop.proposal_id.clone();
        let proposal_cluster_is_prod = gui.is_production(Some(&prop.cluster_id)) || is_prod;
        let is_destructive = proposal_is_destructive(prop);
        let target_resource_name =
            extract_proposal_target_name(prop).unwrap_or_else(|| active_cluster_label.clone());
        let typed_confirm = gui.widgets.confirm_input_edit.text.trim().to_owned();
        let prod_confirm_matched = !proposal_cluster_is_prod
            || (!typed_confirm.is_empty()
                && (typed_confirm == target_resource_name
                    || typed_confirm == active_cluster_label
                    || typed_confirm == prop.cluster_id.as_str()));
        let approve_disabled = is_ro || !prod_confirm_matched;
        let confirm_payload = if proposal_cluster_is_prod {
            Some(typed_confirm.clone())
        } else {
            None
        };
        let mut proposal_card = card_shell(theme)
            .key(format!("ai-proposal-{}", prop.proposal_id))
            .border(
                1.5,
                if proposal_cluster_is_prod && is_destructive {
                    theme.k8s.failed.border
                } else {
                    theme.k8s.pending.border
                },
            )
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
                        StatusGlyph::Triangle,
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
                                    .child(chip_pill(tr(lang, "ai.diff_before_redacted"), theme)),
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
                                    .child(chip_pill(tr(lang, "ai.diff_after_proposed"), theme)),
                            )
                            .child(
                                CodeView::new(&prop.redacted_diff_after)
                                    .language("yaml")
                                    .line_numbers(true)
                                    .build(k),
                            ),
                    ),
            );

        if proposal_cluster_is_prod {
            let destructive_str = if is_destructive {
                tr(lang, "ai.prod_confirm_destructive")
            } else {
                ""
            };
            let prompt_msg = tr_fmt(
                lang,
                "ai.prod_confirm_prompt",
                &[
                    ("destructive", destructive_str),
                    ("name", &target_resource_name),
                ],
            );
            proposal_card = proposal_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(safety_pill(
                        SafetyPillKind::ProdLocked,
                        tr(lang, "shell.prod_badge"),
                        theme,
                    ))
                    .child(
                        text(prompt_msg)
                            .font(k.ty.small_medium)
                            .color(if is_destructive {
                                theme.k8s.failed.fg
                            } else {
                                k.c.text_muted
                            })
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(
                        TextInput::new(&gui.widgets.confirm_input_edit)
                            .placeholder(target_resource_name.clone())
                            .label(tr(lang, "ai.prod_confirm_label"))
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.confirm_input_edit)
                            .build(k)
                            .key(format!("ai-prod-confirm-input-{}", prop.proposal_id))
                            .grow(1.0)
                            .min_w(180.0),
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            // BUG-19: Pass typed resource confirmation name on Production clusters
                            // so SafetyGuard validates and executes instead of rejecting/dropping!
                            if proposal_cluster_is_prod {
                                s.gui_mut().widgets.confirm_input_edit = rune::TextEdit::new("");
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ApproveAiActionWithConfirm {
                                        proposal_id: approve_id.clone(),
                                        confirmation_name: confirm_payload.clone(),
                                    },
                                );
                            } else {
                                dispatch(s, tx, GuiAction::ApproveAiAction(approve_id.clone()));
                            }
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
        empty_state_with_action(
            Some(&ICON_AI),
            tr(lang, "ai.empty_title"),
            tr(lang, "ai.empty_detail"),
            Some(tr(lang, "ai.discover_agents_btn")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ListAiAgents);
            }),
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
            &tr_fmt(
                lang,
                "ai.model_chip",
                &[("agent", &active_agent_id), ("model", &remembered_model)],
            ),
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .placeholder(tr(lang, "ai.custom_model_placeholder"))
                .label(tr(lang, "ai.custom_model_label"))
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
            Button::new(tr(lang, "ai.save_model_btn"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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

    let pinned_top = col()
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .pt(14.0)
        .pb(8.0)
        .gap(8.0)
        .shrink()
        .child(header)
        .child(safety_note)
        .child(render_ro_proxy_audit_strip(ctx));

    let body = col()
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .pb(14.0)
        .pt(8.0)
        .gap(12.0)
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
        .child(pinned_top)
        .child(h_divider(k.c.border_weak))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec { stick_bottom: true })
                .child(body)
                .scroll_bar(k),
        )
}

/// Compact, expandable Read-Only Proxy Audit Strip (`UPG-3`) — zero secrets, zero query strings.
fn render_ro_proxy_audit_strip<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let (total_reads, blocked_403, blocked_406, redacted_fields, entries) =
        if let Some(audit) = &gui.ro_proxy_audit {
            (
                audit.total_requests,
                audit.blocked_403_count,
                audit.blocked_406_count,
                audit.total_redacted_fields,
                audit.recent_entries.as_slice(),
            )
        } else {
            (0, 0, 0, 0, &[][..])
        };

    let expanded = gui.ro_proxy_audit_expanded;
    let reads_label = tr_key_fmt(
        lang,
        MsgKey::AiRoProxyAuditReadsPill,
        &[("count", &total_reads.to_string())],
    );
    let b403_label = tr_key_fmt(
        lang,
        MsgKey::AiRoProxyAuditBlocked403Pill,
        &[("count", &blocked_403.to_string())],
    );
    let b406_label = tr_key_fmt(
        lang,
        MsgKey::AiRoProxyAuditBlocked406Pill,
        &[("count", &blocked_406.to_string())],
    );
    let redacted_label = tr_fmt(
        lang,
        "ai.ro_proxy_audit.redacted_count",
        &[("count", &redacted_fields.to_string())],
    );

    let header_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            icon(&ICON_SHIELD, 13.0)
                .color(k.c.text_muted)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            text(tr(lang, "ai.ro_proxy_audit.strip_title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &reads_label,
            StatusGlyph::CircleFilled,
            if total_reads > 0 {
                k.c.info
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill(
            &b403_label,
            if blocked_403 > 0 {
                StatusGlyph::Diamond
            } else {
                StatusGlyph::CircleDashed
            },
            if blocked_403 > 0 {
                theme.k8s.failed
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill(
            &b406_label,
            if blocked_406 > 0 {
                StatusGlyph::Triangle
            } else {
                StatusGlyph::CircleDashed
            },
            if blocked_406 > 0 {
                theme.k8s.pending
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill(
            &redacted_label,
            StatusGlyph::CircleFilled,
            if redacted_fields > 0 {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(spacer())
        .child(
            Button::new(tr(lang, "ai.ro_proxy_audit.refresh_audit"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::GetAiRoProxyAudit);
                })
                .build(k)
                .key("ai-ro-proxy-audit-refresh-btn"),
        )
        .child(
            Button::new(if expanded {
                tr_key(lang, MsgKey::AiRoProxyAuditHideEntries)
            } else {
                tr(lang, "ai.ro_proxy_audit.toggle_expand")
            })
            .variant(if expanded {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleRoProxyAuditExpanded);
            })
            .build(k)
            .key("ai-ro-proxy-audit-toggle-btn"),
        );

    let mut strip = col()
        .key("ai-ro-proxy-audit-strip")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(header_row);

    if expanded {
        strip = strip.child(h_divider(k.c.border_muted));
        if entries.is_empty() {
            strip = strip.child(
                text(tr(lang, "ai.ro_proxy_audit.empty_audit"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        } else {
            let mut list = col().w_full().min_w(0.0).gap(4.0);
            for (idx, entry) in entries.iter().rev().take(20).enumerate() {
                let ts = format_utc_hms(entry.timestamp_epoch_ms);
                let code_label = entry
                    .status_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| if entry.allowed { "OK" } else { "BLK" }.to_owned());
                let (glyph, colors) = match entry.status_code {
                    Some(403) => (StatusGlyph::Diamond, theme.k8s.failed),
                    Some(406) => (StatusGlyph::Triangle, theme.k8s.pending),
                    Some(c) if (200..300).contains(&c) => {
                        (StatusGlyph::CircleFilled, theme.k8s.running)
                    }
                    _ if entry.allowed => (StatusGlyph::CircleFilled, theme.k8s.running),
                    _ => (StatusGlyph::Diamond, theme.k8s.failed),
                };
                // Defense-in-depth: strip any query string/fragment before rendering.
                let safe_path = entry.path.split(['?', '#']).next().unwrap_or(&entry.path);
                let mut item_row = row()
                    .key(format!("ai-ro-proxy-audit-row-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(ts)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .shrink_by(0.0),
                    )
                    .child(chip_pill(&entry.method, theme))
                    .child(status_pill(&code_label, glyph, colors, theme))
                    .child(
                        text(safe_path.to_owned())
                            .font(theme.ty_mono_code)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(80.0),
                    );
                if entry.redacted_count > 0 {
                    item_row = item_row.child(chip_pill(
                        &tr_fmt(
                            lang,
                            "ai.ro_proxy_audit.redacted_count",
                            &[("count", &entry.redacted_count.to_string())],
                        ),
                        theme,
                    ));
                }
                if !entry.status_or_reason.trim().is_empty() {
                    item_row = item_row.child(
                        text(entry.status_or_reason.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    );
                }
                list = list.child(item_row);
            }
            strip = strip.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .max_h(160.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(list)
                    .scroll_bar(k),
            );
        }
    }

    strip
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{AiSessionId, ClusterId};

    #[test]
    fn extract_proposal_target_name_reads_yaml_and_command_preview() {
        let prop = AiActionProposal {
            proposal_id: "p1".to_owned(),
            session_id: AiSessionId::new("s1"),
            cluster_id: ClusterId::new("prod"),
            title: "Delete Pod api-0".to_owned(),
            description: "High-risk deletion".to_owned(),
            command_preview: "kubectl delete pod prod/api-0".to_owned(),
            redacted_diff_before: "kind: Pod\nmetadata:\n  name: api-0\n".to_owned(),
            redacted_diff_after: "# Resource will be deleted\n".to_owned(),
            risk_tier: "high".to_owned(),
        };
        assert_eq!(
            extract_proposal_target_name(&prop).as_deref(),
            Some("api-0")
        );
        assert!(proposal_is_destructive(&prop));

        let drain = AiActionProposal {
            proposal_id: "p2".to_owned(),
            session_id: AiSessionId::new("s1"),
            cluster_id: ClusterId::new("prod"),
            title: "Drain node worker-3".to_owned(),
            description: "Drain".to_owned(),
            command_preview: "kubectl drain worker-3 --ignore-daemonsets".to_owned(),
            redacted_diff_before: String::new(),
            redacted_diff_after: String::new(),
            risk_tier: "high".to_owned(),
        };
        assert_eq!(
            extract_proposal_target_name(&drain).as_deref(),
            Some("worker-3")
        );
        assert!(proposal_is_destructive(&drain));
    }
}

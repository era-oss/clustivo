//! Deterministic Offline Root-Cause Analysis (RCA) Playbooks & Incident Dossier View (`P0-4`, `:rca`).
//!
//! Runs 100% offline with zero LLM dependency: executes structured diagnostic checklists across
//! all 8 [`RcaPlaybookKind`] templates, ranks hypotheses with explicit evidence step citations,
//! gracefully surfaces RBAC-skipped steps, displays pre-redacted log excerpts, and exports
//! Markdown or JSON incident dossiers (with optional opt-in AI/ACP handoff).

use clustivo_i18n::{MsgKey, tr_key, tr_key_fmt};
use clustivo_types::{
    HealthLevel, ObjectKey, RcaActionKind, RcaEvidenceStep, RcaExportFormat, RcaHypothesis,
    RcaNextAction, RcaPlaybookKind, RcaPlaybookRequest, RcaStepStatus,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, Progress, ScrollBar, StateColors};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{
    empty_state_with_action, persistent_error_banner, workbench_header,
};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_OBSERVE;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn playbook_label(lang: clustivo_types::Language, kind: RcaPlaybookKind) -> &'static str {
    match kind {
        RcaPlaybookKind::AutoDetect => tr_key(lang, MsgKey::RcaPlaybookAuto),
        RcaPlaybookKind::CrashLoopAndOom => tr_key(lang, MsgKey::RcaPlaybookCrashLoop),
        RcaPlaybookKind::PendingAndScheduling => tr_key(lang, MsgKey::RcaPlaybookPending),
        RcaPlaybookKind::ImagePullFailure => tr_key(lang, MsgKey::RcaPlaybookImagePull),
        RcaPlaybookKind::ServiceUnreachableAndDns => tr_key(lang, MsgKey::RcaPlaybookReachability),
        RcaPlaybookKind::NodeNotReadyAndPressure => tr_key(lang, MsgKey::RcaPlaybookNode),
        RcaPlaybookKind::AdmissionWebhookFailure => tr_key(lang, MsgKey::RcaPlaybookWebhook),
        RcaPlaybookKind::GenericWorkloadTriage => tr_key(lang, MsgKey::RcaPlaybookGeneric),
    }
}

fn step_status_meta(
    lang: clustivo_types::Language,
    status: RcaStepStatus,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match status {
        RcaStepStatus::Pass => (
            tr_key(lang, MsgKey::RcaStepPass),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        RcaStepStatus::Info => (
            tr_key(lang, MsgKey::RcaStepInfo),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
        ),
        RcaStepStatus::Warning => (
            tr_key(lang, MsgKey::RcaStepWarning),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        RcaStepStatus::Critical => (
            tr_key(lang, MsgKey::RcaStepCritical),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        RcaStepStatus::SkippedRbac => (
            tr_key(lang, MsgKey::RcaStepSkippedRbac),
            StatusGlyph::CircleDashed,
            theme.k8s.terminating,
        ),
        RcaStepStatus::Unavailable => (
            tr_key(lang, MsgKey::RcaStepUnavailable),
            StatusGlyph::Square,
            theme.k8s.neutral,
        ),
    }
}

fn health_meta(health: HealthLevel, theme: &ClustivoTheme) -> (StatusGlyph, StateColors) {
    match health {
        HealthLevel::Healthy => (StatusGlyph::CircleFilled, theme.k8s.running),
        HealthLevel::Warning | HealthLevel::Pending => (StatusGlyph::Triangle, theme.k8s.pending),
        HealthLevel::Error => (StatusGlyph::Diamond, theme.k8s.failed),
        HealthLevel::Unknown => (StatusGlyph::CircleDashed, theme.k8s.neutral),
    }
}

fn dispatch_next_action<S: GuiHost>(
    action: &RcaNextAction,
    fallback_target: Option<&ObjectKey>,
    s: &mut S,
    tx: &mut Tx,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    let target = action.target.as_ref().or(fallback_target).cloned();
    match action.kind {
        RcaActionKind::OpenLogs => {
            if let Some(key) = target {
                dispatch(
                    s,
                    tx,
                    GuiAction::StartLogsForKey {
                        key,
                        previous: false,
                    },
                );
            }
        }
        RcaActionKind::OpenPreviousLogs => {
            if let Some(key) = target {
                dispatch(
                    s,
                    tx,
                    GuiAction::StartLogsForKey {
                        key,
                        previous: true,
                    },
                );
            }
        }
        RcaActionKind::OpenEvents => {
            if let Some(key) = target {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Events,
                    },
                );
            }
        }
        RcaActionKind::OpenYamlDiff => {
            if let Some(key) = target {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Diff,
                    },
                );
            }
        }
        RcaActionKind::InspectImageLayers => {
            if let Some(key) = target {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Layers,
                    },
                );
            } else {
                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Images));
            }
        }
        RcaActionKind::OpenReachability => {
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Reachability));
        }
        RcaActionKind::OpenDnsProbe => {
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::DnsProbe));
        }
        RcaActionKind::OpenRolloutRollback => {
            if let Some(key) = target {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Actions,
                    },
                );
            }
        }
        RcaActionKind::OpenPodResize => {
            if let Some(key) = target {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: InspectorTab::Overview,
                    },
                );
            }
        }
        RcaActionKind::OpenGitOpsPr => {
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::GitOpsPr));
        }
        RcaActionKind::HandOffToAi => {
            dispatch(s, tx, GuiAction::HandoffRcaToAi);
        }
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let active_cid = gui.active_cluster.clone();
    let active_dossier = gui
        .rca_dossier
        .as_ref()
        .filter(|d| active_cid.as_ref() == Some(&d.cluster_id));
    let has_dossier = active_dossier.is_some();
    let ai_enabled = gui.config.ai_config.enabled;

    let run_req = active_cid.clone().map(|cid| RcaPlaybookRequest {
        cluster_id: cid,
        playbook: gui.rca_selected_playbook,
        target: gui.rca_target.clone(),
        namespace: gui.rca_target.as_ref().and_then(|t| t.namespace.clone()),
        alert_name: gui.rca_alert_name.clone(),
        incident_id: None,
        max_log_lines: 50,
    });
    let run_req_header = run_req.clone();

    let header_actions = row()
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(ds_status_pill(
            tr_key(lang, MsgKey::RcaOfflineBadge),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ))
        .child(
            Button::new(tr_key(lang, MsgKey::RcaExportMd))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!has_dossier)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportRcaDossier {
                            format: RcaExportFormat::Markdown,
                        },
                    );
                })
                .build(k)
                .key("rca-export-md-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::RcaExportJson))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!has_dossier)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportRcaDossier {
                            format: RcaExportFormat::Json,
                        },
                    );
                })
                .build(k)
                .key("rca-export-json-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::CaseReplayExportBtn))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(active_cid.is_none() || gui.is_active_cluster_replay())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenCaseExportModal);
                })
                .build(k)
                .key("rca-export-case-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::CaseReplayOpenBtn))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenCaseOpenModal);
                })
                .build(k)
                .key("rca-open-case-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::RcaHandoffAi))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!has_dossier || !ai_enabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::HandoffRcaToAi);
                })
                .build(k)
                .key("rca-handoff-ai-btn"),
        )
        .child(
            Button::new(if gui.rca_loading {
                tr_key(lang, MsgKey::RcaRunning)
            } else {
                tr_key(lang, MsgKey::RcaRunPlaybook)
            })
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .disabled(run_req_header.is_none() || gui.rca_loading)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                if let Some(req) = run_req_header.clone() {
                    dispatch(s, tx, GuiAction::RunRcaPlaybook(req));
                }
            })
            .build(k)
            .key("rca-run-btn"),
        );

    let root = col()
        .key("view-rca")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr_key(lang, MsgKey::RcaTitle),
            tr_key(lang, MsgKey::RcaSubtitle),
            Some(&ICON_OBSERVE),
            Some(header_actions),
            theme,
        ));

    // Place controls inside the scroll container so narrow panes never collapse the scroll viewport
    // to 0 pt height (`qa` #4).
    let mut scroll_content = col()
        .w_full()
        .min_w(0.0)
        .gap(spacing::LG)
        .child(render_playbook_controls(ctx));

    if let Some(err) = gui.rca_error.as_deref() {
        let retry_req = run_req.clone();
        scroll_content = scroll_content.child(persistent_error_banner(
            "rca-error-banner",
            tr_key(lang, MsgKey::RcaTitle),
            err,
            retry_req
                .is_some()
                .then_some(tr_key(lang, MsgKey::RcaRunPlaybook)),
            tr_key(lang, MsgKey::InspectorDismiss),
            theme,
            retry_req.map(|req| {
                move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunRcaPlaybook(req.clone()));
                }
            }),
            move |s: &mut S, _tx: &mut Tx| {
                s.gui_mut().rca_error = None;
                s.gui_mut().bump_revision();
            },
        ));
    }

    if gui.rca_loading {
        return root.child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    scroll_content
                        .child(skeleton_card(
                            ctx.reduced_motion,
                            theme,
                            tr_key(lang, MsgKey::RcaRunning),
                        ))
                        .child(skeleton_card(
                            ctx.reduced_motion,
                            theme,
                            tr_key(lang, MsgKey::RcaRunning),
                        )),
                )
                .scroll_bar(k),
        );
    }

    let Some(dossier) = active_dossier else {
        let empty_req = run_req;
        return root.child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    scroll_content.child(empty_state_with_action(
                        Some(&ICON_OBSERVE),
                        tr_key(lang, MsgKey::RcaEmptyTitle),
                        tr_key(lang, MsgKey::RcaEmptyDetail),
                        empty_req
                            .is_some()
                            .then_some(tr_key(lang, MsgKey::RcaRunPlaybook)),
                        theme,
                        empty_req.map(|req| {
                            move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RunRcaPlaybook(req.clone()));
                            }
                        }),
                    )),
                )
                .scroll_bar(k),
        );
    };

    let (overall_glyph, overall_colors) = health_meta(dossier.overall_health, theme);
    let mut headline_meta = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(
            playbook_label(lang, dossier.resolved_playbook),
            overall_glyph,
            overall_colors,
            theme,
        ));
    if let Some(t) = dossier.target.as_ref() {
        headline_meta = headline_meta.child(chip_pill(&t.display_qualified(), theme));
    }
    if let Some(alert) = dossier.alert_name.as_deref() {
        headline_meta = headline_meta.child(chip_pill(alert, theme));
    }

    let headline_card = card_shell(theme)
        .key("rca-dossier-headline-card")
        .gap(spacing::SM)
        .child(headline_meta)
        .child(
            text(&dossier.headline)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        );

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(spacing::LG)
        .child(headline_card);

    // 1. Ranked Hypotheses
    let mut hyp_section = col()
        .key("rca-hypotheses-section")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::SM)
                .center_y()
                .child(
                    text(tr_key(lang, MsgKey::RcaHypotheses))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&dossier.hypotheses.len().to_string(), theme)),
        );
    for hyp in &dossier.hypotheses {
        hyp_section = hyp_section.child(render_hypothesis_card(hyp, dossier.target.as_ref(), ctx));
    }
    body = body.child(hyp_section);

    // 2. Evidence Steps Timeline
    let mut steps_section = col()
        .key("rca-evidence-steps-section")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::SM)
                .center_y()
                .child(
                    text(tr_key(lang, MsgKey::RcaEvidenceSteps))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&dossier.steps.len().to_string(), theme)),
        );
    for (idx, step) in dossier.steps.iter().enumerate() {
        steps_section = steps_section.child(render_evidence_step_card(idx, step, ctx));
    }
    body = body.child(steps_section);

    // 3. Redacted Log Excerpt Box
    let any_logs_rbac_skipped = dossier
        .steps
        .iter()
        .any(|s| s.status == RcaStepStatus::SkippedRbac);
    if !dossier.redacted_log_excerpt.is_empty() || any_logs_rbac_skipped {
        let count_s = dossier.redacted_log_excerpt.len().to_string();
        let mut logs_card = card_shell(theme)
            .key("rca-log-excerpt-card")
            .gap(spacing::MD)
            .child(
                text(tr_key_fmt(
                    lang,
                    MsgKey::RcaLogExcerptRedacted,
                    &[("count", &count_s)],
                ))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
            );
        if dossier.redacted_log_excerpt.is_empty() {
            logs_card = logs_card.child(
                text(tr_key(lang, MsgKey::RcaLogsRbacDenied))
                    .font(k.ty.small)
                    .color(theme.k8s.terminating.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        } else {
            let joined = dossier.redacted_log_excerpt.join("\n");
            logs_card = logs_card.child(
                CodeView::new(&joined)
                    .language("log")
                    .line_numbers(true)
                    .build(k),
            );
        }
        body = body.child(logs_card);
    }

    scroll_content = scroll_content.child(body);

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(scroll_content)
            .scroll_bar(k),
    )
}

fn render_playbook_controls<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut playbook_bar = row()
        .key("rca-playbook-selector")
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y();

    for kind in RcaPlaybookKind::ALL {
        let active = gui.rca_selected_playbook == kind;
        playbook_bar = playbook_bar.child(
            Button::new(playbook_label(lang, kind))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRcaPlaybook(kind));
                })
                .build(k)
                .key(format!("rca-playbook-{kind:?}")),
        );
    }

    let mut target_bar = row()
        .key("rca-target-picker")
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr_key(lang, MsgKey::RcaTargetLabel))
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .shrink_by(0.0),
        );

    if let Some(current_target) = gui.rca_target.as_ref() {
        target_bar = target_bar.child(ds_status_pill(
            &current_target.display_qualified(),
            StatusGlyph::CirclePartial,
            k.c.info,
            theme,
        ));
    }
    if let Some(alert) = gui.rca_alert_name.as_deref() {
        target_bar = target_bar.child(ds_status_pill(
            alert,
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    }

    // Quick-pick degraded pods/deployments and firing alerts from the active cluster snapshot.
    if let Some(cs) = gui.active_cluster_state() {
        let mut added = 0usize;
        for kind_key in ["/v1/Pod", "apps/v1/Deployment", "apps/v1/StatefulSet"] {
            if let Some(recs) = cs.resources_by_kind.get(kind_key) {
                for rec in recs.iter().filter(|r| {
                    matches!(
                        r.health,
                        HealthLevel::Error | HealthLevel::Warning | HealthLevel::Pending
                    )
                }) {
                    if added >= 6 {
                        break;
                    }
                    let key = rec.key.clone();
                    let active = gui.rca_target.as_ref() == Some(&key);
                    let label = format!("{} · {}", rec.key.kind.kind, rec.key.display_qualified());
                    let key_for_cb = key.clone();
                    target_bar = target_bar.child(
                        Button::new(label)
                            .variant(if active {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetRcaTarget {
                                        target: Some(key_for_cb.clone()),
                                        alert_name: None,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("rca-target-pick-{added}")),
                    );
                    added += 1;
                }
            }
        }
        for (a_idx, alert) in cs.prometheus_alerts.iter().take(4).enumerate() {
            let alert_name = alert.name.clone();
            let active = gui.rca_alert_name.as_deref() == Some(alert_name.as_str());
            let alert_cb = alert_name.clone();
            target_bar = target_bar.child(
                Button::new(alert_name)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetRcaTarget {
                                target: None,
                                alert_name: Some(alert_cb.clone()),
                            },
                        );
                    })
                    .build(k)
                    .key(format!("rca-alert-pick-{a_idx}")),
            );
        }
    }

    if gui.rca_target.is_some() || gui.rca_alert_name.is_some() {
        target_bar = target_bar.child(spacer()).child(
            Button::new(tr_key(lang, MsgKey::TableClear))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetRcaTarget {
                            target: None,
                            alert_name: None,
                        },
                    );
                })
                .build(k)
                .key("rca-target-clear-btn"),
        );
    }

    card_shell(theme)
        .key("rca-controls-card")
        .gap(spacing::MD)
        .child(playbook_bar)
        .child(h_divider(k.c.border_weak))
        .child(target_bar)
}

fn render_hypothesis_card<S: GuiHost>(
    hyp: &RcaHypothesis,
    dossier_target: Option<&ObjectKey>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let (sev_glyph, sev_colors) = health_meta(hyp.severity, theme);
    let pct_s = hyp.confidence_pct.to_string();
    let conf_label = tr_key_fmt(lang, MsgKey::RcaConfidence, &[("pct", &pct_s)]);
    let ratio = (f32::from(hyp.confidence_pct) / 100.0).clamp(0.0, 1.0);

    let header = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&format!("#{}", hyp.rank), theme))
        .child(ds_status_pill(&conf_label, sev_glyph, sev_colors, theme))
        .child(
            el().w(72.0).shrink_by(0.0).child(
                Progress::new(Some(ratio))
                    .height(6.0)
                    .color(sev_colors.fg)
                    .track_color(k.c.layer_03)
                    .build(k)
                    .label(conf_label),
            ),
        )
        .child(
            text(&hyp.title)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .min_w(160.0),
        );

    let mut card = card_shell(theme)
        .key(format!("rca-hypothesis-{}", hyp.rank))
        .gap(spacing::SM)
        .child(header)
        .child(
            text(&hyp.explanation)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );

    if !hyp.evidence_step_ids.is_empty() {
        let joined = hyp.evidence_step_ids.join(", ");
        let cited = tr_key_fmt(lang, MsgKey::RcaCitedSteps, &[("steps", &joined)]);
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .flex_wrap()
                .shrink()
                .gap(spacing::SM)
                .child(chip_pill(&cited, theme)),
        );
    }

    if !hyp.next_actions.is_empty() {
        let mut actions_row = row()
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr_key(lang, MsgKey::RcaNextActions))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted)
                    .shrink_by(0.0),
            );
        for (a_idx, act) in hyp.next_actions.iter().enumerate() {
            let act_owned = act.clone();
            let fallback = dossier_target.cloned();
            let disabled =
                matches!(act.kind, RcaActionKind::HandOffToAi) && !ctx.gui.config.ai_config.enabled;
            actions_row = actions_row.child(
                Button::new(&act.label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch_next_action(&act_owned, fallback.as_ref(), s, tx, dispatch);
                    })
                    .build(k)
                    .help(act.detail.clone())
                    .key(format!("rca-hyp-{}-action-{a_idx}", hyp.rank)),
            );
        }
        card = card.child(h_divider(k.c.border_weak)).child(actions_row);
    }

    card
}

fn render_evidence_step_card<S: GuiHost>(
    idx: usize,
    step: &RcaEvidenceStep,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let (status_lbl, status_glyph, status_colors) = step_status_meta(lang, step.status, theme);

    let mut top = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&step.step_id, theme))
        .child(chip_pill(&step.category, theme))
        .child(ds_status_pill(
            status_lbl,
            status_glyph,
            status_colors,
            theme,
        ))
        .child(
            text(&step.title)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .min_w(140.0),
        );

    if let Some(key) = step.related_key.clone() {
        let label = key.display_qualified();
        top = top.child(
            Button::new(label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("rca-step-key-{idx}")),
        );
    }

    let mut card = col()
        .key(format!("rca-step-{idx}"))
        .w_full()
        .min_w(0.0)
        .px(spacing::LG)
        .py(spacing::MD)
        .gap(spacing::XS)
        .radius(radius::MD)
        .fill(k.c.layer_01)
        .border(
            if step.status == RcaStepStatus::Critical || theme.high_contrast {
                1.5
            } else {
                1.0
            },
            if step.status == RcaStepStatus::SkippedRbac {
                theme.k8s.terminating.border
            } else if step.status == RcaStepStatus::Critical {
                theme.k8s.failed.border
            } else {
                k.c.border_weak
            },
        )
        .child(top)
        .child(
            text(&step.summary)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );

    if !step.evidence_lines.is_empty() {
        let mut lines_box = col()
            .w_full()
            .min_w(0.0)
            .mt(spacing::XS)
            .px(spacing::MD)
            .py(spacing::SM)
            .gap(2.0)
            .radius(radius::SM)
            .fill(k.c.layer_02);
        for line in &step.evidence_lines {
            lines_box = lines_box.child(
                text(line)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        card = card.child(lines_box);
    }

    card
}

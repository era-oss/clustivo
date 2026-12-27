//! Live Runtime Security Streams (`F-23.8`, `:runtime-sec`).
//!
//! Displays Falco & Tetragon runtime security alerts stream, Tetragon `TracingPolicy` table with
//! `Sigkill` enforcement badges, and loopback-only Falcosidekick webhook receiver Start/Stop
//! controls with Bearer token status.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ClusterConnectionState, RedactedSecret, RuntimeSecurityAlert, RuntimeSecuritySource,
    SecuritySeverity, TetragonPolicySummary,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::correlation::resolve_pod_key;
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_SECURITY;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, chrome};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, h_divider, resource_ego_map_button, resource_jump_chip,
};

fn source_label(lang: clustivo_types::Language, src: RuntimeSecuritySource) -> &'static str {
    match src {
        RuntimeSecuritySource::FalcoPodLogs => tr(lang, "runtime_sec.falco"),
        RuntimeSecuritySource::FalcosidekickWebhook => "Falcosidekick",
        RuntimeSecuritySource::TetragonPodLogs => tr(lang, "runtime_sec.tetragon"),
        RuntimeSecuritySource::TetragonCrd => "Tetragon CRD",
    }
}

fn severity_colors(sev: SecuritySeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        SecuritySeverity::Critical | SecuritySeverity::High => theme.k8s.failed,
        SecuritySeverity::Medium => theme.k8s.pending,
        SecuritySeverity::Low => theme.kit.c.info,
        SecuritySeverity::Unknown => theme.k8s.neutral,
    }
}

fn severity_glyph(sev: SecuritySeverity) -> StatusGlyph {
    match sev {
        SecuritySeverity::Critical | SecuritySeverity::High => StatusGlyph::Diamond,
        SecuritySeverity::Medium => StatusGlyph::Triangle,
        SecuritySeverity::Low => StatusGlyph::CirclePartial,
        SecuritySeverity::Unknown => StatusGlyph::CircleDashed,
    }
}

fn severity_label(lang: clustivo_types::Language, sev: SecuritySeverity) -> &'static str {
    match sev {
        SecuritySeverity::Critical => tr(lang, "rca.step_critical"),
        SecuritySeverity::High => tr(lang, "security.kpi_high"),
        SecuritySeverity::Medium => tr(lang, "security.sev_medium"),
        SecuritySeverity::Low => tr(lang, "security.sev_low"),
        SecuritySeverity::Unknown => tr(lang, "inspector.conditions.state_unknown"),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectRuntimeSecurity);
        })
        .build(k)
        .key("runtime-sec-refresh-btn");

    let mut root = col()
        .key("view-runtime-security")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "runtime_sec.title"),
            tr(lang, "runtime_sec.nav"),
            Some(&ICON_SECURITY),
            Some(refresh_btn),
            theme,
        ));

    // Loopback Falcosidekick webhook receiver & live stream controls (`BUG-P5-24`)
    let wh = &gui.falco_webhook_state;
    let wh_running = wh.running;
    let stream_active = gui.runtime_security_streaming;
    let parsed_port = gui
        .widgets
        .falco_webhook_port_edit
        .text
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1024);
    let port_input_invalid =
        !gui.widgets.falco_webhook_port_edit.text.trim().is_empty() && parsed_port.is_none();
    let webhook_port = parsed_port.unwrap_or(if wh.port == 0 { 8765 } else { wh.port });
    let active_bind_port = if wh.running && wh.port > 0 {
        wh.port
    } else {
        webhook_port
    };
    let bind_display = if wh.bind_address.is_empty() {
        format!("127.0.0.1:{active_bind_port}")
    } else {
        format!("{}:{active_bind_port}", wh.bind_address)
    };
    let active_cluster_label = gui
        .active_cluster
        .as_ref()
        .map(|cid| gui.cluster_display_name(cid));
    let webhook_token_opt = {
        let t = gui.widgets.falco_webhook_token_edit.text.trim();
        (!t.is_empty()).then(|| RedactedSecret::new(t.to_owned()))
    };

    let mut controls_bar = row()
        .key("runtime-sec-controls-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(
            if wh.running {
                tr(lang, "runtime_sec.webhook_running")
            } else {
                tr(lang, "runtime_sec.webhook_stopped")
            },
            if wh.running {
                StatusGlyph::CircleFilled
            } else {
                StatusGlyph::Square
            },
            if wh.running {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "runtime_sec.loopback_addr",
                &[("addr", &bind_display)],
            ),
            theme,
        ))
        .child(chip_pill(
            if wh.running {
                tr(lang, "runtime_sec.bearer_active")
            } else {
                tr(lang, "runtime_sec.bearer_required")
            },
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "runtime_sec.events_count",
                &[("count", &wh.received_events.to_string())],
            ),
            theme,
        ));

    if let Some(cluster_lbl) = &active_cluster_label {
        controls_bar = controls_bar.child(chip_pill(
            &tr_fmt(lang, "runtime_sec.cluster_label", &[("name", cluster_lbl)]),
            theme,
        ));
    }

    controls_bar = controls_bar.child(spacer()).child(
        Button::new(if stream_active {
            tr(lang, "runtime_sec.stop_stream")
        } else {
            tr(lang, "runtime_sec.start_stream")
        })
        .variant(if stream_active {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                if stream_active {
                    GuiAction::StopRuntimeSecurityStream
                } else {
                    GuiAction::StartRuntimeSecurityStream
                },
            );
        })
        .build(k)
        .key("runtime-sec-stream-toggle-btn"),
    );

    if wh.running {
        controls_bar = controls_bar.child(
            Button::new(tr(lang, "runtime_sec.copy_webhook_token"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyEphemeralAuthToken {
                            service: "falco".to_owned(),
                            as_mcp_json: false,
                        },
                    );
                })
                .build(k)
                .key("runtime-sec-copy-webhook-token-btn"),
        );
    }

    controls_bar = controls_bar.child(
        Button::new(if wh.running {
            tr(lang, "runtime_sec.webhook_stop")
        } else {
            tr(lang, "runtime_sec.webhook_start")
        })
        .variant(if wh.running {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Submit
        })
        .control_size(ControlSize::Small)
        .disabled(!wh.running && port_input_invalid)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                if wh_running {
                    GuiAction::StopFalcoWebhookReceiver
                } else {
                    GuiAction::StartFalcoWebhookReceiver {
                        port: webhook_port,
                        auth_token: webhook_token_opt.clone(),
                    }
                },
            );
        })
        .build(k)
        .key("runtime-sec-webhook-toggle-btn"),
    );

    let mut controls_card = card_shell(theme)
        .key("runtime-sec-webhook-card")
        .gap(6.0)
        .child(controls_bar)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.falco_webhook_port_edit)
                        .placeholder("8765")
                        .label(tr(lang, "runtime_sec.webhook_port_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.falco_webhook_port_edit)
                        .build(k)
                        .key("runtime-sec-webhook-port-input")
                        .w(160.0),
                )
                .child(
                    TextInput::new(&gui.widgets.falco_webhook_token_edit)
                        .placeholder(tr(lang, "runtime_sec.token_placeholder"))
                        .label(tr(lang, "runtime_sec.webhook_token"))
                        .secure()
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.falco_webhook_token_edit)
                        .build(k)
                        .key("runtime-sec-webhook-token-input")
                        .grow(1.0)
                        .min_w(200.0),
                ),
        );

    if port_input_invalid {
        controls_card = controls_card.child(
            text(tr(lang, "runtime_sec.webhook_port_invalid"))
                .font(k.ty.small)
                .color(theme.k8s.failed.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if wh.running {
        controls_card = controls_card.child(
            text(tr(lang, "runtime_sec.falco_header_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if let Some(err) = &wh.last_error {
        controls_card = controls_card.child(
            text(err.clone())
                .font(k.ty.small)
                .color(theme.k8s.failed.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    root = root.child(controls_card);

    let is_connecting = gui.active_cluster_state().is_some_and(|cs| {
        matches!(
            cs.entry.connection_state,
            ClusterConnectionState::Connecting
        )
    });
    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.runtime_security.as_ref())
    else {
        if is_connecting {
            return root.child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr(lang, "runtime_sec.loading"),
            ));
        }
        return root.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "runtime_sec.title"),
            tr(lang, "runtime_sec.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectRuntimeSecurity);
            }),
        ));
    };

    let mut body = col().w_full().min_w(0.0).gap(12.0);

    // KPI summary strip
    let alerts_s = report.alerts.len().to_string();
    let crit_high = report
        .alerts
        .iter()
        .filter(|a| {
            matches!(
                a.severity,
                SecuritySeverity::Critical | SecuritySeverity::High
            )
        })
        .count();
    let crit_high_s = crit_high.to_string();
    let policies_s = report.tracing_policies.len().to_string();
    let sigkill_n = report
        .tracing_policies
        .iter()
        .filter(|p| p.enforces_sigkill)
        .count();
    let sigkill_s = sigkill_n.to_string();
    body = body.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "runtime-sec-kpi-alerts",
                    label: tr(lang, "runtime_sec.kpi_alerts"),
                    value: &alerts_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "runtime-sec-kpi-critical",
                    label: tr(lang, "security.kpi_critical_high"),
                    value: &crit_high_s,
                    value_color: Some(if crit_high > 0 {
                        theme.k8s.failed.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
                KpiItem {
                    key: "runtime-sec-kpi-policies",
                    label: tr(lang, "runtime_sec.tracing_policies"),
                    value: &policies_s,
                    value_color: Some(k.c.info.fg),
                    active: false,
                },
                KpiItem {
                    key: "runtime-sec-kpi-sigkill",
                    label: tr(lang, "runtime_sec.kpi_sigkill"),
                    value: &sigkill_s,
                    value_color: Some(if sigkill_n > 0 {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
            ],
            theme,
        )
        .key("runtime-sec-kpi-strip"),
    );

    // Detected sources strip
    let mut sources_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(
            tr(lang, "runtime_sec.attack_path_boost"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    for src in &report.detected_sources {
        sources_row = sources_row.child(chip_pill(source_label(lang, *src), theme));
    }
    body = body.child(card_shell(theme).child(sources_row));

    // Alerts stream
    let mut alerts_col = col()
        .key("runtime-sec-alerts-list")
        .w_full()
        .min_w(0.0)
        .gap(6.0);
    if report.alerts.is_empty() {
        alerts_col = alerts_col.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "runtime_sec.no_alerts_title"),
            tr(lang, "runtime_sec.no_alerts_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectRuntimeSecurity);
            }),
        ));
    } else {
        for (idx, alert) in report.alerts.iter().enumerate() {
            alerts_col = alerts_col.child(render_alert_row(alert, idx, ctx));
        }
    }
    body = body.child(alerts_col);

    // Tetragon TracingPolicies table
    let mut policies_card = card_shell(theme)
        .key("runtime-sec-policies-card")
        .gap(8.0)
        .child(
            text(tr(lang, "runtime_sec.tracing_policies"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    if report.tracing_policies.is_empty() {
        policies_card = policies_card.child(
            text(tr(lang, "runtime_sec.no_policies"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, pol) in report.tracing_policies.iter().enumerate() {
            policies_card = policies_card.child(render_policy_row(pol, idx, ctx));
        }
    }
    body = body.child(policies_card);

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(k),
    )
}

fn render_alert_row<S: GuiHost>(
    alert: &RuntimeSecurityAlert,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;

    let mut badges = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(
            severity_label(lang, alert.severity),
            severity_glyph(alert.severity),
            severity_colors(alert.severity, theme),
            theme,
        ))
        .child(chip_pill(source_label(lang, alert.source), theme));

    if let Some(action) = &alert.action_taken {
        let is_sigkill = action.eq_ignore_ascii_case("sigkill");
        badges = badges.child(ds_status_pill(
            action,
            if is_sigkill {
                StatusGlyph::Diamond
            } else {
                StatusGlyph::Triangle
            },
            if is_sigkill {
                theme.k8s.failed
            } else {
                theme.k8s.pending
            },
            theme,
        ));
    }
    if alert.occurrence_count > 1 {
        badges = badges.child(chip_pill(&format!("×{}", alert.occurrence_count), theme));
    }
    if let (Some(ns), Some(pod)) = (&alert.namespace, &alert.pod_name) {
        badges = badges.child(chip_pill(&format!("{ns}/{pod}"), theme));
    }
    if let Some(bin) = &alert.process_binary {
        badges = badges.child(chip_pill(bin, theme));
    }

    let dispatch = ctx.dispatch;
    if let (Some(ns), Some(pod)) = (&alert.namespace, &alert.pod_name) {
        let pod_key = resolve_pod_key(ctx.gui, &alert.cluster_id, Some(ns.as_str()), pod);
        let logs_key = pod_key.clone();
        badges = badges
            .child(spacer())
            .child(resource_jump_chip(
                tr(lang, "runtime_sec.inspect_pod"),
                pod_key.clone(),
                InspectorTab::Overview,
                format!("runtime-sec-alert-pod-{idx}"),
                ctx,
            ))
            .child(
                Button::new(tr(lang, "nav.logs"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::StartLogsForKey {
                                key: logs_key.clone(),
                                previous: false,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("runtime-sec-alert-logs-{idx}")),
            )
            .child(resource_ego_map_button(
                pod_key,
                format!("runtime-sec-alert-ego-{idx}"),
                ctx,
            ))
            .child(
                Button::new(tr(lang, "nav.attack_paths"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::AttackPaths));
                        dispatch(s, tx, GuiAction::AnalyzeAttackPaths);
                    })
                    .build(k)
                    .key(format!("runtime-sec-alert-attackpaths-{idx}")),
            );
    }

    card_shell(theme)
        .key(format!("runtime-sec-alert-{idx}"))
        .child(badges)
        .child(
            text(alert.rule_name.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(h_divider(k.c.border_weak))
        .child(
            text(alert.message.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

fn render_policy_row<S: GuiHost>(
    pol: &TetragonPolicySummary,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };
    let mut row_el = row()
        .key(format!("runtime-sec-policy-{idx}"))
        .w_full()
        .min_w(0.0)
        .min_h(row_h)
        .padding(8.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            text(pol.key.name.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            if pol.namespaced {
                pol.key
                    .namespace
                    .as_deref()
                    .unwrap_or_else(|| tr(lang, "runtime_sec.namespaced"))
            } else {
                tr(lang, "security.cluster_scoped")
            },
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "runtime_sec.kprobes_count",
                &[("count", &pol.kprobe_count.to_string())],
            ),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "runtime_sec.tracepoints_count",
                &[("count", &pol.tracepoint_count.to_string())],
            ),
            theme,
        ));

    if pol.enforces_sigkill {
        row_el = row_el.child(ds_status_pill(
            tr(lang, "runtime_sec.sigkill"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
            theme,
        ));
    } else {
        row_el = row_el.child(chip_pill(tr(lang, "runtime_sec.audit_monitor"), theme));
    }
    row_el
        .child(spacer())
        .child(resource_jump_chip(
            tr(lang, "table.inspect"),
            pol.key.clone(),
            InspectorTab::Overview,
            format!("runtime-sec-policy-inspect-{idx}"),
            ctx,
        ))
        .child(resource_jump_chip(
            "YAML",
            pol.key.clone(),
            InspectorTab::Yaml,
            format!("runtime-sec-policy-yaml-{idx}"),
            ctx,
        ))
}

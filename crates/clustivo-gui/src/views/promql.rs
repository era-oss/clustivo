//! Interactive PromQL Metrics Explorer, Active Alerts & Kubelet Node Stats (`F-10.4`, `F-10.5`, `F-10.7`, `F-10.8`).

use clustivo_i18n::{format_bytes, tr, tr_fmt};
use clustivo_types::{
    ClusterConnectionState, HealthLevel, Language, MetricsSeries, PrometheusAlertState,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, LineChart, Progress, ScrollBar, TextInput};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{
    StatusGlyph, classify_status_glyph, status_pill as ds_status_pill,
};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_PULSE;
use crate::state::{GuiAction, PromQlSubTab, PromQlWindowMode, format_utc_hms};
use crate::theme::chrome;
use crate::view_state::PromQlViewState;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn alert_state_label(state: PrometheusAlertState, lang: Language) -> &'static str {
    match state {
        PrometheusAlertState::Firing => tr(lang, "enum.alert.firing"),
        PrometheusAlertState::Pending => tr(lang, "enum.alert.pending"),
        PrometheusAlertState::Inactive => tr(lang, "enum.alert.inactive"),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let cs = gui.active_cluster_state();

    let tabs = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(sub_tab_btn(
            tr(lang, "promql.tab_explorer"),
            PromQlSubTab::Explorer,
            ctx,
        ))
        .child(sub_tab_btn(
            &format!(
                "{} ({})",
                tr(lang, "nav.alerts"),
                cs.map_or(0, |c| c.prometheus_alerts.len())
            ),
            PromQlSubTab::Alerts,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "promql.tab_kubelet"),
            PromQlSubTab::KubeletStats,
            ctx,
        ));

    let header = workbench_header(
        tr(lang, "promql.title"),
        tr(lang, "promql.subtitle"),
        Some(&ICON_PULSE),
        Some(tabs),
        theme,
    );

    let cursor_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .padding(8.0)
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            text(tr(lang, "promql.cursor_sync_label"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        )
        .child(chip_pill(
            &match gui.synced_time_cursor_ms {
                Some(ts) => tr_fmt(lang, "promql.cursor_pinned", &[("ts", &format_utc_hms(ts))]),
                None => tr(lang, "promql.cursor_live").to_owned(),
            },
            theme,
        ))
        .child(cursor_btn(tr(lang, "promql.cursor_now"), None, ctx))
        .child(cursor_btn("-5m", Some(ctx.now_ms - 300_000), ctx))
        .child(cursor_btn("-15m", Some(ctx.now_ms - 900_000), ctx))
        .child(cursor_btn("-1h", Some(ctx.now_ms - 3_600_000), ctx));

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(cursor_bar)
        .child(h_divider(k.c.border_weak));

    match gui.promql_sub_tab {
        PromQlSubTab::Explorer => {
            let query_input = TextInput::new(&gui.widgets.promql_query_edit)
                .placeholder("up or sum(rate(container_cpu_usage_seconds_total[5m]))")
                .label(tr(lang, "promql.expr_label"))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.promql_query_edit)
                .on_submit(move |s: &mut S, tx: &mut Tx| {
                    let q = s.gui().widgets.promql_query_edit.text.clone();
                    dispatch(s, tx, GuiAction::RunPromQlQuery(q));
                })
                .build(k)
                .grow(1.0)
                .min_w(200.0);

            let query_bar = row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(query_input)
                .child(
                    Button::new(tr(lang, "promql.run"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let q = s.gui().widgets.promql_query_edit.text.clone();
                            dispatch(s, tx, GuiAction::RunPromQlQuery(q));
                        })
                        .build(k),
                )
                .child(
                    row()
                        .key("promql-view-mode-toggle")
                        .shrink_by(0.0)
                        .gap(2.0)
                        .padding(2.0)
                        .radius(6.0)
                        .fill(k.c.bg_deep)
                        .border(1.0, k.c.border_muted)
                        .center_y()
                        .child(
                            Button::new(tr(lang, "promql.chart_view"))
                                .variant(if !gui.promql_chart_table_view {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Ghost
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    if s.gui().promql_chart_table_view {
                                        dispatch(s, tx, GuiAction::TogglePromQlChartTableView);
                                    }
                                })
                                .build(k)
                                .key("promql-chart-toggle-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "promql.accessible_table"))
                                .variant(if gui.promql_chart_table_view {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Ghost
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    if !s.gui().promql_chart_table_view {
                                        dispatch(s, tx, GuiAction::TogglePromQlChartTableView);
                                    }
                                })
                                .build(k)
                                .key("promql-table-toggle-btn"),
                        ),
                );

            // Instant | Range mode toggle, Window (15m/1h/6h/24h) & Step selectors (`T4-32`)
            let is_range = gui.promql_window_mode == PromQlWindowMode::Range;
            let mut mode_bar = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "promql.instant"))
                        .variant(if !is_range {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetPromQlWindowMode(PromQlWindowMode::Instant),
                            );
                        })
                        .build(k)
                        .key("promql-mode-instant"),
                )
                .child(
                    Button::new(tr(lang, "promql.range"))
                        .variant(if is_range {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetPromQlWindowMode(PromQlWindowMode::Range),
                            );
                        })
                        .build(k)
                        .key("promql-mode-range"),
                )
                .child(
                    text(tr(lang, "promql.window_label"))
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                );
            for &(secs, lbl) in &[
                (900_u64, "15m"),
                (3_600_u64, "1h"),
                (21_600_u64, "6h"),
                (86_400_u64, "24h"),
            ] {
                let active = is_range && gui.promql_range_secs == secs;
                mode_bar = mode_bar.child(
                    Button::new(lbl)
                        .variant(if active {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .disabled(!is_range)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetPromQlRangeSecs(secs));
                        })
                        .build(k)
                        .key(format!("promql-range-{lbl}")),
                );
            }
            mode_bar = mode_bar.child(
                text(tr(lang, "promql.step_label"))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            );
            for &(secs, lbl) in &[(15_u64, "15s"), (60_u64, "60s"), (300_u64, "5m")] {
                let active = is_range && gui.promql_step_secs == secs;
                mode_bar = mode_bar.child(
                    Button::new(lbl)
                        .variant(if active {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .disabled(!is_range)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetPromQlStepSecs(secs));
                        })
                        .build(k)
                        .key(format!("promql-step-{lbl}")),
                );
            }

            // BUG-P2-07 & BUG-P2-18: Persist snippets to `promql.toml` via SavePromQlSnippet /
            // DeletePromQlSnippet and preserve Instant vs Range query mode per snippet!
            let current_mode = gui.promql_window_mode;
            let can_save_snippet = !gui.widgets.promql_snippet_name_edit.text.trim().is_empty()
                && !gui.widgets.promql_query_edit.text.trim().is_empty();
            let snippet_save_bar = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.promql_snippet_name_edit)
                        .placeholder(tr(lang, "promql.snippet_name_placeholder"))
                        .label(tr(lang, "promql.snippet_name_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.promql_snippet_name_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.promql_snippet_name_edit.text.clone();
                            let query = s.gui().widgets.promql_query_edit.text.clone();
                            if !name.trim().is_empty() && !query.trim().is_empty() {
                                let mode = s.gui().promql_window_mode;
                                let id = PromQlViewState::snippet_id_for_name(&name);
                                s.gui_mut()
                                    .view_states
                                    .promql
                                    .record_snippet_mode(&id, mode);
                                dispatch(s, tx, GuiAction::SavePromQlSnippet { name, query });
                            }
                        })
                        .build(k)
                        .w(170.0),
                )
                .child(
                    Button::new(tr(lang, "promql.save_snippet_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(!can_save_snippet)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.promql_snippet_name_edit.text.clone();
                            let query = s.gui().widgets.promql_query_edit.text.clone();
                            if !name.trim().is_empty() && !query.trim().is_empty() {
                                let id = PromQlViewState::snippet_id_for_name(&name);
                                s.gui_mut()
                                    .view_states
                                    .promql
                                    .record_snippet_mode(&id, current_mode);
                                dispatch(s, tx, GuiAction::SavePromQlSnippet { name, query });
                            }
                        })
                        .build(k)
                        .key("promql-save-snippet-btn"),
                )
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "promql.mode_label"),
                        if is_range {
                            tr(lang, "promql.range")
                        } else {
                            tr(lang, "promql.instant")
                        }
                    ),
                    theme,
                ));

            let mut snippets_bar = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(format!("{}:", tr(lang, "promql.snippets")))
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                );
            for snip in &gui.promql_snippets {
                let q = snip.query.clone();
                let del_id = snip.id.clone();
                let del_label = tr_fmt(lang, "promql.delete_snippet_a11y", &[("name", &snip.name)]);
                let preserved_mode = gui
                    .view_states
                    .promql
                    .resolve_snippet_mode(&snip.id, &snip.description);
                let btn_label = match preserved_mode {
                    Some(PromQlWindowMode::Instant) => {
                        format!("{} [{}]", snip.name, tr(lang, "promql.instant"))
                    }
                    Some(PromQlWindowMode::Range) => {
                        format!("{} [{}]", snip.name, tr(lang, "promql.range"))
                    }
                    None => snip.name.clone(),
                };
                snippets_bar = snippets_bar.child(
                    row()
                        .gap(2.0)
                        .center_y()
                        .child(
                            Button::new(btn_label)
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    if let Some(mode) = preserved_mode
                                        && s.gui().promql_window_mode != mode
                                    {
                                        dispatch(s, tx, GuiAction::SetPromQlWindowMode(mode));
                                    }
                                    dispatch(s, tx, GuiAction::ApplyPromQlSnippet(q.clone()));
                                })
                                .build(k)
                                .key(format!("promql-apply-snippet-{}", snip.id)),
                        )
                        .child(
                            Button::new("×")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    s.gui_mut().view_states.promql.remove_snippet_mode(&del_id);
                                    dispatch(s, tx, GuiAction::DeletePromQlSnippet(del_id.clone()));
                                })
                                .build(k)
                                .key(format!("promql-del-snippet-{}", snip.id))
                                .label(del_label),
                        ),
                );
            }

            content = content
                .child(query_bar)
                .child(mode_bar)
                .child(snippet_save_bar)
                .child(snippets_bar);

            if let Some(res) = cs.and_then(|c| c.promql_result.as_ref()) {
                let mut res_card = card_shell(theme).child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr_fmt(
                                lang,
                                "promql.result_title",
                                &[("count", &res.series.len().to_string())],
                            ))
                            .font(theme.ty_section)
                            .color(k.c.text_base),
                        )
                        .child(chip_pill(
                            if res.series.iter().any(|s| s.points.len() > 1) {
                                tr(lang, "promql.range")
                            } else {
                                tr(lang, "promql.instant")
                            },
                            theme,
                        ))
                        .child(chip_pill(
                            if res.empty_samples {
                                tr(lang, "promql.zero_samples")
                            } else {
                                tr(lang, "promql.live_samples")
                            },
                            theme,
                        )),
                );
                if let Some(warn) = &res.warning {
                    res_card = res_card.child(
                        text(warn.clone())
                            .font(k.ty.small)
                            .color(theme.k8s.pending.fg)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    );
                }

                if res.series.is_empty() {
                    res_card = res_card.child(
                        text(tr(lang, "promql.empty_samples"))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    );
                } else if gui.promql_chart_table_view {
                    // Accessible Chart Table View
                    let row_h = if theme.dense {
                        chrome::TABLE_ROW_H_DENSE
                    } else {
                        chrome::TABLE_ROW_H
                    };
                    for s in res.series.iter().take(24) {
                        let last = s
                            .points
                            .last()
                            .map(|p| format!("{:.3}", p.value))
                            .unwrap_or_else(|| "—".to_owned());
                        let min = s
                            .points
                            .iter()
                            .map(|p| p.value)
                            .fold(f64::INFINITY, f64::min);
                        let max = s
                            .points
                            .iter()
                            .map(|p| p.value)
                            .fold(f64::NEG_INFINITY, f64::max);
                        res_card = res_card.child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .min_h(row_h)
                                .gap(8.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(
                                    text(s.label.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(120.0),
                                )
                                .child(chip_pill(&format!("min {min:.2}"), theme))
                                .child(chip_pill(&format!("max {max:.2}"), theme))
                                .child(ds_status_pill(
                                    &format!("last {last}"),
                                    StatusGlyph::CircleFilled,
                                    theme.k8s.running,
                                    theme,
                                )),
                        );
                    }
                } else {
                    let labels = build_promql_x_labels(&res.series);
                    let palette = [
                        k.c.text_accent,
                        theme.k8s.running.fg,
                        theme.k8s.pending.fg,
                        theme.k8s.terminating.fg,
                    ];
                    let mut chart = LineChart::new("promql-line-chart")
                        .label(tr(lang, "promql.chart_label"))
                        .labels(labels.clone())
                        .height(190.0)
                        .max_x_labels(6)
                        .format(|v| {
                            if v.abs() >= 1_000_000_000.0 {
                                format!("{:.1}G", v / 1_000_000_000.0)
                            } else if v.abs() >= 1_000_000.0 {
                                format!("{:.1}M", v / 1_000_000.0)
                            } else if v.abs() >= 1_000.0 {
                                format!("{:.1}K", v / 1_000.0)
                            } else {
                                format!("{v:.1}")
                            }
                        });
                    for (idx, s) in res.series.iter().take(4).enumerate() {
                        let vals: Vec<f32> = s.points.iter().map(|p| p.value as f32).collect();
                        chart = chart.series_colored(&s.label, vals, palette[idx % palette.len()]);
                    }
                    // When multiple series have drastically different magnitudes (e.g. millicores vs bytes),
                    // normalize each series to 0..100% of its own peak so every trend curve stays visible.
                    let maxes: Vec<f64> = res
                        .series
                        .iter()
                        .take(4)
                        .map(|s| {
                            s.points
                                .iter()
                                .map(|p| p.value.abs())
                                .fold(0.0_f64, f64::max)
                        })
                        .collect();
                    let min_peak = maxes.iter().copied().fold(f64::INFINITY, f64::min);
                    let max_peak = maxes.iter().copied().fold(0.0_f64, f64::max);
                    if maxes.len() > 1 && min_peak > 0.0 && max_peak / min_peak > 20.0 {
                        let mut norm_chart = LineChart::new("promql-line-chart")
                            .label(tr(lang, "promql.chart_norm_label"))
                            .labels(labels)
                            .height(190.0)
                            .max_x_labels(6)
                            .format(|v| format!("{v:.0}%"));
                        for (idx, s) in res.series.iter().take(4).enumerate() {
                            let peak = maxes[idx].max(1e-9);
                            let vals: Vec<f32> = s
                                .points
                                .iter()
                                .map(|p| ((p.value / peak) * 100.0).clamp(0.0, 100.0) as f32)
                                .collect();
                            norm_chart = norm_chart.series_colored(
                                tr_fmt(lang, "promql.peak_norm", &[("label", &s.label)]),
                                vals,
                                palette[idx % palette.len()],
                            );
                        }
                        res_card = res_card.child(norm_chart.build(k));
                    } else {
                        res_card = res_card.child(chart.build(k));
                    }
                }
                content = content.child(res_card);
            } else {
                let is_connecting = cs.is_some_and(|c| {
                    matches!(c.entry.connection_state, ClusterConnectionState::Connecting)
                });
                if is_connecting {
                    content = content.child(skeleton_card(
                        ctx.reduced_motion,
                        theme,
                        tr(lang, "promql.loading"),
                    ));
                } else {
                    content = content.child(empty_state_with_action(
                        Some(&ICON_PULSE),
                        tr(lang, "promql.empty_title"),
                        tr(lang, "promql.empty_detail"),
                        Some(tr(lang, "promql.run")),
                        theme,
                        Some(move |s: &mut S, tx: &mut Tx| {
                            let q = s.gui().widgets.promql_query_edit.text.clone();
                            dispatch(s, tx, GuiAction::RunPromQlQuery(q));
                        }),
                    ));
                }
            }
        }
        PromQlSubTab::Alerts => {
            let alerts = cs.map(|c| c.prometheus_alerts.as_slice()).unwrap_or(&[]);
            let firing_count = alerts
                .iter()
                .filter(|a| a.state == PrometheusAlertState::Firing)
                .count();
            let pending_count = alerts
                .iter()
                .filter(|a| a.state == PrometheusAlertState::Pending)
                .count();
            let firing_s = firing_count.to_string();
            let pending_s = pending_count.to_string();
            let alerts_s = alerts.len().to_string();
            content = content
                .child(
                    kpi_strip(
                        &[
                            KpiItem {
                                key: "promql-alerts-kpi-total",
                                label: tr(lang, "alerts.title"),
                                value: &alerts_s,
                                value_color: Some(k.c.text_base),
                                active: false,
                            },
                            KpiItem {
                                key: "promql-alerts-kpi-firing",
                                label: tr(lang, "alerts.firing"),
                                value: &firing_s,
                                value_color: Some(if firing_count > 0 {
                                    theme.k8s.failed.fg
                                } else {
                                    theme.k8s.running.fg
                                }),
                                active: false,
                            },
                            KpiItem {
                                key: "promql-alerts-kpi-pending",
                                label: tr(lang, "alerts.pending"),
                                value: &pending_s,
                                value_color: Some(if pending_count > 0 {
                                    theme.k8s.pending.fg
                                } else {
                                    theme.k8s.running.fg
                                }),
                                active: false,
                            },
                        ],
                        theme,
                    )
                    .key("promql-alerts-kpi-strip"),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(lang, "alerts.title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "promql.refresh_alerts"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::RefreshPrometheusAlerts);
                                })
                                .build(k),
                        ),
                );
            if alerts.is_empty() {
                content = content.child(empty_state_with_action(
                    Some(&ICON_PULSE),
                    tr(lang, "promql.no_alerts_title"),
                    tr(lang, "promql.no_alerts_detail"),
                    Some(tr(lang, "promql.refresh_alerts")),
                    theme,
                    Some(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshPrometheusAlerts);
                    }),
                ));
            } else {
                for a in alerts {
                    let health = if a.severity.eq_ignore_ascii_case("critical") {
                        HealthLevel::Error
                    } else {
                        HealthLevel::Warning
                    };
                    content = content.child(
                        card_shell(theme)
                            .gap(5.0)
                            .child(
                                row()
                                    .w_full()
                                    .min_w(0.0)
                                    .gap(6.0)
                                    .flex_wrap()
                                    .shrink()
                                    .center_y()
                                    .child(ds_status_pill(
                                        &a.name,
                                        classify_status_glyph(&a.severity, health),
                                        theme.status_colors(&a.severity, health),
                                        theme,
                                    ))
                                    .child(chip_pill(alert_state_label(a.state, lang), theme))
                                    .child(chip_pill(&a.severity, theme)),
                            )
                            .child(
                                text(a.summary.clone())
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            ),
                    );
                }
            }
        }
        PromQlSubTab::KubeletStats => {
            let stats = cs.map(|c| c.kubelet_stats.as_slice()).unwrap_or(&[]);
            let cluster_metrics = cs.map(|c| c.metrics.as_slice()).unwrap_or(&[]);
            let single_node_view = stats.len() == 1;
            if let Some(nodes) = cs.and_then(|c| c.resources_by_kind.get("/v1/Node")) {
                let mut node_bar = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
                for n in nodes.iter().take(6) {
                    let node_name = n.key.name.clone();
                    node_bar = node_bar.child(
                        Button::new(tr_fmt(lang, "promql.fetch_node", &[("node", &n.key.name)]))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::FetchKubeletNodeStats(node_name.clone()),
                                );
                            })
                            .build(k),
                    );
                }
                content = content.child(node_bar);
            }

            if stats.is_empty() {
                content = content.child(empty_state_with_action(
                    Some(&ICON_PULSE),
                    tr(lang, "promql.no_kubelet_title"),
                    tr(lang, "promql.no_kubelet_detail"),
                    None,
                    theme,
                    None::<fn(&mut S, &mut Tx)>,
                ));
            } else {
                for st in stats {
                    let fs_pct = if st.fs_capacity_bytes > 0 {
                        (st.fs_used_bytes as f32 / st.fs_capacity_bytes as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let dcgm =
                        extract_node_dcgm_summary(cluster_metrics, &st.node_name, single_node_view);
                    let mut header_row = row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(st.node_name.clone())
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        )
                        .child(spacer())
                        .child(chip_pill(
                            &format_optional_cfs(lang, st.cpu_cfs_throttled_percent),
                            theme,
                        ))
                        .child(chip_pill(
                            &format_optional_psi(lang, "cpu", st.psi_cpu_some_avg10),
                            theme,
                        ))
                        .child(chip_pill(
                            &format_optional_psi(lang, "mem", st.psi_memory_some_avg10),
                            theme,
                        ))
                        .child(chip_pill(
                            &format_optional_psi(lang, "io", st.psi_io_some_avg10),
                            theme,
                        ));
                    if let Some(inode_pct) = st.inode_usage_percent() {
                        let (inode_glyph, inode_colors) = if inode_pct >= 90.0 {
                            (StatusGlyph::Diamond, theme.k8s.failed)
                        } else if inode_pct >= 75.0 {
                            (StatusGlyph::Triangle, theme.k8s.pending)
                        } else {
                            (StatusGlyph::CircleFilled, theme.k8s.running)
                        };
                        header_row = header_row.child(ds_status_pill(
                            &tr_fmt(
                                lang,
                                "promql.inodes_chip",
                                &[("pct", &format!("{inode_pct:.0}"))],
                            ),
                            inode_glyph,
                            inode_colors,
                            theme,
                        ));
                    }
                    if let Some(rlimit_pct) = st.rlimit_usage_percent() {
                        let (rlimit_glyph, rlimit_colors) = if rlimit_pct >= 90.0 {
                            (StatusGlyph::Diamond, theme.k8s.failed)
                        } else if rlimit_pct >= 75.0 {
                            (StatusGlyph::Triangle, theme.k8s.pending)
                        } else {
                            (StatusGlyph::CircleDashed, theme.k8s.neutral)
                        };
                        header_row = header_row.child(ds_status_pill(
                            &tr_fmt(
                                lang,
                                "promql.pids_chip",
                                &[
                                    ("cur", &st.rlimit_curproc.unwrap_or(0).to_string()),
                                    ("max", &st.rlimit_maxproc.unwrap_or(0).to_string()),
                                    ("pct", &format!("{rlimit_pct:.0}")),
                                ],
                            ),
                            rlimit_glyph,
                            rlimit_colors,
                            theme,
                        ));
                    }
                    if let Some(gpu_util) = dcgm.as_ref().and_then(|d| d.gpu_util_percent) {
                        header_row = header_row.child(chip_pill(
                            &tr_fmt(
                                lang,
                                "promql.gpu_util_chip",
                                &[("pct", &format!("{gpu_util:.0}"))],
                            ),
                            theme,
                        ));
                    }
                    let mut card = card_shell(theme).gap(8.0).child(header_row).child(
                        col()
                            .w_full()
                            .gap(3.0)
                            .child(
                                text(tr_fmt(
                                    lang,
                                    "promql.root_fs_line",
                                    &[
                                        ("used", &format_bytes(lang, st.fs_used_bytes)),
                                        ("cap", &format_bytes(lang, st.fs_capacity_bytes)),
                                        ("pct", &format!("{:.0}", fs_pct * 100.0)),
                                    ],
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            )
                            .child(Progress::new(Some(fs_pct)).build(k)),
                    );
                    if st.cpu_psi_full_avg10.is_some()
                        || st.mem_psi_full_avg10.is_some()
                        || st.net_rx_bytes.is_some()
                        || st.net_tx_bytes.is_some()
                    {
                        let mut diag_row = row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y();
                        if let Some(v) = st.cpu_psi_full_avg10 {
                            let (g, c) = if v >= 20.0 {
                                (StatusGlyph::Diamond, theme.k8s.failed)
                            } else if v >= 5.0 {
                                (StatusGlyph::Triangle, theme.k8s.pending)
                            } else {
                                (StatusGlyph::CircleDashed, theme.k8s.neutral)
                            };
                            diag_row = diag_row.child(ds_status_pill(
                                &tr_fmt(
                                    lang,
                                    "promql.cpu_psi_full",
                                    &[("val", &format!("{v:.2}"))],
                                ),
                                g,
                                c,
                                theme,
                            ));
                        }
                        if let Some(v) = st.mem_psi_full_avg10 {
                            let (g, c) = if v >= 20.0 {
                                (StatusGlyph::Diamond, theme.k8s.failed)
                            } else if v >= 5.0 {
                                (StatusGlyph::Triangle, theme.k8s.pending)
                            } else {
                                (StatusGlyph::CircleDashed, theme.k8s.neutral)
                            };
                            diag_row = diag_row.child(ds_status_pill(
                                &tr_fmt(
                                    lang,
                                    "promql.mem_psi_full",
                                    &[("val", &format!("{v:.2}"))],
                                ),
                                g,
                                c,
                                theme,
                            ));
                        }
                        if st.net_rx_bytes.is_some() || st.net_tx_bytes.is_some() {
                            let rx = format_bytes(lang, st.net_rx_bytes.unwrap_or(0));
                            let tx_b = format_bytes(lang, st.net_tx_bytes.unwrap_or(0));
                            let rx_err = st.net_rx_errors.unwrap_or(0);
                            let tx_err = st.net_tx_errors.unwrap_or(0);
                            let net_label = if rx_err > 0 || tx_err > 0 {
                                tr_fmt(
                                    lang,
                                    "promql.net_err_line",
                                    &[
                                        ("rx", &rx),
                                        ("tx", &tx_b),
                                        ("rx_err", &rx_err.to_string()),
                                        ("tx_err", &tx_err.to_string()),
                                    ],
                                )
                            } else {
                                tr_fmt(lang, "promql.net_line", &[("rx", &rx), ("tx", &tx_b)])
                            };
                            if rx_err > 0 || tx_err > 0 {
                                diag_row = diag_row.child(ds_status_pill(
                                    &net_label,
                                    StatusGlyph::Triangle,
                                    theme.k8s.pending,
                                    theme,
                                ));
                            } else {
                                diag_row = diag_row.child(chip_pill(&net_label, theme));
                            }
                        }
                        card = card.child(diag_row);
                    }
                    if let Some(ref gpu) = dcgm
                        && (gpu.fb_used_bytes.is_some() || gpu.fb_free_bytes.is_some())
                    {
                        let used = gpu.fb_used_bytes.unwrap_or(0);
                        let free = gpu.fb_free_bytes.unwrap_or(0);
                        let total = used.saturating_add(free);
                        let vram_pct = if total > 0 {
                            (used as f32 / total as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let label = if total > 0 {
                            tr_fmt(
                                lang,
                                "promql.gpu_vram_total",
                                &[
                                    ("used", &format_bytes(lang, used)),
                                    ("total", &format_bytes(lang, total)),
                                    ("pct", &format!("{:.0}", vram_pct * 100.0)),
                                ],
                            )
                        } else {
                            tr_fmt(
                                lang,
                                "promql.gpu_vram_used",
                                &[("used", &format_bytes(lang, used))],
                            )
                        };
                        card = card.child(
                            col()
                                .w_full()
                                .gap(3.0)
                                .child(text(label).font(k.ty.small).color(k.c.text_muted))
                                .child(Progress::new(Some(vram_pct)).build(k)),
                        );
                    }
                    for vol in &st.volumes {
                        let vpct = if vol.capacity_bytes > 0 {
                            (vol.used_bytes as f32 / vol.capacity_bytes as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        card = card.child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(8.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(chip_pill(
                                    &format!("{}/{}", vol.namespace, vol.pvc_name),
                                    theme,
                                ))
                                .child(
                                    text(format!(
                                        "{} / {} ({:.0}%)",
                                        format_bytes(lang, vol.used_bytes),
                                        format_bytes(lang, vol.capacity_bytes),
                                        vpct * 100.0
                                    ))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted),
                                ),
                        );
                    }
                    content = content.child(card);
                }
            }
        }
    }

    col()
        .key("promql-view")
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

fn sub_tab_btn<S: GuiHost>(label: &str, tab: PromQlSubTab, ctx: &ViewRenderCtx<'_, S>) -> El {
    let active = ctx.gui.promql_sub_tab == tab;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetPromQlSubTab(tab));
        })
        .build(&ctx.theme.kit)
}

fn format_optional_cfs(lang: Language, val: Option<f32>) -> String {
    match val {
        Some(v) if v.is_finite() => {
            tr_fmt(lang, "promql.cfs_throttle", &[("val", &format!("{v:.1}"))])
        }
        _ => tr(lang, "promql.cfs_throttle_na").to_owned(),
    }
}

fn format_optional_psi(lang: Language, kind: &str, val: Option<f32>) -> String {
    match val {
        Some(v) if v.is_finite() => tr_fmt(
            lang,
            "promql.psi_val",
            &[("kind", kind), ("val", &format!("{v:.2}"))],
        ),
        _ => tr_fmt(lang, "promql.psi_na", &[("kind", kind)]),
    }
}

/// Formats an epoch millisecond timestamp as UTC `HH:MM` for PromQL chart X-axis ticks (`T4-32`).
fn format_utc_hhmm(epoch_ms: i64) -> String {
    let hms = format_utc_hms(epoch_ms);
    hms.get(..5).unwrap_or("00:00").to_owned()
}

fn build_promql_x_labels(series: &[MetricsSeries]) -> Vec<String> {
    let longest = series.iter().max_by_key(|s| s.points.len());
    let Some(base) = longest else {
        return Vec::new();
    };
    let max_len = base.points.len();
    base.points
        .iter()
        .enumerate()
        .map(|(i, p)| {
            if p.timestamp_epoch_ms > 0 {
                format_utc_hhmm(p.timestamp_epoch_ms)
            } else {
                format!("-{}m", max_len.saturating_sub(1).saturating_sub(i))
            }
        })
        .collect()
}

fn cursor_btn<S: GuiHost>(label: &str, ts: Option<i64>, ctx: &ViewRenderCtx<'_, S>) -> El {
    let active = ctx.gui.synced_time_cursor_ms == ts;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetSyncedTimeCursor(ts));
        })
        .build(&ctx.theme.kit)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct NodeDcgmSummary {
    pub gpu_util_percent: Option<f32>,
    pub fb_used_bytes: Option<u64>,
    pub fb_free_bytes: Option<u64>,
}

fn latest_series_value(s: &MetricsSeries) -> Option<f64> {
    s.points.last().map(|p| p.value).filter(|v| v.is_finite())
}

fn collect_dcgm_prefix(
    metrics: &[MetricsSeries],
    prefix: &str,
    node_name: &str,
    single_node_view: bool,
) -> Vec<f64> {
    let matched: Vec<f64> = metrics
        .iter()
        .filter(|s| s.id.starts_with(prefix))
        .filter(|s| s.id.contains(node_name) || s.label.contains(node_name))
        .filter_map(latest_series_value)
        .collect();
    if !matched.is_empty() || !single_node_view {
        return matched;
    }
    metrics
        .iter()
        .filter(|s| s.id.starts_with(prefix))
        .filter_map(latest_series_value)
        .collect()
}

/// Aggregates live NVIDIA `dcgm-exporter` GPU utilization and framebuffer VRAM series
/// from `cs.metrics` for the given Kubelet node card (`F-04.4`).
pub(crate) fn extract_node_dcgm_summary(
    metrics: &[MetricsSeries],
    node_name: &str,
    single_node_view: bool,
) -> Option<NodeDcgmSummary> {
    let utils = collect_dcgm_prefix(
        metrics,
        "dcgm_gpu_utilization_percent:",
        node_name,
        single_node_view,
    );
    let used_vals = collect_dcgm_prefix(
        metrics,
        "dcgm_gpu_fb_used_bytes:",
        node_name,
        single_node_view,
    );
    let free_vals = collect_dcgm_prefix(
        metrics,
        "dcgm_gpu_fb_free_bytes:",
        node_name,
        single_node_view,
    );

    if utils.is_empty() && used_vals.is_empty() && free_vals.is_empty() {
        return None;
    }

    let gpu_util_percent = if utils.is_empty() {
        None
    } else {
        Some((utils.iter().sum::<f64>() / utils.len() as f64).clamp(0.0, 100.0) as f32)
    };
    let fb_used_bytes = if used_vals.is_empty() {
        None
    } else {
        Some(used_vals.iter().map(|v| v.max(0.0)).sum::<f64>().round() as u64)
    };
    let fb_free_bytes = if free_vals.is_empty() {
        None
    } else {
        Some(free_vals.iter().map(|v| v.max(0.0)).sum::<f64>().round() as u64)
    };

    Some(NodeDcgmSummary {
        gpu_util_percent,
        fb_used_bytes,
        fb_free_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{MetricPoint, MetricUnit, MetricsSourceKind};

    fn series(id: &str, label: &str, unit: MetricUnit, value: f64) -> MetricsSeries {
        MetricsSeries {
            id: id.to_owned(),
            label: label.to_owned(),
            unit,
            source: MetricsSourceKind::PrometheusProxy,
            points: vec![MetricPoint {
                timestamp_epoch_ms: 1_700_000_000_000,
                value,
            }],
        }
    }

    #[test]
    fn extract_node_dcgm_summary_matches_node_and_aggregates_gpus() {
        let metrics = vec![
            series(
                "dcgm_gpu_utilization_percent:prom:gpu-node-1-0",
                "dcgm_gpu_utilization_percent: gpu-node-1",
                MetricUnit::Percent,
                60.0,
            ),
            series(
                "dcgm_gpu_utilization_percent:prom:gpu-node-1-1",
                "dcgm_gpu_utilization_percent: gpu-node-1",
                MetricUnit::Percent,
                80.0,
            ),
            series(
                "dcgm_gpu_fb_used_bytes:prom:gpu-node-1",
                "dcgm_gpu_fb_used_bytes: gpu-node-1",
                MetricUnit::Bytes,
                16.0 * 1_073_741_824.0,
            ),
            series(
                "dcgm_gpu_fb_free_bytes:prom:gpu-node-1",
                "dcgm_gpu_fb_free_bytes: gpu-node-1",
                MetricUnit::Bytes,
                24.0 * 1_073_741_824.0,
            ),
        ];

        let s1 = extract_node_dcgm_summary(&metrics, "gpu-node-1", false).expect("dcgm present");
        assert_eq!(s1.gpu_util_percent, Some(70.0));
        assert_eq!(s1.fb_used_bytes, Some(16 * 1_073_741_824));
        assert_eq!(s1.fb_free_bytes, Some(24 * 1_073_741_824));

        // Multi-node view must not leak gpu-node-1 metrics onto cpu-node-2.
        assert!(extract_node_dcgm_summary(&metrics, "cpu-node-2", false).is_none());
        // Single-node view falls back cleanly when pod-grouped labels omit the node name.
        assert!(extract_node_dcgm_summary(&metrics, "gpu-node-1", true).is_some());
    }

    #[test]
    fn none_cfs_and_psi_render_as_na_and_x_labels_format_utc_hhmm() {
        assert_eq!(format_optional_cfs(Language::En, None), "CFS throttle N/A");
        assert_eq!(
            format_optional_cfs(Language::En, Some(12.5)),
            "CFS throttle 12.5%"
        );
        assert_eq!(
            format_optional_psi(Language::En, "cpu", None),
            "PSI cpu N/A"
        );
        assert_eq!(
            format_optional_psi(Language::En, "mem", Some(0.42)),
            "PSI mem 0.42"
        );
        assert_eq!(format_utc_hhmm(3_660_000), "01:01");
    }
}

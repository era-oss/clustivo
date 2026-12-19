//! Interactive PromQL Metrics Explorer, Active Alerts & Kubelet Node Stats (`F-10.4`, `F-10.5`, `F-10.7`, `F-10.8`).

use clustivo_i18n::{format_bytes, tr};
use clustivo_types::HealthLevel;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, LineChart, Progress, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, PromQlSubTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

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
        .child(sub_tab_btn("Explorer", PromQlSubTab::Explorer, ctx))
        .child(sub_tab_btn(
            &format!("Alerts ({})", cs.map_or(0, |c| c.prometheus_alerts.len())),
            PromQlSubTab::Alerts,
            ctx,
        ))
        .child(sub_tab_btn(
            "Kubelet / PSI / CFS",
            PromQlSubTab::KubeletStats,
            ctx,
        ));

    let header = view_header(
        tr(lang, "promql.title"),
        "Ad-hoc PromQL over API Proxy or external Prometheus/Mimir, Alerts, PSI/CFS & OOMKill stats",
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
            text("Time-Cursor Sync (Metrics ↔ Timeline ↔ Logs):")
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        )
        .child(chip_pill(
            &match gui.synced_time_cursor_ms {
                Some(ts) => format!("Pinned @{ts}"),
                None => "Live (now)".to_owned(),
            },
            theme,
        ))
        .child(cursor_btn("now", None, ctx))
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
                .label("PromQL Expression")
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
                .center_y()
                .child(query_input)
                .child(
                    Button::new(tr(lang, "promql.run"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let q = s.gui().widgets.promql_query_edit.text.clone();
                            dispatch(s, tx, GuiAction::RunPromQlQuery(q));
                        })
                        .build(k),
                )
                .child(
                    Button::new(if gui.promql_chart_table_view {
                        "Chart View"
                    } else {
                        "Table View"
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::TogglePromQlChartTableView);
                    })
                    .build(k)
                    .key("promql-table-toggle-btn"),
                );

            let mut snippets_bar = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text("promql.toml:")
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                );
            for snip in &gui.promql_snippets {
                let q = snip.query.clone();
                snippets_bar = snippets_bar.child(
                    Button::new(snip.name.clone())
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ApplyPromQlSnippet(q.clone()));
                        })
                        .build(k),
                );
            }

            content = content.child(query_bar).child(snippets_bar);

            if let Some(res) = cs.and_then(|c| c.promql_result.as_ref()) {
                let mut res_card = card_shell(theme).child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            text(format!("Result ({} series)", res.series.len()))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        )
                        .child(chip_pill(
                            if res.empty_samples {
                                "0 samples"
                            } else {
                                "live"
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
                                .gap(8.0)
                                .flex_wrap()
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
                                .child(status_pill(
                                    &format!("last {last}"),
                                    theme.k8s.running,
                                    theme,
                                )),
                        );
                    }
                } else {
                    let max_len = res.series.iter().map(|s| s.points.len()).max().unwrap_or(0);
                    let labels: Vec<String> = (0..max_len)
                        .map(|i| format!("-{}m", max_len.saturating_sub(1).saturating_sub(i)))
                        .collect();
                    let palette = [
                        k.c.text_accent,
                        theme.k8s.running.fg,
                        theme.k8s.pending.fg,
                        theme.k8s.terminating.fg,
                    ];
                    let mut chart = LineChart::new("promql-line-chart")
                        .label("PromQL query time series")
                        .labels(labels)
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
                        let norm_labels: Vec<String> = (0..max_len)
                            .map(|i| format!("-{}m", max_len.saturating_sub(1).saturating_sub(i)))
                            .collect();
                        let mut norm_chart = LineChart::new("promql-line-chart")
                            .label("PromQL query time series (normalized %)")
                            .labels(norm_labels)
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
                                format!("{} (peak-norm)", s.label),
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
                content = content.child(empty_state(
                    "Run a PromQL Query",
                    "Pick a saved snippet from promql.toml or enter an expression above.",
                    theme,
                ));
            }
        }
        PromQlSubTab::Alerts => {
            let alerts = cs.map(|c| c.prometheus_alerts.as_slice()).unwrap_or(&[]);
            content = content.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .center_y()
                    .child(
                        text(tr(lang, "alerts.title"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("Refresh Alerts")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RefreshPrometheusAlerts);
                            })
                            .build(k),
                    ),
            );
            if alerts.is_empty() {
                content = content.child(empty_state(
                    "No Active Alerts",
                    "Prometheus reported zero firing or pending alerts for this cluster.",
                    theme,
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
                                    .center_y()
                                    .child(status_pill(
                                        &a.name,
                                        theme.status_colors(&a.severity, health),
                                        theme,
                                    ))
                                    .child(chip_pill(&format!("{:?}", a.state), theme))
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
            if let Some(nodes) = cs.and_then(|c| c.resources_by_kind.get("/v1/Node")) {
                let mut node_bar = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
                for n in nodes.iter().take(6) {
                    let node_name = n.key.name.clone();
                    node_bar = node_bar.child(
                        Button::new(format!("Fetch {}", n.key.name))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                content = content.child(empty_state(
                    "No Kubelet Stats Loaded",
                    "Select a node above to poll root filesystem, PVC bytes/inodes, CPU CFS throttling & PSI contention.",
                    theme,
                ));
            } else {
                for st in stats {
                    let fs_pct = if st.fs_capacity_bytes > 0 {
                        (st.fs_used_bytes as f32 / st.fs_capacity_bytes as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let mut card = card_shell(theme)
                        .gap(8.0)
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .center_y()
                                .child(
                                    text(st.node_name.clone())
                                        .font(theme.ty_section)
                                        .color(k.c.text_base),
                                )
                                .child(spacer())
                                .child(chip_pill(
                                    &format!(
                                        "CFS throttle {:.1}%",
                                        st.cpu_cfs_throttled_percent.unwrap_or(0.0)
                                    ),
                                    theme,
                                ))
                                .child(chip_pill(
                                    &format!("PSI cpu {:.2}", st.psi_cpu_some_avg10.unwrap_or(0.0)),
                                    theme,
                                ))
                                .child(chip_pill(
                                    &format!(
                                        "PSI mem {:.2}",
                                        st.psi_memory_some_avg10.unwrap_or(0.0)
                                    ),
                                    theme,
                                ))
                                .child(chip_pill(
                                    &format!("PSI io {:.2}", st.psi_io_some_avg10.unwrap_or(0.0)),
                                    theme,
                                )),
                        )
                        .child(
                            col()
                                .w_full()
                                .gap(3.0)
                                .child(
                                    text(format!(
                                        "Root FS: {} / {} ({:.0}%)",
                                        format_bytes(lang, st.fs_used_bytes),
                                        format_bytes(lang, st.fs_capacity_bytes),
                                        fs_pct * 100.0
                                    ))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted),
                                )
                                .child(Progress::new(Some(fs_pct)).build(k)),
                        );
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetPromQlSubTab(tab));
        })
        .build(&ctx.theme.kit)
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetSyncedTimeCursor(ts));
        })
        .build(&ctx.theme.kit)
}

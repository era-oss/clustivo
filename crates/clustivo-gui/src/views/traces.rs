//! Local Opt-In OTLP gRPC + HTTP/JSON Receiver & Distributed Trace Waterfall View (`:traces`).
//!
//! Strict local-first safety:
//! - Receiver is **OFF by default** (zero listening sockets at app startup).
//! - Binds strictly `127.0.0.1` (never `0.0.0.0`) only when explicitly started.
//! - Configurable gRPC (`4317`) & HTTP (`4318`) ports, configurable ring cap, Clear, and JSON export.
//! - Interactive span waterfall bars colored by service/error + span detail panel + Pod/Service jump links.

use clustivo_i18n::tr;
use clustivo_types::{
    Language, OtlpReceiverConfig, TraceSpanStatus, TraceSummary, TraceWaterfallRow,
};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, kv_row, status_pill, view_header,
};

fn service_accent_color(service: &str, is_error: bool, theme: &ClustivoTheme) -> Color {
    if is_error {
        return theme.k8s.failed.fg;
    }
    let hash = service.bytes().fold(0_usize, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(b as usize)
    });
    theme.pod_colors[hash % theme.pod_colors.len()]
}

fn span_status_colors(status: TraceSpanStatus, theme: &ClustivoTheme) -> StateColors {
    match status {
        TraceSpanStatus::Error => theme.k8s.failed,
        TraceSpanStatus::Ok => theme.k8s.running,
        TraceSpanStatus::Unset => theme.k8s.neutral,
    }
}

fn format_ms(ms: f64) -> String {
    if ms >= 1000.0 {
        format!("{:.2}s", ms / 1000.0)
    } else if ms >= 10.0 {
        format!("{ms:.1}ms")
    } else {
        format!("{ms:.2}ms")
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let report = &gui.otlp_traces;
    let recv = &report.receiver;
    let ui = &gui.traces_ui;

    // Parse receiver config from text inputs safely
    let grpc_port = gui
        .widgets
        .traces_grpc_port_edit
        .text
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1024);
    let http_port = gui
        .widgets
        .traces_http_port_edit
        .text
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1024);
    let max_spans = gui
        .widgets
        .traces_max_spans_edit
        .text
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|&n| (100..=100_000).contains(&n))
        .unwrap_or(recv.max_spans.max(100));

    let ports_valid = grpc_port.is_some() && http_port.is_some() && grpc_port != http_port;
    let start_cfg = OtlpReceiverConfig {
        grpc_port: grpc_port.unwrap_or(4317),
        http_port: http_port.unwrap_or(4318),
        max_spans,
        max_traces: recv.max_traces.max(10),
    };
    let is_running = recv.running;

    let header_actions = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(
            Button::new(if is_running {
                tr(lang, "traces.stop_receiver")
            } else {
                tr(lang, "traces.start_receiver")
            })
            .variant(if is_running {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Submit
            })
            .control_size(ControlSize::Small)
            .disabled(!is_running && !ports_valid)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    if is_running {
                        GuiAction::StopOtlpReceiver
                    } else {
                        GuiAction::StartOtlpReceiver {
                            config: start_cfg.clone(),
                        }
                    },
                );
            })
            .build(k)
            .key("traces-receiver-toggle-btn"),
        )
        .child(
            Button::new(tr(lang, "traces.clear"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearOtlpTraces);
                })
                .build(k)
                .key("traces-clear-btn"),
        )
        .child(
            Button::new(tr(lang, "traces.export_json"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportOtlpTracesJson);
                })
                .build(k)
                .key("traces-export-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshOtlpTraces);
                })
                .build(k)
                .key("traces-refresh-btn"),
        );

    let mut root = col()
        .key("view-traces")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "traces.title"),
            tr(lang, "traces.subtitle"),
            Some(header_actions),
            theme,
        ));

    // Receiver Status & Loopback Port Configuration Card
    let mut recv_status_bar = row()
        .key("traces-receiver-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            if is_running {
                tr(lang, "traces.listening")
            } else {
                tr(lang, "traces.stopped")
            },
            if is_running {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(chip_pill(
            &format!("gRPC {}:{}", recv.bind_address, recv.grpc_port),
            theme,
        ))
        .child(chip_pill(
            &format!("HTTP {}:{}/v1/traces", recv.bind_address, recv.http_port),
            theme,
        ))
        .child(chip_pill(
            &format!("Buffer {}/{} spans", recv.buffered_spans, recv.max_spans),
            theme,
        ))
        .child(chip_pill(
            &format!(
                "gRPC req: {} · HTTP req: {} · Dropped: {}",
                recv.grpc_requests, recv.http_requests, recv.dropped_spans
            ),
            theme,
        ));

    if let Some(err) = &recv.last_error {
        recv_status_bar = recv_status_bar.child(status_pill(err, theme.k8s.failed, theme));
    }

    let recv_inputs = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            col()
                .w(150.0)
                .shrink_by(0.0)
                .gap(3.0)
                .child(
                    text("gRPC Port (127.0.0.1)")
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    TextInput::new(&gui.widgets.traces_grpc_port_edit)
                        .placeholder("4317")
                        .label("gRPC Port (127.0.0.1)")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.traces_grpc_port_edit)
                        .build(k)
                        .key("traces-grpc-port-input")
                        .w_full(),
                ),
        )
        .child(
            col()
                .w(150.0)
                .shrink_by(0.0)
                .gap(3.0)
                .child(
                    text("HTTP Port (127.0.0.1)")
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    TextInput::new(&gui.widgets.traces_http_port_edit)
                        .placeholder("4318")
                        .label("HTTP Port (127.0.0.1)")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.traces_http_port_edit)
                        .build(k)
                        .key("traces-http-port-input")
                        .w_full(),
                ),
        )
        .child(
            col()
                .w(140.0)
                .shrink_by(0.0)
                .gap(3.0)
                .child(
                    text("Ring Cap (spans)")
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    TextInput::new(&gui.widgets.traces_max_spans_edit)
                        .placeholder("5000")
                        .label("Ring Cap (spans)")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.traces_max_spans_edit)
                        .build(k)
                        .key("traces-max-spans-input")
                        .w_full(),
                ),
        );

    let mut recv_card = card_shell(theme)
        .key("traces-receiver-card")
        .gap(8.0)
        .child(recv_status_bar)
        .child(recv_inputs);
    if !ports_valid && !is_running {
        recv_card = recv_card.child(
            text("gRPC and HTTP ports must be distinct integers in 1024..=65535.")
                .font(k.ty.small)
                .color(theme.k8s.failed.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    // KPI Summary Strip
    let kpi_strip = row()
        .key("traces-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(kpi_chip(
            "Traces",
            &report.total_traces.to_string(),
            theme.k8s.neutral,
            theme,
        ))
        .child(kpi_chip(
            "Spans",
            &report.total_spans.to_string(),
            theme.k8s.neutral,
            theme,
        ))
        .child(kpi_chip(
            "Error Rate",
            &format!("{:.1}%", report.overall_error_rate_pct),
            if report.overall_error_rate_pct > 0.0 {
                theme.k8s.failed
            } else {
                theme.k8s.running
            },
            theme,
        ))
        .child(kpi_chip(
            "P50",
            &format_ms(report.p50_ms),
            theme.k8s.neutral,
            theme,
        ))
        .child(kpi_chip(
            "P95",
            &format_ms(report.p95_ms),
            theme.k8s.pending,
            theme,
        ))
        .child(kpi_chip(
            "P99",
            &format_ms(report.p99_ms),
            theme.k8s.pending,
            theme,
        ));

    // Filter Bar (Search + Service chips + Errors Only + Min Duration)
    let search_text = gui
        .widgets
        .traces_search_edit
        .text
        .trim()
        .to_ascii_lowercase();
    let mut filter_bar = row()
        .key("traces-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            TextInput::new(&gui.widgets.traces_search_edit)
                .placeholder(if lang == Language::Vi {
                    "Tìm trace ID, service, operation, pod..."
                } else {
                    "Filter trace ID, service, operation, pod..."
                })
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.traces_search_edit)
                .build(k)
                .key("traces-search-input")
                .w(230.0),
        )
        .child(
            Button::new(tr(lang, "traces.errors_only"))
                .variant(if ui.errors_only {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTracesErrorsOnly);
                })
                .build(k)
                .key("traces-errors-only-btn"),
        );

    for (label, min_ms) in [
        ("All dur", None),
        (">10ms", Some(10.0)),
        (">50ms", Some(50.0)),
        (">200ms", Some(200.0)),
    ] {
        let active = ui.min_duration_ms == min_ms;
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTracesMinDuration(min_ms));
                })
                .build(k),
        );
    }

    // Service Filter Pills
    let mut svc_bar = row()
        .key("traces-service-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "traces.all_services"))
                .variant(if ui.service_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTracesServiceFilter(None));
                })
                .build(k),
        );
    for svc in report.services.iter().take(10) {
        let active = ui.service_filter.as_deref() == Some(svc.as_str());
        let svc_owned = svc.clone();
        svc_bar = svc_bar.child(
            Button::new(svc.clone())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetTracesServiceFilter(Some(svc_owned.clone())),
                    );
                })
                .build(k),
        );
    }

    // Filter traces in memory
    let filtered_traces: Vec<&TraceSummary> = report
        .traces
        .iter()
        .filter(|t| {
            if ui.errors_only && !t.has_errors {
                return false;
            }
            if let Some(min_ms) = ui.min_duration_ms
                && t.duration_ms < min_ms
            {
                return false;
            }
            if let Some(ref svc) = ui.service_filter
                && !t.services.iter().any(|s| s == svc)
            {
                return false;
            }
            if !search_text.is_empty() {
                let hit = t.trace_id.to_ascii_lowercase().contains(&search_text)
                    || t.root_service.to_ascii_lowercase().contains(&search_text)
                    || t.root_operation.to_ascii_lowercase().contains(&search_text)
                    || t.services
                        .iter()
                        .any(|s| s.to_ascii_lowercase().contains(&search_text))
                    || t.waterfall.iter().any(|w| {
                        w.span
                            .k8s_pod_name
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&search_text))
                            || w.span
                                .operation_name
                                .to_ascii_lowercase()
                                .contains(&search_text)
                    });
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(recv_card)
        .child(kpi_strip)
        .child(filter_bar);
    if !report.services.is_empty() {
        body = body.child(svc_bar);
    }

    if filtered_traces.is_empty() {
        body = body.child(empty_state(
            tr(lang, "traces.empty_title"),
            tr(lang, "traces.empty_detail"),
            theme,
        ));
    } else {
        // Select active trace (explicit selection or first visible)
        let selected_trace = ui
            .selected_trace_id
            .as_deref()
            .and_then(|id| filtered_traces.iter().copied().find(|t| t.trace_id == id))
            .unwrap_or(filtered_traces[0]);

        // 1. Trace List Card
        let mut trace_list_card = card_shell(theme).key("traces-list-card").gap(6.0).child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .child(
                    text(format!("Traces ({})", filtered_traces.len()))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(
                    text("Click a trace to inspect span waterfall")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );

        for (idx, tr_item) in filtered_traces.iter().take(25).enumerate() {
            let is_sel = tr_item.trace_id == selected_trace.trace_id;
            let tid_owned = tr_item.trace_id.clone();
            let short_tid = if tr_item.trace_id.len() > 12 {
                &tr_item.trace_id[..12]
            } else {
                &tr_item.trace_id
            };
            let accent = service_accent_color(&tr_item.root_service, tr_item.has_errors, theme);
            let mut tr_row = row()
                .key(format!("trace-row-{idx}"))
                .role("button")
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(6.0)
                .gap(8.0)
                .radius(6.0)
                .center_y()
                .fill(if is_sel { k.c.layer_02 } else { k.c.layer_01 })
                .border(
                    if is_sel { 1.5 } else { 1.0 },
                    if is_sel {
                        k.c.text_accent
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectTrace(Some(tid_owned.clone())));
                })
                .child(
                    el().size(8.0, 8.0)
                        .radius(4.0)
                        .fill(accent)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(format!(
                                "{} · {}",
                                tr_item.root_service, tr_item.root_operation
                            ))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            text(format!(
                                "trace:{short_tid} · {} {} · {}",
                                tr_item.span_count,
                                if tr_item.span_count == 1 {
                                    "span"
                                } else {
                                    "spans"
                                },
                                tr_item.services.join(" → ")
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        ),
                );
            if tr_item.has_errors {
                tr_row = tr_row.child(status_pill(
                    &format!("{} err", tr_item.error_span_count),
                    theme.k8s.failed,
                    theme,
                ));
            }
            tr_row = tr_row.child(chip_pill(&format_ms(tr_item.duration_ms), theme));
            trace_list_card = trace_list_card.child(tr_row);
        }
        body = body.child(trace_list_card);

        // 2. Interactive Span Waterfall Card
        let selected_wf_row: &TraceWaterfallRow = ui
            .selected_span_id
            .as_deref()
            .and_then(|sid| {
                selected_trace
                    .waterfall
                    .iter()
                    .find(|w| w.span.span_id == sid)
            })
            .unwrap_or(&selected_trace.waterfall[0]);

        let mut wf_card = card_shell(theme)
            .key("traces-waterfall-card")
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(format!(
                            "Span Waterfall — {} ({})",
                            selected_trace.root_operation,
                            format_ms(selected_trace.duration_ms)
                        ))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    )
                    .child(spacer())
                    .child(chip_pill(
                        &format!("Trace ID: {}", selected_trace.trace_id),
                        theme,
                    )),
            )
            .child(h_divider(k.c.border_weak));

        for (sidx, wf) in selected_trace.waterfall.iter().take(60).enumerate() {
            let is_span_sel = wf.span.span_id == selected_wf_row.span.span_id;
            let sid_owned = wf.span.span_id.clone();
            let is_err = wf.span.status == TraceSpanStatus::Error;
            let bar_color = service_accent_color(&wf.span.service_name, is_err, theme);
            let indent_px = (wf.depth.min(6) as f32) * 14.0;

            let left_weight = wf.offset_pct.clamp(0.0, 96.0);
            let bar_weight = wf.width_pct.clamp(2.0, 100.0 - left_weight) as f32;
            let left_weight = left_weight as f32;
            let right_weight = (100.0 - left_weight - bar_weight).max(0.0);

            let mut timeline_track = row()
                .grow(1.0)
                .min_w(120.0)
                .h(18.0)
                .radius(4.0)
                .fill(k.c.layer_02)
                .center_y();
            if left_weight > 0.1 {
                timeline_track = timeline_track.child(el().grow(left_weight).h(1.0).a11y_hidden());
            }
            timeline_track = timeline_track.child(
                el().grow(bar_weight)
                    .h(12.0)
                    .radius(3.0)
                    .fill(bar_color)
                    .border(if wf.is_critical_path { 1.5 } else { 0.0 }, k.c.text_base)
                    .a11y_hidden(),
            );
            if right_weight > 0.1 {
                timeline_track = timeline_track.child(el().grow(right_weight).h(1.0).a11y_hidden());
            }

            let wf_row = row()
                .key(format!("trace-wf-row-{sidx}"))
                .role("button")
                .w_full()
                .min_w(0.0)
                .px(6.0)
                .py(5.0)
                .gap(8.0)
                .radius(5.0)
                .center_y()
                .fill(if is_span_sel {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(
                    if is_span_sel { 1.5 } else { 0.0 },
                    if is_span_sel {
                        k.c.text_accent
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectTraceSpan(Some(sid_owned.clone())));
                })
                .child(
                    row()
                        .w(240.0)
                        .shrink()
                        .min_w(120.0)
                        .gap(4.0)
                        .center_y()
                        .child(el().w(indent_px).h(1.0).shrink_by(0.0).a11y_hidden())
                        .child(
                            el().size(7.0, 7.0)
                                .radius(3.5)
                                .fill(bar_color)
                                .shrink_by(0.0)
                                .a11y_hidden(),
                        )
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .child(
                                    text(wf.span.operation_name.clone())
                                        .font(k.ty.small_medium)
                                        .color(if is_err {
                                            theme.k8s.failed.fg
                                        } else {
                                            k.c.text_base
                                        })
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(
                                    text(wf.span.service_name.clone())
                                        .font(theme.ty_overline)
                                        .color(k.c.text_muted)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                ),
                        ),
                )
                .child(timeline_track)
                .child(
                    text(format_ms(wf.span.duration_ms))
                        .w(64.0)
                        .shrink_by(0.0)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate(),
                );
            wf_card = wf_card.child(wf_row);
        }
        body = body.child(wf_card);

        // 3. Selected Span Detail Panel with Attributes, Events, and Pod/Service Jump Links
        let sp = &selected_wf_row.span;
        let mut jump_bar = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(
                match sp.status {
                    TraceSpanStatus::Error => "ERROR",
                    TraceSpanStatus::Ok => "OK",
                    TraceSpanStatus::Unset => "UNSET",
                },
                span_status_colors(sp.status, theme),
                theme,
            ))
            .child(chip_pill(sp.kind.label(), theme))
            .child(chip_pill(
                &format!(
                    "Total {} · Self {}",
                    format_ms(sp.duration_ms),
                    format_ms(selected_wf_row.self_duration_ms)
                ),
                theme,
            ));

        if selected_wf_row.is_critical_path {
            jump_bar = jump_bar.child(status_pill("Critical Path", theme.k8s.pending, theme));
        }

        if let Some(pod_name) = sp.k8s_pod_name.clone() {
            let ns_opt = sp.k8s_namespace.clone();
            jump_bar = jump_bar.child(
                Button::new(format!("Jump to Pod: {pod_name}"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::JumpToTraceResource {
                                kind: "Pod".to_owned(),
                                namespace: ns_opt.clone(),
                                name: pod_name.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("traces-jump-pod-btn"),
            );
        }
        if let Some(svc_name) = sp.k8s_service_name.clone() {
            let ns_opt = sp.k8s_namespace.clone();
            jump_bar = jump_bar.child(
                Button::new(format!("Jump to Service: {svc_name}"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::JumpToTraceResource {
                                kind: "Service".to_owned(),
                                namespace: ns_opt.clone(),
                                name: svc_name.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("traces-jump-service-btn"),
            );
        }

        let mut detail_card = card_shell(theme)
            .key("traces-span-detail-card")
            .gap(6.0)
            .child(
                text(format!(
                    "Span Detail: {} ({})",
                    sp.operation_name, sp.service_name
                ))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
            )
            .child(jump_bar)
            .child(h_divider(k.c.border_weak))
            .child(kv_row("Span ID", &sp.span_id, theme));

        if let Some(ref parent) = sp.parent_span_id {
            detail_card = detail_card.child(kv_row("Parent Span", parent, theme));
        }
        if let Some(ref msg) = sp.status_message {
            detail_card = detail_card.child(kv_row("Status Msg", msg, theme));
        }
        for (ak, av) in &sp.attributes {
            detail_card = detail_card.child(kv_row(ak, av, theme));
        }
        for (rk, rv) in &sp.resource_attributes {
            detail_card = detail_card.child(kv_row(&format!("res.{rk}"), rv, theme));
        }

        if !sp.events.is_empty() {
            detail_card = detail_card.child(h_divider(k.c.border_weak)).child(
                text(format!("Events ({})", sp.events.len()))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
            for ev in &sp.events {
                let attrs_inline = ev
                    .attributes
                    .iter()
                    .map(|(ek, evv)| format!("{ek}={evv}"))
                    .collect::<Vec<_>>()
                    .join(" · ");
                detail_card = detail_card.child(kv_row(&ev.name, &attrs_inline, theme));
            }
        }
        body = body.child(detail_card);
    }

    let scroll = col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k);

    root = root.child(scroll);
    root
}

fn kpi_chip(label: &str, value: &str, colors: StateColors, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    col()
        .shrink_by(0.0)
        .px(10.0)
        .py(6.0)
        .gap(2.0)
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, colors.border)
        .child(text(label).font(theme.ty_overline).color(k.c.text_muted))
        .child(text(value).font(theme.ty_mono_num).color(colors.fg))
}

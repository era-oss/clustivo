//! Stern-Style Multi-Pod Streaming Logs Dock view (`F-07.1` – `F-07.3`):
//! - Color-coded pod/container badges, ANSI SGR spans, severity filters, rollout-watching toggle
//! - Include & Exclude regex filter inputs + relative `since` picker (`5m`, `15m`, `1h`, `24h`)
//! - Click-to-inspect Pretty-Printed JSON Log Side Drawer (`F-07.2`)
//! - Real Copy Raw Lines Only button & atomic File Save export (`F-07.3`)

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{LogLine, LogSeverity};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, LogSearchMode, parse_log_timestamp_epoch_ms};
use crate::views::{ViewRenderCtx, chip_pill, empty_state, h_divider, status_pill};

fn sgr_rgb(rgb: [u8; 3]) -> Color {
    Color {
        r: rune::theme::srgb_decode(rgb[0] as f32 / 255.0),
        g: rune::theme::srgb_decode(rgb[1] as f32 / 255.0),
        b: rune::theme::srgb_decode(rgb[2] as f32 / 255.0),
        a: 1.0,
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let logs = &gui.logs;

    let search = TextInput::new(&gui.widgets.log_search_edit)
        .placeholder(match logs.search_mode {
            LogSearchMode::Substring => "Include (substr)…",
            LogSearchMode::Regex => "Include (/regex/)…",
            LogSearchMode::Fuzzy => "Include (fuzzy)…",
        })
        .label("Log Include Filter")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.log_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.log_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetLogSearch(val));
        })
        .build(k)
        .w(140.0);

    let exclude = TextInput::new(&gui.widgets.log_exclude_edit)
        .placeholder(tr(lang, "logs.exclude_regex"))
        .label("Log Exclude Filter")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.log_exclude_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.log_exclude_edit.text.clone();
            dispatch(s, tx, GuiAction::SetLogExclude(val));
        })
        .build(k)
        .key("logs-exclude-input")
        .w(130.0);

    let mut toolbar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(if logs.target_label.is_empty() {
                tr(lang, "nav.logs").to_owned()
            } else {
                format!("Logs: {}", logs.target_label)
            })
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        );

    if logs.total_matching_pods > 0 {
        let cap = tr_fmt(
            lang,
            "logs.streams_capped",
            &[
                ("active", &logs.active_pod_count.to_string()),
                ("total", &logs.total_matching_pods.to_string()),
            ],
        );
        toolbar = toolbar.child(chip_pill(&cap, theme));
    }

    // Severity filter pills
    let sev_buttons = [
        (None, "All"),
        (Some(LogSeverity::Error), "ERROR"),
        (Some(LogSeverity::Warn), "WARN"),
        (Some(LogSeverity::Info), "INFO"),
    ];
    for (sev, label) in sev_buttons {
        let active = logs.severity_filter == sev;
        toolbar = toolbar.child(
            Button::new(label)
                .variant(if active {
                    if sev == Some(LogSeverity::Error) {
                        ButtonVariant::Danger
                    } else {
                        ButtonVariant::Submit
                    }
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLogSeverityFilter(sev));
                })
                .build(k),
        );
    }

    // Relative `since` picker (`All`, `5m`, `15m`, `1h`, `24h`)
    let since_opts: &[(Option<i64>, &str)] = &[
        (None, "Since:All"),
        (Some(300), "5m"),
        (Some(900), "15m"),
        (Some(3600), "1h"),
        (Some(86400), "24h"),
    ];
    for (secs, label) in since_opts {
        let active = logs.since_seconds == *secs;
        let val = *secs;
        toolbar = toolbar.child(
            Button::new(*label)
                .variant(if active {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLogSinceSeconds(val));
                })
                .build(k),
        );
    }

    toolbar = toolbar
        .child(spacer())
        .child(search)
        .child(exclude)
        .child(
            Button::new(logs.search_mode.label())
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CycleLogSearchMode);
                })
                .build(k),
        )
        .child(
            Button::new(if logs.watch_rollout {
                "Rollout ●"
            } else {
                "Rollout"
            })
            .variant(if logs.watch_rollout {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleLogWatchRollout);
            })
            .build(k)
            .key("logs-watch-rollout-btn"),
        )
        .child(
            Button::new(if logs.follow { "Follow ●" } else { "Paused" })
                .variant(if logs.follow {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogFollow);
                })
                .build(k)
                .key("logs-follow-btn"),
        )
        .child(
            Button::new("Stop")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(logs.active_stream_id.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StopLogStream);
                })
                .build(k)
                .key("logs-stop-stream-btn"),
        )
        .child(
            Button::new("Prev")
                .variant(if logs.previous {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogPrevious);
                })
                .build(k),
        )
        .child(
            Button::new("TS")
                .variant(if logs.timestamps {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogTimestamps);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "logs.wrap"))
                .variant(if logs.wrap {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogWrap);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "logs.copy_raw"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyRawLogs);
                })
                .build(k)
                .key("logs-copy-raw-btn"),
        )
        .child(
            Button::new("Save File")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportLogs);
                })
                .build(k)
                .key("logs-export-file-btn"),
        );

    let query = logs.search_query.trim().to_ascii_lowercase();
    let exclude_q = logs.exclude_query.trim().to_ascii_lowercase();
    let cursor_ms = gui.synced_time_cursor_ms;
    let mut lines_col = col().w_full().min_w(0.0).padding(8.0).gap(2.0);
    let mut shown = 0usize;
    let mut cursor_matched = 0usize;
    let total_lines = logs.lines.len();

    for line in logs.lines.iter().rev().take(250).rev() {
        let line_ts_ms = line
            .timestamp_rfc3339
            .as_deref()
            .and_then(parse_log_timestamp_epoch_ms);
        let near_cursor = match (cursor_ms, line_ts_ms) {
            (Some(c), Some(t)) => (t - c).abs() <= 60_000,
            _ => false,
        };
        if near_cursor {
            cursor_matched += 1;
        }
        if logs.time_cursor_filter_active && cursor_ms.is_some() && !near_cursor {
            continue;
        }
        if let Some(sev_filter) = logs.severity_filter {
            let matches_sev = match sev_filter {
                LogSeverity::Error => {
                    matches!(line.severity, LogSeverity::Error | LogSeverity::Fatal)
                }
                LogSeverity::Warn => line.severity == LogSeverity::Warn,
                LogSeverity::Info => matches!(
                    line.severity,
                    LogSeverity::Info | LogSeverity::Debug | LogSeverity::Trace
                ),
                other => line.severity == other,
            };
            if !matches_sev {
                continue;
            }
        }
        if !query.is_empty() && !matches_query(line, &query, logs.search_mode) {
            continue;
        }
        if !exclude_q.is_empty() && matches_query(line, &exclude_q, LogSearchMode::Regex) {
            continue;
        }
        shown += 1;

        let pod_color = theme.pod_colors[(line.pod_color_index as usize) % theme.pod_colors.len()];
        let badge_colors = rune_kit::StateColors {
            bg: pod_color.alpha(0.14),
            fg: pod_color,
            border: pod_color.alpha(0.38),
            icon: pod_color,
        };

        let mut r = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .radius(4.0)
            .opacity(if line.pod_terminated { 0.55 } else { 1.0 });
        if near_cursor {
            r = r
                .px(4.0)
                .py(1.0)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border);
        }

        if logs.timestamps
            && let Some(ts) = &line.timestamp_rfc3339
        {
            let short_ts = ts.get(11..19).unwrap_or(ts.as_str());
            if let Some(parsed_ms) = line_ts_ms {
                r = r.child(
                    text(short_ts.to_owned())
                        .role("button")
                        .label(format!("Pin time cursor {short_ts}"))
                        .font(theme.ty_mono_num)
                        .color(if near_cursor {
                            k.c.info.fg
                        } else {
                            k.c.text_faint
                        })
                        .shrink_by(0.0)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetSyncedTimeCursor(Some(parsed_ms)));
                        }),
                );
            } else {
                r = r.child(
                    text(short_ts.to_owned())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_faint)
                        .shrink_by(0.0),
                );
            }
        }

        let pod_badge_text = if line.pod_terminated {
            format!("{}/{} [term]", line.pod_name, line.container_name)
        } else {
            format!("{}/{}", line.pod_name, line.container_name)
        };
        r = r.child(status_pill(&pod_badge_text, badge_colors, theme));

        let looks_json = line.is_json
            || (line.plain_text.trim_start().starts_with('{')
                && line.plain_text.trim_end().ends_with('}'));
        if looks_json {
            let raw_json_text = line.plain_text.clone();
            r = r.child(
                Button::new("JSON")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        let pretty = serde_json::from_str::<serde_json::Value>(&raw_json_text)
                            .and_then(|v| serde_json::to_string_pretty(&v))
                            .unwrap_or_else(|_| raw_json_text.clone());
                        dispatch(s, tx, GuiAction::SelectLogJsonLine(Some(pretty)));
                    })
                    .build(k),
            );
        }

        let msg_el = render_ansi_line(line, logs.wrap, theme);
        r = r.child(msg_el);

        lines_col = lines_col.child(r);
    }

    let notices_bar = if logs.notices.is_empty() {
        None
    } else {
        Some(
            row()
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(4.0)
                .gap(6.0)
                .flex_wrap()
                .fill(theme.k8s.pending.bg)
                .child(
                    text(logs.notices.join("  •  "))
                        .font(k.ty.small)
                        .color(theme.k8s.pending.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
    };

    let log_stream_pane = if shown == 0 {
        empty_state(
            "No Matching Log Lines",
            "Press `l` on any Pod or Deployment (or relax severity/include/exclude filters) to tail Stern multi-pod logs.",
            theme,
        )
    } else {
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: logs.follow,
            })
            .child(lines_col)
            .scroll_bar(k)
    };

    // Click-to-inspect Pretty-Printed JSON Log Side Drawer (`F-07.2`)
    let body = if logs.json_drawer_open
        && let Some(pretty_json) = &logs.selected_json_line
    {
        let copy_json = pretty_json.clone();
        let json_drawer = col()
            .key("logs-json-drawer")
            .w(320.0)
            .h_full()
            .min_w(220.0)
            .min_h(0.0)
            .fill(k.c.layer_01)
            .child(
                row()
                    .w_full()
                    .px(10.0)
                    .py(6.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text("JSON Log Inspector")
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("Copy")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: "JSON Log".to_owned(),
                                        text: copy_json.clone(),
                                        sensitive: false,
                                    },
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectLogJsonLine(None));
                            })
                            .build(k),
                    ),
            )
            .child(h_divider(k.c.border_weak))
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .padding(8.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        CodeView::new(pretty_json)
                            .language("json")
                            .line_numbers(true)
                            .build(k),
                    )
                    .scroll_bar(k),
            );

        row()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .child(log_stream_pane)
            .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden())
            .child(json_drawer)
    } else {
        log_stream_pane
    };

    let footer = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(3.0)
        .gap(8.0)
        .center_y()
        .fill(k.c.bg_deep)
        .child(
            text(format!("Showing {shown} / {total_lines} buffered lines"))
                .font(theme.ty_overline)
                .color(k.c.text_faint)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(spacer())
        .child(chip_pill(
            if logs.previous {
                "previous container"
            } else {
                "current container"
            },
            theme,
        ));

    let mut root = col()
        .key("logs-dock-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(toolbar)
        .child(h_divider(k.c.border_weak));

    // Synchronized Time-Cursor Log Sync bar (`F-10.8`)
    if let Some(c_ms) = cursor_ms {
        let secs = c_ms / 1_000;
        let sync_bar = row()
            .key("logs-time-cursor-sync-bar")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(4.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .child(status_pill("Time-Cursor Sync", k.c.info, theme))
            .child(chip_pill(&format!("epoch {secs}s"), theme))
            .child(chip_pill(
                &format!("{cursor_matched} lines within ±60s"),
                theme,
            ))
            .child(spacer())
            .child(
                Button::new(if logs.time_cursor_filter_active {
                    "Filter ±60s ●"
                } else {
                    "Filter ±60s"
                })
                .variant(if logs.time_cursor_filter_active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogTimeCursorFilter);
                })
                .build(k)
                .key("logs-time-cursor-filter-btn"),
            )
            .child(
                Button::new("Clear Cursor")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetSyncedTimeCursor(None));
                    })
                    .build(k)
                    .key("logs-time-cursor-clear-btn"),
            );
        root = root.child(sync_bar);
    }

    if let Some(nb) = notices_bar {
        root = root.child(nb);
    }
    root.child(body)
        .child(h_divider(k.c.border_muted))
        .child(footer)
}

fn render_ansi_line(line: &LogLine, wrap: bool, theme: &crate::theme::ClustivoTheme) -> El {
    let k = &theme.kit;
    let default_color = match line.severity {
        LogSeverity::Error | LogSeverity::Fatal => theme.k8s.failed.fg,
        LogSeverity::Warn => theme.k8s.pending.fg,
        LogSeverity::Debug | LogSeverity::Trace => k.c.text_muted,
        LogSeverity::Info => k.c.text_base,
    };

    if line.spans.is_empty() {
        let el_t = text(line.plain_text.clone())
            .font(theme.ty_mono_code)
            .color(default_color)
            .selectable(true);
        return if wrap {
            el_t.wrap().grow(1.0).min_w(0.0)
        } else {
            el_t.truncate().grow(1.0).min_w(0.0)
        };
    }

    let mut span_row = row().grow(1.0).min_w(0.0).center_y();
    if wrap {
        span_row = span_row.flex_wrap();
    }
    let bytes_len = line.plain_text.len();
    for sp in &line.spans {
        let start = sp.start.min(bytes_len);
        let end = sp.end.min(bytes_len);
        if start >= end {
            continue;
        }
        let Some(slice) = line.plain_text.get(start..end) else {
            continue;
        };
        let fg = sp.fg_rgb.map(sgr_rgb).unwrap_or(default_color);
        let mut t = text(slice.to_owned())
            .font(theme.ty_mono_code)
            .color(fg)
            .selectable(true);
        if sp.dim {
            t = t.opacity(0.65);
        }
        span_row = span_row.child(t);
    }
    span_row
}

fn matches_query(line: &LogLine, query_lower: &str, mode: LogSearchMode) -> bool {
    let haystack = format!(
        "{} {} {}",
        line.pod_name, line.container_name, line.plain_text
    )
    .to_ascii_lowercase();
    match mode {
        LogSearchMode::Substring | LogSearchMode::Regex => {
            if query_lower.contains('|') {
                query_lower
                    .split('|')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .any(|p| haystack.contains(p))
            } else {
                haystack.contains(query_lower)
            }
        }
        LogSearchMode::Fuzzy => {
            let mut chars = haystack.chars();
            query_lower.chars().all(|needle| chars.any(|c| c == needle))
        }
    }
}

//! Stern-Style Multi-Pod Streaming Logs Dock view with color-coded pod/container badges,
//! ANSI SGR spans, severity filters, substring/regex/fuzzy search mode, and export action.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{LogLine, LogSeverity};
use rune::{Color, El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, LogSearchMode};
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
            LogSearchMode::Substring => "Filter logs (substr)…",
            LogSearchMode::Regex => "Filter logs (/regex/)…",
            LogSearchMode::Fuzzy => "Filter logs (fuzzy)…",
        })
        .label("Log Search")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.log_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.log_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetLogSearch(val));
        })
        .build(k)
        .w(168.0);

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

    toolbar = toolbar
        .child(spacer())
        .child(search)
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
                .build(k),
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
            Button::new("Export")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportLogs);
                })
                .build(k),
        );

    let query = logs.search_query.trim().to_ascii_lowercase();
    let mut lines_col = col().w_full().min_w(0.0).padding(8.0).gap(2.0);
    let mut shown = 0usize;
    let total_lines = logs.lines.len();

    for line in logs.lines.iter().rev().take(250).rev() {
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
            .opacity(if line.pod_terminated { 0.55 } else { 1.0 });

        if logs.timestamps
            && let Some(ts) = &line.timestamp_rfc3339
        {
            let short_ts = ts.get(11..19).unwrap_or(ts.as_str());
            r = r.child(
                text(short_ts.to_owned())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_faint)
                    .shrink_by(0.0),
            );
        }

        let pod_badge_text = if line.pod_terminated {
            format!("{}/{} [term]", line.pod_name, line.container_name)
        } else {
            format!("{}/{}", line.pod_name, line.container_name)
        };
        r = r.child(status_pill(&pod_badge_text, badge_colors, theme));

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

    let body = if shown == 0 {
        empty_state(
            "No Matching Log Lines",
            "Press `l` on any Pod or Deployment (or relax severity/search filters) to tail Stern multi-pod logs.",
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
            // Simple token/alternation matcher supporting `foo|bar` regex-style patterns without panics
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

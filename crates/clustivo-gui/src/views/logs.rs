//! Stern-Style Multi-Pod Streaming Logs Dock & Pop-Out Modal view (`F-07.1` – `F-07.3`):
//! - Clean 2-row toolbar: Target badge + Container selector + Init Containers + Follow/Timestamps/Previous/Tail/Since + Pop-Out Modal (`⤢`) / Dock to Bottom (`⤓`) + Max on Row 1
//! - Include search + mode + collapsible Exclude + live Severity count pills + Wrap/Copy/Export/Clear on Row 2
//! - Color-coded pod/container badges, ANSI SGR spans, rollout-watching toggle, click-to-inspect JSON Side Drawer

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{LogLine, LogSeverity};
use regex::{Regex, RegexBuilder};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{
    GuiAction, LogSearchMode, LogsPresentationMode, format_utc_hms, parse_log_timestamp_epoch_ms,
};
use crate::views::{ViewRenderCtx, chip_pill, empty_state, h_divider, status_pill};

/// Rendering context for the shared multi-mode Log Viewer (`inspector-and-logs-ux-redesign.md` §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogsRenderMode {
    Docked,
    Modal,
}

fn sgr_rgb(rgb: [u8; 3]) -> Color {
    Color {
        r: rune::theme::srgb_decode(rgb[0] as f32 / 255.0),
        g: rune::theme::srgb_decode(rgb[1] as f32 / 255.0),
        b: rune::theme::srgb_decode(rgb[2] as f32 / 255.0),
        a: 1.0,
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    render_with_mode(ctx, LogsRenderMode::Docked)
}

/// Lightweight placeholder rendered in the Bottom Dock's `Logs` tab while `logs-modal` is popped
/// out, ensuring zero duplicate `logs-dock-view` / `TextEdit` widget keys.
pub fn render_popped_out_placeholder<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    col()
        .key("logs-dock-popped-out-placeholder")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .center()
        .gap(8.0)
        .padding(16.0)
        .child(
            text(tr(lang, "logs.popped_out_notice"))
                .font(theme.ty_section)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            Button::new(format!("⤓ {}", tr(lang, "logs.dock_to_bottom")))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
                    );
                })
                .build(k)
                .key("logs-placeholder-dock-back-btn")
                .label(tr(lang, "logs.dock_to_bottom")),
        )
}

/// Renders the full streaming log viewer either inside the resizable Bottom Dock (`Docked`)
/// or inside the wide Pop-Out Log Modal (`Modal`) with zero stream reconnects.
pub fn render_with_mode<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, mode: LogsRenderMode) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let logs = &gui.logs;

    let is_streaming = logs.active_stream_id.is_some();
    let is_workload_target = logs
        .last_stream_key
        .as_ref()
        .is_some_and(|k_ref| k_ref.kind.kind != "Pod");
    let active_tail_limit = logs.tail_limit.clamp(50, 5_000);

    // Precompute live severity counts across buffered lines for Row 2 pills
    let mut err_count = 0usize;
    let mut warn_count = 0usize;
    for line in &logs.lines {
        match line.severity {
            LogSeverity::Error | LogSeverity::Fatal => err_count += 1,
            LogSeverity::Warn => warn_count += 1,
            _ => {}
        }
    }

    // =========================================================================
    // Row 1: Target Badge + Container Picker + Init Containers + Stream Controls + Mode Switch
    // =========================================================================
    let target_title = if logs.target_label.is_empty() {
        tr(lang, "nav.logs").to_owned()
    } else {
        logs.target_label.clone()
    };

    let mut row1 = row()
        .key("logs-toolbar-row1")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01);

    if is_streaming {
        row1 = row1.child(
            el().size(7.0, 7.0)
                .radius(3.5)
                .fill(theme.k8s.running.fg)
                .a11y_hidden(),
        );
    }

    row1 = row1.child(
        text(target_title)
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0)
            .max_w(240.0),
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
        row1 = row1.child(chip_pill(&cap, theme));
    }

    // Container selector cycling All -> each Pod container (`BUG-P2-06` / `§3.4`)
    if !logs.available_containers.is_empty() {
        let current_label = match &logs.selected_container {
            None => tr(lang, "logs.all_containers").to_owned(),
            Some(sel) => {
                if let Some(opt) = logs.available_containers.iter().find(|c| &c.name == sel) {
                    if opt.is_sidecar {
                        format!("{} [sidecar]", opt.name)
                    } else if opt.is_init {
                        format!("{} [init]", opt.name)
                    } else {
                        opt.name.clone()
                    }
                } else {
                    sel.clone()
                }
            }
        };
        let mut cycle_list: Vec<Option<String>> = vec![None];
        for opt in &logs.available_containers {
            cycle_list.push(Some(opt.name.clone()));
        }
        let next_container = cycle_list
            .iter()
            .position(|c| c == &logs.selected_container)
            .map(|idx| cycle_list[(idx + 1) % cycle_list.len()].clone())
            .unwrap_or(None);
        row1 = row1.child(
            Button::new(format!("{current_label} ▾"))
                .variant(if logs.selected_container.is_some() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLogContainer(next_container.clone()));
                })
                .build(k)
                .key("logs-container-select-btn"),
        );
    }

    // Init Containers toggle (`BUG-P2-06`)
    row1 = row1.child(
        Button::new(if logs.include_init_containers {
            format!("{} ●", tr(lang, "logs.init_containers"))
        } else {
            tr(lang, "logs.init_containers").to_owned()
        })
        .variant(if logs.include_init_containers {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleLogInitContainers);
        })
        .build(k)
        .key("logs-init-containers-btn"),
    );

    // Follow, Timestamps, Previous
    row1 = row1
        .child(
            Button::new(if logs.follow {
                format!("{} ●", tr(lang, "logs.follow"))
            } else {
                tr(lang, "logs.follow").to_owned()
            })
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
            Button::new(tr(lang, "logs.timestamps"))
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
            Button::new(tr(lang, "logs.previous"))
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
        );

    // Tail window selector (`Tail: 200 / 1k / 5k`) backed by `LogDockState::tail_limit` (`BUG-P2-12`)
    let tail_opts: &[(usize, &str)] = &[(200, "Tail:200"), (1_000, "1k"), (5_000, "5k")];
    for &(limit, label) in tail_opts {
        let active = active_tail_limit == limit;
        row1 = row1.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLogTailLimit(limit));
                })
                .build(k)
                .key(format!("logs-tail-{limit}")),
        );
    }

    // Compact `Since` cycle (`Since:All`, `5m`, `15m`, `1h`, `24h`)
    let since_opts: &[(Option<i64>, &str)] = &[
        (None, "Since:All"),
        (Some(300), "Since:5m"),
        (Some(900), "Since:15m"),
        (Some(3600), "Since:1h"),
        (Some(86400), "Since:24h"),
    ];
    let cur_since_idx = since_opts
        .iter()
        .position(|(secs, _)| *secs == logs.since_seconds)
        .unwrap_or(0);
    let since_label = since_opts[cur_since_idx].1;
    let next_since = since_opts[(cur_since_idx + 1) % since_opts.len()].0;
    row1 = row1.child(
        Button::new(format!("{since_label} ▾"))
            .variant(if logs.since_seconds.is_some() {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetLogSinceSeconds(next_since));
            })
            .build(k)
            .key("logs-since-cycle-btn"),
    );

    if is_workload_target || logs.last_stream_key.is_none() {
        row1 = row1.child(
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
        );
    }

    row1 = row1
        .child(spacer())
        .child(
            Button::new(tr(lang, "ai.analyze_logs"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(logs.lines.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AskAiAboutLogs);
                })
                .build(k)
                .key("logs-ask-ai-btn"),
        )
        .child(
            Button::new("Stop")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(!is_streaming)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StopLogStream);
                })
                .build(k)
                .key("logs-stop-stream-btn"),
        );

    match mode {
        LogsRenderMode::Docked => {
            row1 = row1
                .child(
                    Button::new(format!("⤢ {}", tr(lang, "logs.pop_out_modal")))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetLogsPresentation(LogsPresentationMode::Modal),
                            );
                        })
                        .build(k)
                        .key("logs-pop-out-modal-btn")
                        .label(tr(lang, "logs.pop_out_modal")),
                )
                .child(
                    Button::new(if gui.bottom_dock_maximized {
                        format!("▼ {}", tr(lang, "dock.restore"))
                    } else {
                        format!("▲ {}", tr(lang, "dock.maximize"))
                    })
                    .variant(if gui.bottom_dock_maximized {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleBottomDockMaximize);
                    })
                    .build(k)
                    .key("logs-dock-max-btn")
                    .label(if gui.bottom_dock_maximized {
                        tr(lang, "dock.restore")
                    } else {
                        tr(lang, "dock.maximize")
                    }),
                );
        }
        LogsRenderMode::Modal => {
            row1 = row1
                .child(
                    Button::new(format!("⤓ {}", tr(lang, "logs.dock_to_bottom")))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
                            );
                        })
                        .build(k)
                        .key("logs-dock-to-bottom-btn")
                        .label(tr(lang, "logs.dock_to_bottom")),
                )
                .child(
                    Button::new("×")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
                            );
                        })
                        .build(k)
                        .key("logs-modal-close-btn")
                        .label(tr(lang, "a11y.close_dialog")),
                );
        }
    }

    // =========================================================================
    // Row 2: Include Search + Mode + Collapsible Exclude + Severity Pills + Wrap/Copy/Export/Clear
    // =========================================================================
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
        .key("logs-include-input")
        .grow(1.0)
        .min_w(130.0)
        .max_w(300.0);

    let exclude_visible = logs.exclude_bar_open || !logs.exclude_query.is_empty();
    let mut row2 = row()
        .key("logs-toolbar-row2")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(4.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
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
            Button::new(if exclude_visible {
                format!("− {}", tr(lang, "logs.exclude_toggle"))
            } else {
                format!("+ {}", tr(lang, "logs.exclude_toggle"))
            })
            .variant(if exclude_visible {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleLogExcludeBar);
            })
            .build(k)
            .key("logs-exclude-toggle-btn"),
        );

    if exclude_visible {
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
            .w(140.0);
        row2 = row2.child(exclude);
    }

    // Severity filter pills with live counts
    let err_label = if err_count > 0 {
        format!("ERROR ({err_count})")
    } else {
        "ERROR".to_owned()
    };
    let warn_label = if warn_count > 0 {
        format!("WARN ({warn_count})")
    } else {
        "WARN".to_owned()
    };
    let sev_buttons: [(Option<LogSeverity>, String); 4] = [
        (None, "All".to_owned()),
        (Some(LogSeverity::Error), err_label),
        (Some(LogSeverity::Warn), warn_label),
        (Some(LogSeverity::Info), "INFO".to_owned()),
    ];
    for (sev, label) in sev_buttons {
        let active = logs.severity_filter == sev;
        row2 = row2.child(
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

    let include_matcher = CompiledLogFilter::compile(&logs.search_query, logs.search_mode, true);
    let exclude_matcher =
        CompiledLogFilter::compile(&logs.exclude_query, LogSearchMode::Regex, true);
    let mut regex_errors: Vec<String> = Vec::new();
    if let Err(err) = &include_matcher {
        regex_errors.push(format!("Include regex: {err}"));
    }
    if let Err(err) = &exclude_matcher {
        regex_errors.push(format!("Exclude regex: {err}"));
    }
    if !regex_errors.is_empty() {
        row2 = row2.child(
            status_pill("Invalid regex", theme.k8s.failed, theme).key("logs-invalid-regex-badge"),
        );
    }

    row2 = row2
        .child(spacer())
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
            Button::new(tr(lang, "action.export"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportLogs);
                })
                .build(k)
                .key("logs-export-file-btn"),
        )
        .child(
            Button::new(tr(lang, "logs.clear_buffer"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(logs.lines.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearLogBuffer);
                })
                .build(k)
                .key("logs-clear-btn"),
        );

    let mut scope_strip_items: Vec<El> = Vec::new();
    if !logs.available_containers.is_empty() {
        let mut c_chips = row()
            .key("logs-container-filter-chips")
            .gap(4.0)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .center_y()
            .child(
                text(format!("{}:", tr(lang, "logs.container")))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            )
            .child(
                Button::new(tr(lang, "logs.all_containers"))
                    .variant(if gui.log_container_filter.is_none() {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetLogContainerFilter(None));
                    })
                    .build(k),
            );
        for opt in &logs.available_containers {
            let active = gui.log_container_filter.as_deref() == Some(opt.name.as_str());
            let label = if opt.is_sidecar {
                format!("{} [sidecar]", opt.name)
            } else if opt.is_init {
                format!("{} [init]", opt.name)
            } else {
                opt.name.clone()
            };
            let cname = opt.name.clone();
            c_chips = c_chips.child(
                Button::new(label)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetLogContainerFilter(Some(cname.clone())));
                    })
                    .build(k),
            );
        }
        scope_strip_items.push(c_chips);
    }

    if let Some(cs) = gui.active_cluster_state()
        && cs.namespaces.len() > 1
    {
        let mut ns_chips = row()
            .key("logs-multi-ns-chips")
            .gap(4.0)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .center_y()
            .child(text("NS:").font(theme.ty_overline).color(k.c.text_faint));
        for ns in cs.namespaces.iter().take(12) {
            let active = gui.log_additional_namespaces.iter().any(|n| n == ns);
            let ns_clone = ns.clone();
            ns_chips = ns_chips.child(
                Button::new(if active {
                    format!("+ {ns} ●")
                } else {
                    ns.clone()
                })
                .variant(if active {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleLogAdditionalNamespace(ns_clone.clone()),
                    );
                })
                .build(k),
            );
        }
        scope_strip_items.push(ns_chips);
    }

    let mut toolbar = col()
        .w_full()
        .min_w(0.0)
        .child(row1)
        .child(h_divider(k.c.border_muted))
        .child(row2);
    if !scope_strip_items.is_empty() {
        let mut strip = row()
            .key("logs-toolbar-scope-strip")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(4.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.layer_01);
        for item in scope_strip_items {
            strip = strip.child(item);
        }
        toolbar = toolbar.child(h_divider(k.c.border_muted)).child(strip);
    }

    let cursor_ms = gui.synced_time_cursor_ms;
    let mut lines_col = col().w_full().min_w(0.0).padding(8.0).gap(2.0);
    let total_lines = logs.lines.len();

    // Filter across ALL buffered lines (up to 5,000) BEFORE tail windowing (`T4-25`).
    let mut cursor_matched = 0usize;
    let mut matched_lines: Vec<(&LogLine, Option<i64>, bool)> = Vec::new();
    for line in &logs.lines {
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
        if let Some(ref c_filter) = gui.log_container_filter
            && !c_filter.is_empty()
            && line.container_name != *c_filter
        {
            continue;
        }
        if let Ok(ref inc) = include_matcher
            && !inc.is_empty()
            && !inc.matches_line(line)
        {
            continue;
        }
        if let Ok(ref exc) = exclude_matcher
            && !exc.is_empty()
            && exc.matches_line(line)
        {
            continue;
        }
        matched_lines.push((line, line_ts_ms, near_cursor));
    }

    let matched_total = matched_lines.len();
    let tail_start = matched_total.saturating_sub(active_tail_limit);
    let visible_slice = &matched_lines[tail_start..];
    let shown = visible_slice.len();

    for &(line, line_ts_ms, near_cursor) in visible_slice {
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

    let notices_bar = if logs.notices.is_empty() && regex_errors.is_empty() {
        None
    } else {
        let mut all_notices = regex_errors;
        all_notices.extend(logs.notices.iter().cloned());
        Some(
            row()
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(4.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .fill(theme.k8s.pending.bg)
                .child(
                    text(all_notices.join("  •  "))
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
                        Button::new(tr(lang, "action.copy"))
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
                            .build(k)
                            .label(tr(lang, "a11y.close_dialog")),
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

    let tail_badge = match active_tail_limit {
        5_000 => "5k",
        1_000 => "1k",
        _ => "200",
    };
    let mut footer = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(3.0)
        .gap(8.0)
        .center_y()
        .fill(k.c.bg_deep)
        .child(
            text(format!(
                "Showing {shown} of {matched_total} matched ({total_lines} buffered · Tail {tail_badge})"
            ))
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
    if mode == LogsRenderMode::Modal {
        footer = footer.child(chip_pill("Esc: Dock to Bottom", theme));
    }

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
            .child(status_pill(
                tr(lang, "timeline.sync_cursor"),
                k.c.info,
                theme,
            ))
            .child(chip_pill(&format_utc_hms(c_ms), theme))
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
                Button::new(tr(lang, "timeline.clear_cursor"))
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

    let mut span_row = row().grow(1.0).shrink().min_w(0.0).center_y();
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

#[derive(Debug)]
enum CompiledLogFilter {
    Empty,
    Substring(String),
    Regex(Regex),
    Fuzzy(String),
}

impl CompiledLogFilter {
    fn compile(raw: &str, mode: LogSearchMode, case_insensitive: bool) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::Empty);
        }
        match mode {
            LogSearchMode::Substring => Ok(Self::Substring(if case_insensitive {
                trimmed.to_ascii_lowercase()
            } else {
                trimmed.to_owned()
            })),
            LogSearchMode::Regex => RegexBuilder::new(trimmed)
                .case_insensitive(case_insensitive)
                .size_limit(1 << 20)
                .build()
                .map(Self::Regex)
                .map_err(|e| e.to_string()),
            LogSearchMode::Fuzzy => Ok(Self::Fuzzy(trimmed.to_ascii_lowercase())),
        }
    }

    const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    fn matches_line(&self, line: &LogLine) -> bool {
        let haystack = format!(
            "{} {} {}",
            line.pod_name, line.container_name, line.plain_text
        );
        match self {
            Self::Empty => true,
            Self::Substring(needle_lower) => haystack.to_ascii_lowercase().contains(needle_lower),
            Self::Regex(re) => re.is_match(&haystack),
            Self::Fuzzy(needle_lower) => {
                let lower = haystack.to_ascii_lowercase();
                let mut chars = lower.chars();
                needle_lower
                    .chars()
                    .all(|needle| chars.any(|c| c == needle))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_line(pod: &str, text: &str) -> LogLine {
        LogLine {
            seq: 1,
            pod_name: pod.to_owned(),
            container_name: "app".to_owned(),
            raw_text: text.to_owned(),
            plain_text: text.to_owned(),
            severity: LogSeverity::Info,
            timestamp_rfc3339: None,
            spans: Vec::new(),
            pod_color_index: 0,
            is_json: false,
            pod_terminated: false,
        }
    }

    #[test]
    fn regex_include_and_exclude_match_real_regular_expressions() {
        let line_503 = sample_line("api-0", "ERR upstream returned HTTP 503 timeout");
        let line_200 = sample_line("api-0", "INFO request completed HTTP 200 ok");

        let inc = CompiledLogFilter::compile(r"err.*50[0-9]", LogSearchMode::Regex, true)
            .expect("valid regex");
        assert!(inc.matches_line(&line_503));
        assert!(!inc.matches_line(&line_200));

        let case_sensitive = CompiledLogFilter::compile(r"ERR.*503", LogSearchMode::Regex, false)
            .expect("valid case-sensitive regex");
        assert!(case_sensitive.matches_line(&line_503));
        let lower_case_sensitive =
            CompiledLogFilter::compile(r"err.*503", LogSearchMode::Regex, false)
                .expect("valid lowercase regex");
        assert!(!lower_case_sensitive.matches_line(&line_503));

        let exc = CompiledLogFilter::compile(r"HTTP\s+2\d\d", LogSearchMode::Regex, true)
            .expect("valid exclude regex");
        assert!(exc.matches_line(&line_200));
        assert!(!exc.matches_line(&line_503));
    }

    #[test]
    fn invalid_regex_returns_graceful_error_instead_of_panicking() {
        let res = CompiledLogFilter::compile(r"[unclosed(", LogSearchMode::Regex, true);
        assert!(res.is_err());
    }
}

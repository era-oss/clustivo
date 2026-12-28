//! Stern-Style Multi-Pod Streaming Logs Dock & Pop-Out Modal view (`F-07.1` – `F-07.3`):
//! - Clean 2-row toolbar: Target badge + Container selector + Init Containers + Follow/Timestamps/Previous/Tail/Since + SVG IconChromeButton Pop-Out Modal / Dock to Bottom / Max on Row 1
//! - Include search + mode + collapsible Exclude + live Severity count pills + SVG Wrap/Copy/Export/Clear on Row 2
//! - Color-coded pod/container badges (dual-coded glyphs), ANSI SGR spans, rollout-watching toggle, click-to-inspect JSON Side Drawer

use std::cell::RefCell;
use std::collections::HashMap;

use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key};
use clustivo_types::{HealthLevel, LogDensityBucket, LogLine, LogSeverity};
use regex::{Regex, RegexBuilder};
use rune::{Color, El, Icon, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::icon_btn::{IconChromeButton, IconChromeVariant};
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::empty_state_with_action;
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_DOCK_BOTTOM, ICON_EXPAND_MODAL};
use crate::state::{
    GuiAction, LogSearchMode, LogsPresentationMode, format_utc_hms, parse_log_timestamp_epoch_ms,
};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, chip_pill, h_divider};

static ICON_LOG_CLOSE: Icon = Icon {
    name: "clustivo-log-close",
    view: 16.0,
    body: r#"<path d="M4.2 4.2L11.8 11.8M11.8 4.2L4.2 11.8" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" fill="none"/>"#,
};
static ICON_LOG_MAXIMIZE: Icon = Icon {
    name: "clustivo-log-maximize",
    view: 16.0,
    body: r#"<path d="M4.2 9.8L8 6L11.8 9.8" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_LOG_RESTORE: Icon = Icon {
    name: "clustivo-log-restore",
    view: 16.0,
    body: r#"<path d="M4.2 6.2L8 10L11.8 6.2" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_LOG_STOP: Icon = Icon {
    name: "clustivo-log-stop",
    view: 16.0,
    body: r#"<rect x="4" y="4" width="8" height="8" rx="1.4" stroke="currentColor" stroke-width="1.35" fill="currentColor"/>"#,
};
static ICON_LOG_WRAP: Icon = Icon {
    name: "clustivo-log-wrap",
    view: 16.0,
    body: r#"<path d="M2.5 4.2H13.5M2.5 8H11A2.3 2.3 0 0 1 11 12.6H8M9.5 10.9L7.6 12.6L9.5 14.2M2.5 12H5.6" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_LOG_COPY: Icon = Icon {
    name: "clustivo-log-copy",
    view: 16.0,
    body: r#"<rect x="5.4" y="5.4" width="8.2" height="8.2" rx="1.4" stroke="currentColor" stroke-width="1.35" fill="none"/><path d="M10.4 5.4V3.8A1.4 1.4 0 0 0 9 2.4H3.8A1.4 1.4 0 0 0 2.4 3.8V9A1.4 1.4 0 0 0 3.8 10.4H5.4" stroke="currentColor" stroke-width="1.35" fill="none"/>"#,
};
static ICON_LOG_EXPORT: Icon = Icon {
    name: "clustivo-log-export",
    view: 16.0,
    body: r#"<path d="M8 2.6V9.8M5.2 7.2L8 10L10.8 7.2M2.8 10.8V12.2A1.4 1.4 0 0 0 4.2 13.6H11.8A1.4 1.4 0 0 0 13.2 12.2V10.8" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_LOG_CLEAR: Icon = Icon {
    name: "clustivo-log-clear",
    view: 16.0,
    body: r#"<path d="M3 4.5H13M6 4.5V3H10V4.5M5 4.5L5.6 12.6C5.6 13.1 6 13.5 6.5 13.5H9.5C10 13.5 10.4 13.1 10.4 12.6L11 4.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_LOG_LINES: Icon = Icon {
    name: "clustivo-log-lines",
    view: 16.0,
    body: r#"<path d="M2.6 4H13.4M2.6 8H10.8M2.6 12H8.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" fill="none"/>"#,
};

fn status_pill(label: &str, colors: StateColors, theme: &ClustivoTheme) -> El {
    ds_status_pill(
        label,
        crate::components::status::classify_status_glyph(label, HealthLevel::Unknown),
        colors,
        theme,
    )
}

/// Maximum number of log rows materialized into Rune widgets per render frame.
const MAX_RENDERED_LOG_ROWS: usize = 300;
const MAX_LOG_FILTER_CACHE_ENTRIES: usize = 16;
const LOG_MINIMAP_BUCKETS: usize = 32;

struct CachedLogDensity {
    stream_id: Option<String>,
    buffer_generation: u64,
    lines_len: usize,
    first_seq: u64,
    last_seq: u64,
    buckets: Vec<LogDensityBucket>,
}

/// Pure helper mirroring `clustivo_terminal::logs::compute_log_density_buckets` semantics
/// without adding a forbidden Layer 3 -> Layer 1 crate edge.
fn compute_log_density_buckets(
    lines: &std::collections::VecDeque<LogLine>,
    bucket_count: usize,
) -> Vec<LogDensityBucket> {
    if lines.is_empty() || bucket_count == 0 {
        return Vec::new();
    }
    let len = lines.len();
    let effective = bucket_count.min(len);
    let mut out = Vec::with_capacity(effective);

    for bucket_index in 0..effective {
        let start = (bucket_index as u128 * len as u128 / effective as u128) as usize;
        let end = ((bucket_index + 1) as u128 * len as u128 / effective as u128) as usize;
        let Some(first) = lines.get(start) else {
            continue;
        };
        let mut start_seq = first.seq;
        let mut end_seq = first.seq;
        let mut warn_count = 0u32;
        let mut error_count = 0u32;

        for idx in start..end {
            let Some(line) = lines.get(idx) else {
                continue;
            };
            start_seq = start_seq.min(line.seq);
            end_seq = end_seq.max(line.seq);
            match line.severity {
                LogSeverity::Warn => warn_count = warn_count.saturating_add(1),
                LogSeverity::Error | LogSeverity::Fatal => {
                    error_count = error_count.saturating_add(1);
                }
                LogSeverity::Trace | LogSeverity::Debug | LogSeverity::Info => {}
            }
        }

        out.push(LogDensityBucket {
            bucket_index,
            start_seq,
            end_seq,
            total_lines: u32::try_from(end.saturating_sub(start)).unwrap_or(u32::MAX),
            warn_count,
            error_count,
        });
    }

    out
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct LogFilterCacheKey {
    raw: String,
    mode: u8,
    case_insensitive: bool,
}

#[derive(Hash, PartialEq, Eq)]
struct LogLinesCacheKey {
    stream_id: Option<String>,
    buffer_generation: u64,
    lines_len: usize,
    first_seq: u64,
    last_seq: u64,
    search_query: String,
    search_mode: u8,
    exclude_query: String,
    severity_filter: Option<u8>,
    container_filter: Option<String>,
    cursor_ms: Option<i64>,
    time_cursor_filter_active: bool,
    timestamps: bool,
}

struct CachedLogMatch {
    key: LogLinesCacheKey,
    err_count: usize,
    warn_count: usize,
    cursor_matched: usize,
    matched: Vec<(usize, Option<i64>, bool)>,
}

thread_local! {
    static COMPILED_FILTER_CACHE: RefCell<HashMap<LogFilterCacheKey, Result<CompiledLogFilter, String>>> =
        RefCell::new(HashMap::new());
    static LOG_MATCH_CACHE: RefCell<Option<CachedLogMatch>> = const { RefCell::new(None) };
    static LOG_DENSITY_CACHE: RefCell<Option<CachedLogDensity>> = const { RefCell::new(None) };
}

fn mode_tag(mode: LogSearchMode) -> u8 {
    match mode {
        LogSearchMode::Substring => 0,
        LogSearchMode::Regex => 1,
        LogSearchMode::Fuzzy => 2,
    }
}

fn severity_tag(sev: LogSeverity) -> u8 {
    match sev {
        LogSeverity::Trace => 0,
        LogSeverity::Debug => 1,
        LogSeverity::Info => 2,
        LogSeverity::Warn => 3,
        LogSeverity::Error => 4,
        LogSeverity::Fatal => 5,
    }
}

fn get_compiled_filter(
    raw: &str,
    mode: LogSearchMode,
    case_insensitive: bool,
) -> Result<CompiledLogFilter, String> {
    let key = LogFilterCacheKey {
        raw: raw.trim().to_owned(),
        mode: mode_tag(mode),
        case_insensitive,
    };
    COMPILED_FILTER_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if let Some(existing) = map.get(&key) {
            return existing.clone();
        }
        if map.len() >= MAX_LOG_FILTER_CACHE_ENTRIES {
            map.clear();
        }
        let compiled = CompiledLogFilter::compile(&key.raw, mode, case_insensitive);
        map.insert(key, compiled.clone());
        compiled
    })
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(&a, &b)| a.to_ascii_lowercase() == b))
}

fn line_fingerprint(lines: &std::collections::VecDeque<LogLine>) -> (usize, u64, u64) {
    let len = lines.len();
    let first_seq = lines.front().map_or(0, |l| l.seq);
    let last_seq = lines.back().map_or(0, |l| l.seq);
    (len, first_seq, last_seq)
}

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
        .gap(spacing::MD)
        .padding(spacing::XL)
        .child(
            text(tr(lang, "logs.popped_out_notice"))
                .font(theme.ty_section)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            row()
                .gap(spacing::SM)
                .center_y()
                .child(
                    IconChromeButton::new(
                        "logs-placeholder-dock-back-btn",
                        &ICON_DOCK_BOTTOM,
                        tr(lang, "logs.dock_to_bottom"),
                        theme,
                    )
                    .box_size(28.0)
                    .icon_size(15.0)
                    .variant(IconChromeVariant::Outline)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
                        );
                    }),
                )
                .child(
                    text(tr(lang, "logs.dock_to_bottom"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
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

    // Severity counts reuse LOG_MATCH_CACHE when stream ID, generation, and buffer fingerprint match.
    let active_stream_key = logs.active_stream_id.as_ref().map(|id| id.0.clone());
    let buffer_generation = logs.buffer_generation;
    let (fp_len, first_seq, last_seq) = line_fingerprint(&logs.lines);
    let (err_count, warn_count) = LOG_MATCH_CACHE.with(|cache| {
        if let Some(cached) = cache.borrow().as_ref()
            && cached.key.stream_id == active_stream_key
            && cached.key.buffer_generation == buffer_generation
            && cached.key.lines_len == fp_len
            && cached.key.first_seq == first_seq
            && cached.key.last_seq == last_seq
        {
            return (cached.err_count, cached.warn_count);
        }
        let mut errs = 0usize;
        let mut warns = 0usize;
        for line in &logs.lines {
            match line.severity {
                LogSeverity::Error | LogSeverity::Fatal => errs += 1,
                LogSeverity::Warn => warns += 1,
                _ => {}
            }
        }
        (errs, warns)
    });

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
        .px(spacing::MD)
        .py(spacing::SM)
        .gap(spacing::SM)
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
                        tr_fmt(lang, "logs.sidecar_tag", &[("name", &opt.name)])
                    } else if opt.is_init {
                        tr_fmt(lang, "logs.init_tag", &[("name", &opt.name)])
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLogContainer(next_container.clone()));
                })
                .build(k)
                .key("logs-container-select-btn"),
        );
    }

    // Init Containers toggle (`BUG-P2-06`)
    row1 = row1.child(
        Button::new(if logs.include_init_containers {
            tr_fmt(
                lang,
                "logs.toggle_on",
                &[("label", tr(lang, "logs.init_containers"))],
            )
        } else {
            tr(lang, "logs.init_containers").to_owned()
        })
        .variant(if logs.include_init_containers {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleLogInitContainers);
        })
        .build(k)
        .key("logs-init-containers-btn"),
    );

    // Follow, Timestamps, Previous
    row1 = row1
        .child(
            Button::new(if logs.follow {
                tr_fmt(
                    lang,
                    "logs.toggle_on",
                    &[("label", tr(lang, "logs.follow"))],
                )
            } else {
                tr(lang, "logs.follow").to_owned()
            })
            .variant(if logs.follow {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogPrevious);
                })
                .build(k),
        );

    // Tail window selector (`Tail: 200 / 1k / 5k`) inside a compact segmented tray
    let mut tail_tray = row()
        .shrink()
        .min_w(0.0)
        .gap(2.0)
        .padding(2.0)
        .radius(radius::MD)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_muted)
        .center_y();
    let tail_opts: &[(usize, &str)] = &[(200, "200"), (1_000, "1k"), (5_000, "5k")];
    tail_tray = tail_tray.child(
        text(tr(lang, "logs.tail_label"))
            .px(4.0)
            .font(theme.ty_overline)
            .color(k.c.text_faint)
            .shrink_by(0.0),
    );
    for &(limit, label) in tail_opts {
        let active = active_tail_limit == limit;
        tail_tray = tail_tray.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLogTailLimit(limit));
                })
                .build(k)
                .key(format!("logs-tail-{limit}")),
        );
    }
    row1 = row1.child(tail_tray);

    // Compact `Since` cycle (`Since:All`, `5m`, `15m`, `1h`, `24h`)
    let since_opts: [(Option<i64>, &str); 5] = [
        (None, tr(lang, "logs.since_all")),
        (Some(300), tr(lang, "logs.since_5m")),
        (Some(900), tr(lang, "logs.since_15m")),
        (Some(3600), tr(lang, "logs.since_1h")),
        (Some(86400), tr(lang, "logs.since_24h")),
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
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetLogSinceSeconds(next_since));
            })
            .build(k)
            .key("logs-since-cycle-btn"),
    );

    if is_workload_target || logs.last_stream_key.is_none() {
        row1 = row1.child(
            Button::new(if logs.watch_rollout {
                tr(lang, "logs.rollout_on")
            } else {
                tr(lang, "logs.rollout")
            })
            .variant(if logs.watch_rollout {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AskAiAboutLogs);
                })
                .build(k)
                .key("logs-ask-ai-btn"),
        )
        .child(
            IconChromeButton::new(
                "logs-stop-stream-btn",
                &ICON_LOG_STOP,
                tr(lang, "logs.stop_stream"),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Danger)
            .disabled(!is_streaming)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::StopLogStream);
            }),
        );

    match mode {
        LogsRenderMode::Docked => {
            row1 = row1
                .child(
                    IconChromeButton::new(
                        "logs-pop-out-modal-btn",
                        &ICON_EXPAND_MODAL,
                        tr(lang, "logs.pop_out_modal"),
                        theme,
                    )
                    .box_size(24.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Outline)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetLogsPresentation(LogsPresentationMode::Modal),
                        );
                    }),
                )
                .child(
                    IconChromeButton::new(
                        "logs-dock-max-btn",
                        if gui.bottom_dock_maximized {
                            &ICON_LOG_RESTORE
                        } else {
                            &ICON_LOG_MAXIMIZE
                        },
                        if gui.bottom_dock_maximized {
                            tr(lang, "dock.restore")
                        } else {
                            tr(lang, "dock.maximize")
                        },
                        theme,
                    )
                    .box_size(24.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Ghost)
                    .active(gui.bottom_dock_maximized)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleBottomDockMaximize);
                    }),
                );
        }
        LogsRenderMode::Modal => {
            row1 = row1
                .child(
                    IconChromeButton::new(
                        "logs-dock-to-bottom-btn",
                        &ICON_DOCK_BOTTOM,
                        tr(lang, "logs.dock_to_bottom"),
                        theme,
                    )
                    .box_size(24.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Outline)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
                        );
                    }),
                )
                .child(
                    IconChromeButton::new(
                        "logs-modal-close-btn",
                        &ICON_LOG_CLOSE,
                        tr(lang, "a11y.close_dialog"),
                        theme,
                    )
                    .box_size(24.0)
                    .icon_size(14.0)
                    .variant(IconChromeVariant::Ghost)
                    .build(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
                        );
                    }),
                );
        }
    }

    // =========================================================================
    // Row 2: Include Search + Mode + Collapsible Exclude + Severity Pills + Wrap/Copy/Export/Clear
    // =========================================================================
    let search = TextInput::new(&gui.widgets.log_search_edit)
        .placeholder(match logs.search_mode {
            LogSearchMode::Substring => tr(lang, "logs.include_substr"),
            LogSearchMode::Regex => tr(lang, "logs.include_regex"),
            LogSearchMode::Fuzzy => tr(lang, "logs.include_fuzzy"),
        })
        .label(tr(lang, "logs.include_filter_label"))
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleLogExcludeBar);
            })
            .build(k)
            .key("logs-exclude-toggle-btn"),
        );

    if exclude_visible {
        let exclude = TextInput::new(&gui.widgets.log_exclude_edit)
            .placeholder(tr(lang, "logs.exclude_regex"))
            .label(tr(lang, "logs.exclude_filter_label"))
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

    // Segmented severity filter tray with live counts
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
    let mut sev_tray = row()
        .shrink()
        .min_w(0.0)
        .gap(2.0)
        .padding(2.0)
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .center_y();
    let sev_buttons: [(Option<LogSeverity>, String); 4] = [
        (None, tr(lang, "timeline.filter_all").to_owned()),
        (Some(LogSeverity::Error), err_label),
        (Some(LogSeverity::Warn), warn_label),
        (Some(LogSeverity::Info), "INFO".to_owned()),
    ];
    for (sev, label) in sev_buttons {
        let active = logs.severity_filter == sev;
        sev_tray = sev_tray.child(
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLogSeverityFilter(sev));
                })
                .build(k),
        );
    }
    row2 = row2.child(sev_tray);

    let include_matcher = get_compiled_filter(&logs.search_query, logs.search_mode, true);
    let exclude_matcher = get_compiled_filter(&logs.exclude_query, LogSearchMode::Regex, true);
    let mut regex_errors: Vec<String> = Vec::new();
    if let Err(err) = &include_matcher {
        regex_errors.push(tr_fmt(
            lang,
            "logs.include_regex_err",
            &[("err", &err.to_string())],
        ));
    }
    if let Err(err) = &exclude_matcher {
        regex_errors.push(tr_fmt(
            lang,
            "logs.exclude_regex_err",
            &[("err", &err.to_string())],
        ));
    }
    if !regex_errors.is_empty() {
        row2 = row2.child(
            ds_status_pill(
                tr(lang, "logs.invalid_regex"),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            )
            .key("logs-invalid-regex-badge"),
        );
    }

    row2 = row2
        .child(spacer())
        .child(
            IconChromeButton::new(
                "logs-wrap-btn",
                &ICON_LOG_WRAP,
                tr(lang, "logs.wrap"),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Outline)
            .active(logs.wrap)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleLogWrap);
            }),
        )
        .child(
            IconChromeButton::new(
                "logs-copy-raw-btn",
                &ICON_LOG_COPY,
                tr(lang, "logs.copy_raw"),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Ghost)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CopyRawLogs);
            }),
        )
        .child(
            IconChromeButton::new(
                "logs-export-file-btn",
                &ICON_LOG_EXPORT,
                tr(lang, "action.export"),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Outline)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ExportLogs);
            }),
        )
        .child(
            IconChromeButton::new(
                "logs-clear-btn",
                &ICON_LOG_CLEAR,
                tr(lang, "logs.clear_buffer"),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Ghost)
            .disabled(logs.lines.is_empty())
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ClearLogBuffer);
            }),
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetLogContainerFilter(None));
                    })
                    .build(k),
            );
        for opt in &logs.available_containers {
            let active = gui.log_container_filter.as_deref() == Some(opt.name.as_str());
            let label = if opt.is_sidecar {
                tr_fmt(lang, "logs.sidecar_tag", &[("name", &opt.name)])
            } else if opt.is_init {
                tr_fmt(lang, "logs.init_tag", &[("name", &opt.name)])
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    format!("+ {ns}")
                } else {
                    ns.clone()
                })
                .variant(if active {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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

    // Cache severity counts + filtered match indices across buffered lines (up to 5,000).
    let match_cache_key = LogLinesCacheKey {
        stream_id: active_stream_key.clone(),
        buffer_generation,
        lines_len: fp_len,
        first_seq,
        last_seq,
        search_query: logs.search_query.trim().to_owned(),
        search_mode: mode_tag(logs.search_mode),
        exclude_query: logs.exclude_query.trim().to_owned(),
        severity_filter: logs.severity_filter.map(severity_tag),
        container_filter: gui.log_container_filter.clone(),
        cursor_ms,
        time_cursor_filter_active: logs.time_cursor_filter_active,
        timestamps: logs.timestamps,
    };

    let (cursor_matched, matched_total, visible_entries) = LOG_MATCH_CACHE.with(|cache| {
        let mut slot = cache.borrow_mut();
        let needs_rebuild = slot.as_ref().is_none_or(|c| c.key != match_cache_key);
        if needs_rebuild {
            let mut c_matched = 0usize;
            let mut sev_err = 0usize;
            let mut sev_warn = 0usize;
            let mut matched: Vec<(usize, Option<i64>, bool)> = Vec::new();
            let mut regex_scratch = String::new();
            for (idx, line) in logs.lines.iter().enumerate() {
                match line.severity {
                    LogSeverity::Error | LogSeverity::Fatal => sev_err += 1,
                    LogSeverity::Warn => sev_warn += 1,
                    _ => {}
                }
                let line_ts_ms = if cursor_ms.is_some() || logs.timestamps {
                    line.timestamp_rfc3339
                        .as_deref()
                        .and_then(parse_log_timestamp_epoch_ms)
                } else {
                    None
                };
                let near_cursor = match (cursor_ms, line_ts_ms) {
                    (Some(c), Some(t)) => (t - c).abs() <= 60_000,
                    _ => false,
                };
                if near_cursor {
                    c_matched += 1;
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
                    && line.container_name.as_ref() != c_filter.as_str()
                {
                    continue;
                }
                if let Ok(ref inc) = include_matcher
                    && !inc.is_empty()
                    && !inc.matches_line_with_buf(line, &mut regex_scratch)
                {
                    continue;
                }
                if let Ok(ref exc) = exclude_matcher
                    && !exc.is_empty()
                    && exc.matches_line_with_buf(line, &mut regex_scratch)
                {
                    continue;
                }
                matched.push((idx, line_ts_ms, near_cursor));
            }
            *slot = Some(CachedLogMatch {
                key: match_cache_key,
                err_count: sev_err,
                warn_count: sev_warn,
                cursor_matched: c_matched,
                matched,
            });
        }
        let Some(cached) = slot.as_ref() else {
            return (0, 0, Vec::new());
        };
        let _ = (cached.err_count, cached.warn_count);
        let m_total = cached.matched.len();
        let tail_start = m_total.saturating_sub(active_tail_limit.min(MAX_RENDERED_LOG_ROWS));
        (
            cached.cursor_matched,
            m_total,
            cached.matched[tail_start..].to_vec(),
        )
    });

    let shown = visible_entries.len();
    let tail_window_capped = matched_total > shown;
    if tail_window_capped {
        let banner_msg = if active_tail_limit > MAX_RENDERED_LOG_ROWS {
            tr_fmt(
                lang,
                "logs.tail_cap_banner",
                &[
                    ("shown", &shown.to_string()),
                    ("total", &matched_total.to_string()),
                    ("tail", &active_tail_limit.to_string()),
                    ("cap", &MAX_RENDERED_LOG_ROWS.to_string()),
                ],
            )
        } else {
            tr_fmt(
                lang,
                "logs.tail_narrow_banner",
                &[
                    ("shown", &shown.to_string()),
                    ("total", &matched_total.to_string()),
                ],
            )
        };
        lines_col = lines_col.child(
            row()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(4.0)
                .radius(5.0)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(
                    text(banner_msg)
                        .font(theme.ty_overline)
                        .color(k.c.info.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    for (line_idx, line_ts_ms, near_cursor) in visible_entries {
        let Some(line) = logs.lines.get(line_idx) else {
            continue;
        };
        let pod_color = theme.pod_colors[(line.pod_color_index as usize) % theme.pod_colors.len()];
        let badge_colors = rune_kit::StateColors {
            bg: pod_color.alpha(0.14),
            fg: pod_color,
            border: pod_color.alpha(0.38),
            icon: pod_color,
        };
        let sev_accent = match line.severity {
            LogSeverity::Error | LogSeverity::Fatal => Some(theme.k8s.failed.fg),
            LogSeverity::Warn => Some(theme.k8s.pending.fg),
            _ => None,
        };

        let mut r = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .py(1.0)
            .pr(4.0)
            .center_y()
            .radius(3.0)
            .opacity(if line.pod_terminated { 0.55 } else { 1.0 });
        if near_cursor {
            r = r
                .px(4.0)
                .py(2.0)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border);
        } else if let Some(accent) = sev_accent {
            r = r.child(
                el().w(2.5)
                    .h(14.0)
                    .radius(1.5)
                    .fill(accent)
                    .shrink_by(0.0)
                    .a11y_hidden(),
            );
        } else {
            r = r.child(el().w(2.5).h(1.0).shrink_by(0.0).a11y_hidden());
        }

        if logs.timestamps
            && let Some(ts) = &line.timestamp_rfc3339
        {
            let short_ts = ts.get(11..19).unwrap_or(ts.as_str());
            if let Some(parsed_ms) = line_ts_ms {
                r = r.child(
                    text(short_ts.to_owned())
                        .role("button")
                        .label(tr_fmt(
                            lang,
                            "logs.pin_time_cursor_a11y",
                            &[("ts", short_ts)],
                        ))
                        .font(theme.ty_mono_num)
                        .color(if near_cursor {
                            k.c.info.fg
                        } else {
                            k.c.text_faint
                        })
                        .shrink_by(0.0)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
            tr_fmt(
                lang,
                "logs.terminated_tag",
                &[("pod", &line.pod_name), ("container", &line.container_name)],
            )
        } else {
            format!("{}/{}", line.pod_name, line.container_name)
        };
        r = r.child(ds_status_pill(
            &pod_badge_text,
            if line.pod_terminated {
                StatusGlyph::Square
            } else {
                StatusGlyph::CircleFilled
            },
            badge_colors,
            theme,
        ));

        let looks_json = line.is_json
            || (line.plain_text.trim_start().starts_with('{')
                && line.plain_text.trim_end().ends_with('}'));
        if let Some(level) = line.json_level.as_deref() {
            let level_colors = match line.severity {
                LogSeverity::Error | LogSeverity::Fatal => theme.k8s.failed,
                LogSeverity::Warn => theme.k8s.pending,
                LogSeverity::Debug | LogSeverity::Trace => theme.k8s.neutral,
                LogSeverity::Info => k.c.info,
            };
            r = r.child(ds_status_pill(
                level,
                crate::components::status::classify_status_glyph(level, HealthLevel::Unknown),
                level_colors,
                theme,
            ));
        }
        if let Some(trace_id) = line.trace_id.as_deref() {
            let tid_full = trace_id.to_owned();
            let short_id = if trace_id.len() > 10 {
                format!("{}…", &trace_id[..8])
            } else {
                trace_id.to_owned()
            };
            r = r.child(
                Button::new(tr_fmt(
                    lang,
                    "logs.traces.jump_to_trace",
                    &[("id", &short_id)],
                ))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .help(tr_fmt(lang, "logs.traces.jump_a11y", &[("id", &tid_full)]))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::JumpToTraceId(tid_full.clone()));
                })
                .build(k)
                .key(format!("logs-trace-chip-{}", line.seq)),
            );
        }
        if looks_json {
            let line_seq = line.seq;
            let expected_gen = buffer_generation;
            let expected_stream = active_stream_key.clone();
            let expected_pod = line.pod_name.clone();
            r = r.child(
                Button::new("JSON")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let cur_stream = s
                            .gui()
                            .logs
                            .active_stream_id
                            .as_ref()
                            .map(|id| id.0.as_str());
                        if s.gui().logs.buffer_generation != expected_gen
                            || cur_stream != expected_stream.as_deref()
                        {
                            return;
                        }
                        let Some(raw_json_text) = s
                            .gui()
                            .logs
                            .lines
                            .iter()
                            .find(|l| l.seq == line_seq && l.pod_name == expected_pod)
                            .map(|l| l.plain_text.as_str())
                        else {
                            return;
                        };
                        let pretty = serde_json::from_str::<serde_json::Value>(raw_json_text)
                            .and_then(|v| serde_json::to_string_pretty(&v))
                            .unwrap_or_else(|_| raw_json_text.to_owned());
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
        empty_state_with_action(
            Some(&ICON_LOG_LINES),
            tr(lang, "logs.empty_title"),
            tr(lang, "logs.empty_detail"),
            None::<&str>,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        )
    } else {
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(44.0)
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
                        text(tr(lang, "logs.json_inspector_title"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(tr(lang, "action.copy"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: tr(lang, "logs.json_copy_label").to_owned(),
                                        text: copy_json.clone(),
                                        sensitive: false,
                                    },
                                );
                            })
                            .build(k),
                    )
                    .child(
                        IconChromeButton::new(
                            "logs-json-drawer-close-btn",
                            &ICON_LOG_CLOSE,
                            tr(lang, "a11y.close_dialog"),
                            theme,
                        )
                        .box_size(24.0)
                        .icon_size(14.0)
                        .variant(IconChromeVariant::Ghost)
                        .build(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectLogJsonLine(None));
                        }),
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
            text(tr_fmt(
                lang,
                "logs.footer_summary",
                &[
                    ("shown", &shown.to_string()),
                    ("matched", &matched_total.to_string()),
                    ("buffered", &total_lines.to_string()),
                    ("tail", tail_badge),
                ],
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
                tr(lang, "logs.prev_container")
            } else {
                tr(lang, "logs.current_container")
            },
            theme,
        ));
    if mode == LogsRenderMode::Modal {
        footer = footer.child(chip_pill(tr(lang, "logs.esc_dock_hint"), theme));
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
                &tr_fmt(
                    lang,
                    "logs.cursor_matched",
                    &[("count", &cursor_matched.to_string())],
                ),
                theme,
            ))
            .child(spacer())
            .child(
                Button::new(if logs.time_cursor_filter_active {
                    tr(lang, "logs.filter_60s_on")
                } else {
                    tr(lang, "logs.filter_60s")
                })
                .variant(if logs.time_cursor_filter_active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogTimeCursorFilter);
                })
                .build(k)
                .key("logs-time-cursor-filter-btn"),
            )
            .child(
                Button::new(tr(lang, "timeline.clear_cursor"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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

    // UPG-2: Compact Log Error/Warn Density Minimap across buffered lines
    if !logs.lines.is_empty() {
        let density_buckets = LOG_DENSITY_CACHE.with(|cache| {
            let mut slot = cache.borrow_mut();
            let stale = slot.as_ref().is_none_or(|c| {
                c.stream_id != active_stream_key
                    || c.buffer_generation != buffer_generation
                    || c.lines_len != fp_len
                    || c.first_seq != first_seq
                    || c.last_seq != last_seq
            });
            if stale {
                let buckets = compute_log_density_buckets(&logs.lines, LOG_MINIMAP_BUCKETS);
                *slot = Some(CachedLogDensity {
                    stream_id: active_stream_key.clone(),
                    buffer_generation,
                    lines_len: fp_len,
                    first_seq,
                    last_seq,
                    buckets,
                });
            }
            slot.as_ref().map(|c| c.buckets.clone()).unwrap_or_default()
        });
        if !density_buckets.is_empty() {
            let max_total = density_buckets
                .iter()
                .map(|b| b.total_lines)
                .max()
                .unwrap_or(1)
                .max(1);
            let mut bars_row = row().w_full().min_w(0.0).h(20.0).gap(2.0).shrink();
            for b in &density_buckets {
                let ratio = b.total_lines as f32 / max_total as f32;
                let bar_h = (ratio * 16.0).clamp(4.0, 18.0);
                let is_neutral = b.error_count == 0 && b.warn_count == 0;
                let fill_color = if b.error_count > 0 {
                    theme.k8s.failed.fg
                } else if b.warn_count > 0 {
                    theme.k8s.pending.fg
                } else if theme.high_contrast {
                    k.c.layer_03
                } else {
                    k.c.text_muted.alpha(0.45)
                };
                let b_start = b.start_seq;
                let b_end = b.end_seq;
                let b_errors = b.error_count;
                let b_warns = b.warn_count;
                let a11y = tr_fmt(
                    lang,
                    "logs.minimap.bucket_a11y",
                    &[
                        ("idx", &(b.bucket_index + 1).to_string()),
                        ("total", &b.total_lines.to_string()),
                        ("errors", &b.error_count.to_string()),
                        ("warns", &b.warn_count.to_string()),
                    ],
                );
                let mut bar_el = el()
                    .key(format!("logs-minimap-bucket-{}", b.bucket_index))
                    .role("button")
                    .label(a11y)
                    .w_full()
                    .h(bar_h)
                    .radius(1.5)
                    .fill(fill_color);
                if theme.high_contrast && is_neutral {
                    bar_el = bar_el.border(1.0, theme.k8s.neutral.border);
                }
                bars_row = bars_row.child(
                    col()
                        .grow(1.0)
                        .min_w(2.0)
                        .max_w(16.0)
                        .h(20.0)
                        .radius(2.0)
                        .fill(k.c.layer_02)
                        .child(spacer())
                        .child(bar_el.on_press(move |s: &mut S, tx: &mut Tx| {
                            let ts_match = s
                                .gui()
                                .logs
                                .lines
                                .iter()
                                .find(|l| l.seq >= b_start && l.seq <= b_end)
                                .and_then(|l| l.timestamp_rfc3339.as_deref())
                                .and_then(parse_log_timestamp_epoch_ms);
                            if let Some(ms) = ts_match {
                                dispatch(s, tx, GuiAction::SetSyncedTimeCursor(Some(ms)));
                            } else if b_errors > 0 {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetLogSeverityFilter(Some(LogSeverity::Error)),
                                );
                            } else if b_warns > 0 {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetLogSeverityFilter(Some(LogSeverity::Warn)),
                                );
                            } else {
                                dispatch(s, tx, GuiAction::SetLogSeverityFilter(None));
                            }
                        })),
                );
            }
            let minimap_strip = row()
                .key("logs-error-density-minimap")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(3.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_muted)
                .child(
                    text(tr_key(lang, MsgKey::LogsMinimapTitle))
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "logs.minimap.minimap_errors_warns",
                        &[
                            ("errors", &err_count.to_string()),
                            ("warns", &warn_count.to_string()),
                        ],
                    ),
                    theme,
                ))
                .child(col().grow(1.0).min_w(80.0).child(bars_row));
            root = root.child(minimap_strip);
        }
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
        let start = sp.start_usize().min(bytes_len);
        let end = sp.end_usize().min(bytes_len);
        if start >= end {
            continue;
        }
        let Some(slice) = line.plain_text.get(start..end) else {
            continue;
        };
        let fg = sp.fg_rgb().map(sgr_rgb).unwrap_or(default_color);
        let mut t = text(slice.to_owned())
            .font(theme.ty_mono_code)
            .color(fg)
            .selectable(true);
        if sp.dim() {
            t = t.opacity(0.65);
        }
        span_row = span_row.child(t);
    }
    span_row
}

#[derive(Clone, Debug)]
enum CompiledLogFilter {
    Empty,
    SubstringCi(String),
    SubstringCs(String),
    Regex(Regex),
    FuzzyCi(String),
    FuzzyCs(String),
}

impl CompiledLogFilter {
    fn compile(raw: &str, mode: LogSearchMode, case_insensitive: bool) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::Empty);
        }
        match mode {
            LogSearchMode::Substring => {
                if case_insensitive {
                    Ok(Self::SubstringCi(trimmed.to_ascii_lowercase()))
                } else {
                    Ok(Self::SubstringCs(trimmed.to_owned()))
                }
            }
            LogSearchMode::Regex => RegexBuilder::new(trimmed)
                .case_insensitive(case_insensitive)
                .size_limit(1 << 20)
                .build()
                .map(Self::Regex)
                .map_err(|e| e.to_string()),
            LogSearchMode::Fuzzy => {
                if case_insensitive {
                    Ok(Self::FuzzyCi(trimmed.to_ascii_lowercase()))
                } else {
                    Ok(Self::FuzzyCs(trimmed.to_owned()))
                }
            }
        }
    }

    const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[cfg(test)]
    fn matches_line(&self, line: &LogLine) -> bool {
        let mut scratch = String::new();
        self.matches_line_with_buf(line, &mut scratch)
    }

    fn matches_line_with_buf(&self, line: &LogLine, scratch: &mut String) -> bool {
        match self {
            Self::Empty => true,
            Self::SubstringCi(needle_lower) => {
                contains_ascii_ci(&line.pod_name, needle_lower)
                    || contains_ascii_ci(&line.container_name, needle_lower)
                    || contains_ascii_ci(&line.plain_text, needle_lower)
            }
            Self::SubstringCs(needle) => {
                line.pod_name.contains(needle.as_str())
                    || line.container_name.contains(needle.as_str())
                    || line.plain_text.contains(needle.as_str())
            }
            Self::Regex(re) => {
                re.is_match(&line.pod_name)
                    || re.is_match(&line.container_name)
                    || re.is_match(&line.plain_text)
                    || {
                        scratch.clear();
                        scratch.push_str(&line.pod_name);
                        scratch.push(' ');
                        scratch.push_str(&line.container_name);
                        scratch.push(' ');
                        scratch.push_str(&line.plain_text);
                        re.is_match(scratch.as_str())
                    }
            }
            Self::FuzzyCi(needle_lower) => {
                let mut needle_iter = needle_lower.bytes().peekable();
                for field in [
                    line.pod_name.as_ref(),
                    line.container_name.as_ref(),
                    line.plain_text.as_str(),
                ] {
                    for b in field.bytes() {
                        if let Some(&want) = needle_iter.peek()
                            && b.to_ascii_lowercase() == want
                        {
                            needle_iter.next();
                            if needle_iter.peek().is_none() {
                                return true;
                            }
                        }
                    }
                }
                needle_iter.peek().is_none()
            }
            Self::FuzzyCs(needle) => {
                let mut needle_iter = needle.chars().peekable();
                for field in [
                    line.pod_name.as_ref(),
                    line.container_name.as_ref(),
                    line.plain_text.as_str(),
                ] {
                    for ch in field.chars() {
                        if let Some(&want) = needle_iter.peek()
                            && ch == want
                        {
                            needle_iter.next();
                            if needle_iter.peek().is_none() {
                                return true;
                            }
                        }
                    }
                }
                needle_iter.peek().is_none()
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
            pod_name: std::sync::Arc::from(pod),
            container_name: std::sync::Arc::from("app"),
            raw_text: None,
            plain_text: text.to_owned(),
            severity: LogSeverity::Info,
            timestamp_rfc3339: None,
            spans: Vec::new(),
            pod_color_index: 0,
            is_json: false,
            pod_terminated: false,
            trace_id: None,
            span_id: None,
            json_level: None,
        }
    }

    #[test]
    fn compute_log_density_buckets_counts_warns_and_errors() {
        let mut lines = std::collections::VecDeque::new();
        assert!(compute_log_density_buckets(&lines, 8).is_empty());
        for (seq, sev) in [
            (1, LogSeverity::Info),
            (2, LogSeverity::Warn),
            (3, LogSeverity::Error),
            (4, LogSeverity::Fatal),
        ] {
            let mut l = sample_line("api-0", "msg");
            l.seq = seq;
            l.severity = sev;
            lines.push_back(l);
        }
        let buckets = compute_log_density_buckets(&lines, 2);
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].warn_count, 1);
        assert_eq!(buckets[0].error_count, 0);
        assert_eq!(buckets[1].error_count, 2);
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

    #[test]
    fn substring_search_respects_case_sensitivity() {
        let line = sample_line("api-0", "Error: Upstream Timeout");
        let ci = CompiledLogFilter::compile("error: upstream", LogSearchMode::Substring, true)
            .expect("valid ci substring");
        assert!(ci.matches_line(&line));

        let cs_match =
            CompiledLogFilter::compile("Error: Upstream", LogSearchMode::Substring, false)
                .expect("valid cs substring");
        assert!(cs_match.matches_line(&line));

        let cs_miss =
            CompiledLogFilter::compile("error: upstream", LogSearchMode::Substring, false)
                .expect("valid cs substring");
        assert!(!cs_miss.matches_line(&line));
    }

    #[test]
    fn fuzzy_search_respects_case_sensitivity() {
        let line = sample_line("api-0", "CrashLoopBackOff");
        let ci =
            CompiledLogFilter::compile("clbo", LogSearchMode::Fuzzy, true).expect("valid ci fuzzy");
        assert!(ci.matches_line(&line));

        let cs_match = CompiledLogFilter::compile("CLBO", LogSearchMode::Fuzzy, false)
            .expect("valid cs fuzzy");
        assert!(cs_match.matches_line(&line));

        let cs_miss = CompiledLogFilter::compile("clbo", LogSearchMode::Fuzzy, false)
            .expect("valid cs fuzzy");
        assert!(!cs_miss.matches_line(&line));
    }

    #[test]
    fn regex_cross_field_fallback_reuses_scratch_buffer() {
        let line = sample_line("payments-0", "upstream timeout");
        let re =
            CompiledLogFilter::compile(r"payments-0 app upstream", LogSearchMode::Regex, false)
                .expect("valid regex");
        let mut scratch = String::with_capacity(8);
        assert!(re.matches_line_with_buf(&line, &mut scratch));
        assert!(!scratch.is_empty());
        let other = sample_line("auth-1", "ok");
        assert!(!re.matches_line_with_buf(&other, &mut scratch));
        assert_eq!(scratch, "auth-1 app ok");
    }
}

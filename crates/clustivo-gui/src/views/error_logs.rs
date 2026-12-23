//! Broomie-grade Application Error & Diagnostic Logs View (`F-18`, `ActiveView::ErrorLogs`).
//!
//! Displays live ring-buffer, SQLite-persisted, and `clustivo.log` tail entries with severity,
//! session, source, and text search filters, `×N` burst badges, paginated triage rows, and an
//! enriched 760 px Detail Modal (`rune_kit::Dialog`) with structured metadata, collapsible raw
//! detail, redacted Markdown bug report preview, and prefilled GitHub Issue launch.

use clustivo_core::{format_single_error_markdown, redact_diagnostic_text};
use clustivo_i18n::{format_utc_datetime_secs, tr, tr_fmt};
use clustivo_types::{
    AppErrorLogEntry, AppErrorLogOrigin, AppErrorSessionFilter, AppErrorSeverity, AppErrorSource,
    DiagnosticExportFormat, Language,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Collapsible, ControlSize, Dialog, ScrollBar, StateColors, TextInput,
};

use crate::host::GuiHost;
use crate::state::{ERROR_LOGS_PAGE_SIZE, GuiAction};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, kv_row, status_pill, view_header,
};

/// Localized display label for an [`AppErrorSource`] subsystem (zero raw `Debug` output).
#[must_use]
pub fn source_label(lang: Language, source: AppErrorSource) -> &'static str {
    match source {
        AppErrorSource::Core => tr(lang, "error_logs.src.core"),
        AppErrorSource::K8s => tr(lang, "error_logs.src.k8s"),
        AppErrorSource::Helm => tr(lang, "error_logs.src.helm"),
        AppErrorSource::Terminal => tr(lang, "error_logs.src.terminal"),
        AppErrorSource::Platform => tr(lang, "error_logs.src.platform"),
        AppErrorSource::Gui => tr(lang, "error_logs.src.gui"),
        AppErrorSource::Updater => tr(lang, "error_logs.src.updater"),
        AppErrorSource::Mcp => tr(lang, "error_logs.src.mcp"),
        AppErrorSource::Ai => tr(lang, "error_logs.src.ai"),
        AppErrorSource::Plugin => tr(lang, "error_logs.src.plugin"),
        AppErrorSource::Tracing => tr(lang, "error_logs.src.tracing"),
        AppErrorSource::Panic => tr(lang, "error_logs.src.panic"),
    }
}

/// Localized display label for an [`AppErrorLogOrigin`] badge.
#[must_use]
pub fn origin_label(lang: Language, origin: AppErrorLogOrigin) -> &'static str {
    match origin {
        AppErrorLogOrigin::Live => tr(lang, "error_logs.badge_live"),
        AppErrorLogOrigin::Database => tr(lang, "error_logs.badge_db"),
        AppErrorLogOrigin::LogFile => tr(lang, "error_logs.badge_file"),
    }
}

fn severity_colors(severity: AppErrorSeverity, theme: &ClustivoTheme) -> StateColors {
    match severity {
        AppErrorSeverity::Error | AppErrorSeverity::Panic => theme.k8s.failed,
        AppErrorSeverity::Warn => theme.k8s.pending,
        AppErrorSeverity::Info => theme.kit.c.info,
    }
}

/// Renders the Application Error Logs & Diagnostics workspace view and mounts the Detail Modal
/// into `layer` when open.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let filtered = gui.filtered_app_error_logs();
    let filtered_count = filtered.len();
    let total_loaded = gui.app_error_logs.len();
    let (all_count, err_count, warn_count, info_count) = gui.app_error_severity_counts();
    let (live_count, history_count) = gui.app_error_session_counts();

    let count_badge = chip_pill(
        &format!(
            "{filtered_count} / {}",
            gui.app_error_total_stored.max(total_loaded)
        ),
        theme,
    );

    // 1. Severity + Session filter strip (wraps cleanly at 960px)
    let sev_session_row = row()
        .key("error-logs-sev-session-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(severity_filter_btn(
            &format!("{} ({all_count})", tr(lang, "error_logs.filter_all")),
            None,
            gui.app_error_severity_filter.is_none(),
            ctx,
            "error-logs-sev-all",
        ))
        .child(severity_filter_btn(
            &format!("{} ({err_count})", tr(lang, "error_logs.filter_errors")),
            Some(AppErrorSeverity::Error),
            gui.app_error_severity_filter == Some(AppErrorSeverity::Error),
            ctx,
            "error-logs-sev-errors",
        ))
        .child(severity_filter_btn(
            &format!("{} ({warn_count})", tr(lang, "error_logs.filter_warnings")),
            Some(AppErrorSeverity::Warn),
            gui.app_error_severity_filter == Some(AppErrorSeverity::Warn),
            ctx,
            "error-logs-sev-warnings",
        ))
        .child(severity_filter_btn(
            &format!("{} ({info_count})", tr(lang, "error_logs.filter_info")),
            Some(AppErrorSeverity::Info),
            gui.app_error_severity_filter == Some(AppErrorSeverity::Info),
            ctx,
            "error-logs-sev-info",
        ))
        .child(chip_pill(tr(lang, "error_logs.session_label"), theme))
        .child(session_filter_btn(
            tr(lang, "error_logs.session_all"),
            AppErrorSessionFilter::All,
            gui.app_error_session_filter == AppErrorSessionFilter::All,
            ctx,
            "error-logs-session-all",
        ))
        .child(session_filter_btn(
            &format!("{} ({live_count})", tr(lang, "error_logs.session_live")),
            AppErrorSessionFilter::CurrentSession,
            gui.app_error_session_filter == AppErrorSessionFilter::CurrentSession,
            ctx,
            "error-logs-session-live",
        ))
        .child(session_filter_btn(
            &format!(
                "{} ({history_count})",
                tr(lang, "error_logs.session_history")
            ),
            AppErrorSessionFilter::History,
            gui.app_error_session_filter == AppErrorSessionFilter::History,
            ctx,
            "error-logs-session-history",
        ));

    // 2. Source filter pill strip (wraps cleanly at 960px)
    let mut sources = vec![
        AppErrorSource::K8s,
        AppErrorSource::Core,
        AppErrorSource::Helm,
        AppErrorSource::Terminal,
        AppErrorSource::Updater,
        AppErrorSource::Gui,
        AppErrorSource::Panic,
    ];
    for entry in &gui.app_error_logs {
        if !sources.contains(&entry.source) {
            sources.push(entry.source);
        }
    }
    let mut source_row = row()
        .key("error-logs-source-bar")
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(tr(lang, "error_logs.source_label"), theme))
        .child(
            Button::new(tr(lang, "error_logs.source_all"))
                .variant(if gui.app_error_source_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetErrorLogSourceFilter(None));
                })
                .build(k)
                .key("error-logs-src-all"),
        );
    for src in sources {
        let active = gui.app_error_source_filter == Some(src);
        source_row = source_row.child(
            Button::new(source_label(lang, src))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetErrorLogSourceFilter(Some(src)));
                })
                .build(k)
                .key(format!("error-logs-src-{}", src.as_str())),
        );
    }

    // 3. Search input + Bulk / Export / Reload / Clear actions (wrapping)
    let search_input = TextInput::new(&gui.widgets.error_logs_search_edit)
        .placeholder(tr(lang, "error_logs.search_placeholder"))
        .label(tr(lang, "error_logs.search_placeholder"))
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.error_logs_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.error_logs_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetErrorLogSearch(val));
        })
        .build(k)
        .key("error-logs-search-input")
        .grow(1.0)
        .min_w(200.0);

    let copy_all_label = tr_fmt(
        lang,
        "error_logs.btn_copy_all",
        &[("count", &filtered_count.to_string())],
    );
    let actions_row = row()
        .key("error-logs-actions-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(search_input)
        .child(
            Button::new(copy_all_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(filtered_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyAllErrorBugReports);
                })
                .build(k)
                .key("error-logs-copy-all-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_export_md"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportDiagnosticReport(DiagnosticExportFormat::Markdown),
                    );
                })
                .build(k)
                .key("error-logs-export-md-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_export_json"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportDiagnosticReport(DiagnosticExportFormat::Json),
                    );
                })
                .build(k)
                .key("error-logs-export-json-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_open_file"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenAppLogFile);
                })
                .build(k)
                .key("error-logs-open-file-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_reload"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ReloadAppErrorLogs);
                })
                .build(k)
                .key("error-logs-reload-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_clear"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(total_loaded == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearAppErrorLogs);
                })
                .build(k)
                .key("error-logs-clear-btn"),
        );

    let toolbar_card = card_shell(theme)
        .key("error-logs-toolbar")
        .gap(8.0)
        .child(sev_session_row)
        .child(source_row)
        .child(actions_row);

    // 4. Paginated list body (50 entries/page)
    let total_pages = filtered_count.div_ceil(ERROR_LOGS_PAGE_SIZE).max(1);
    let page = gui.app_error_page.min(total_pages - 1);
    let start_idx = page * ERROR_LOGS_PAGE_SIZE;
    let end_idx = (start_idx + ERROR_LOGS_PAGE_SIZE).min(filtered_count);

    let list_body = if filtered.is_empty() {
        empty_state(
            tr(lang, "error_logs.empty_title"),
            tr(lang, "error_logs.empty_body"),
            theme,
        )
    } else {
        let mut rows_col = col().key("error-logs-list").w_full().min_w(0.0).gap(6.0);
        for (rel_idx, entry) in filtered[start_idx..end_idx].iter().enumerate() {
            let selected = gui.selected_app_error_id == Some(entry.id);
            rows_col = rows_col.child(render_error_log_row(entry, rel_idx, selected, ctx));
        }

        if total_pages > 1 {
            let prev_page = page.saturating_sub(1);
            let next_page = (page + 1).min(total_pages - 1);
            rows_col = rows_col.child(
                row()
                    .key("error-logs-pagination")
                    .w_full()
                    .min_w(0.0)
                    .pt(6.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(spacer())
                    .child(
                        Button::new("‹")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(page == 0)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetErrorLogPage(prev_page));
                            })
                            .build(k)
                            .label(tr(lang, "a11y.previous_page")),
                    )
                    .child(chip_pill(&format!("{} / {total_pages}", page + 1), theme))
                    .child(
                        Button::new("›")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(page + 1 >= total_pages)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetErrorLogPage(next_page));
                            })
                            .build(k)
                            .label(tr(lang, "a11y.next_page")),
                    ),
            );
        }

        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(rows_col)
            .scroll_bar(k)
    };

    // 5. Enriched Detail Modal mounted cleanly into `layer` when open
    if gui.app_error_detail_modal_open
        && let Some(selected_entry) = gui.selected_app_error_entry()
    {
        mount_error_log_detail_modal(ctx, selected_entry, layer);
    }

    col()
        .key("error-logs-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "error_logs.title"),
            tr(lang, "error_logs.subtitle"),
            Some(count_badge),
            theme,
        ))
        .child(toolbar_card)
        .child(h_divider(k.c.border_weak))
        .child(list_body)
}

fn severity_filter_btn<S: GuiHost>(
    label: &str,
    sev: Option<AppErrorSeverity>,
    active: bool,
    ctx: &ViewRenderCtx<'_, S>,
    key_id: &str,
) -> El {
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetErrorLogSeverityFilter(sev));
        })
        .build(&ctx.theme.kit)
        .key(key_id)
}

fn session_filter_btn<S: GuiHost>(
    label: &str,
    session: AppErrorSessionFilter,
    active: bool,
    ctx: &ViewRenderCtx<'_, S>,
    key_id: &str,
) -> El {
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetErrorLogSessionFilter(session));
        })
        .build(&ctx.theme.kit)
        .key(key_id)
}

fn render_error_log_row<S: GuiHost>(
    entry: &AppErrorLogEntry,
    idx: usize,
    selected: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let entry_id = entry.id;
    let sev_colors = severity_colors(entry.severity, theme);
    let ts_utc = format_utc_datetime_secs(entry.timestamp_epoch_ms);
    let subline = if let Some(ref code) = entry.error_code {
        format!("{} • {code} • {ts_utc}", entry.target)
    } else {
        format!("{} • {ts_utc}", entry.target)
    };

    let mut badges_row = row()
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(status_pill(entry.severity.as_str(), sev_colors, theme))
        .child(chip_pill(origin_label(lang, entry.origin), theme))
        .child(chip_pill(source_label(lang, entry.source), theme));

    if let Some(ref cid) = entry.cluster_id {
        badges_row = badges_row.child(chip_pill(&cid.0, theme));
    }
    if entry.occurrence_count > 1 {
        badges_row = badges_row.child(status_pill(
            &format!("×{}", entry.occurrence_count),
            theme.k8s.pending,
            theme,
        ));
    }
    if entry
        .detail
        .as_deref()
        .is_some_and(|d| !d.trim().is_empty())
    {
        badges_row = badges_row.child(chip_pill(tr(lang, "error_logs.field_detail"), theme));
    }

    col()
        .key(format!("error-log-row-{idx}"))
        .role("button")
        .label(format!(
            "[{}] {}: {}",
            entry.severity.as_str(),
            source_label(lang, entry.source),
            entry.message
        ))
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(9.0)
        .gap(5.0)
        .radius(8.0)
        .fill(if selected { k.c.layer_02 } else { k.c.layer_01 })
        .border(
            1.0,
            if selected {
                k.c.text_accent
            } else {
                k.c.border_weak
            },
        )
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SelectErrorLog(entry_id));
        })
        .child(badges_row)
        .child(
            text(entry.message.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .w_full()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(subline)
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .truncate()
                .w_full()
                .shrink()
                .min_w(0.0),
        )
}

fn mount_error_log_detail_modal<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    entry: &AppErrorLogEntry,
    layer: &mut Vec<El>,
) {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let entry_id = entry.id;
    let sev_colors = severity_colors(entry.severity, theme);
    let ts_utc = format_utc_datetime_secs(entry.timestamp_epoch_ms);

    // 1. Wrapping summary strip
    let mut summary_strip = row()
        .key("error-log-detail-summary")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(entry.severity.as_str(), sev_colors, theme))
        .child(chip_pill(origin_label(lang, entry.origin), theme))
        .child(chip_pill(source_label(lang, entry.source), theme));
    if let Some(ref cid) = entry.cluster_id {
        summary_strip = summary_strip.child(chip_pill(&cid.0, theme));
    }
    if entry.occurrence_count > 1 {
        summary_strip = summary_strip.child(status_pill(
            &format!("×{}", entry.occurrence_count),
            theme.k8s.pending,
            theme,
        ));
    }
    summary_strip = summary_strip.child(chip_pill(&ts_utc, theme));

    // 2. Full wrapped Message card
    let message_card = card_shell(theme)
        .key("error-log-detail-message-card")
        .gap(6.0)
        .child(
            text(tr(lang, "error_logs.field_message").to_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(entry.message.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .selectable(true)
                .wrap()
                .w_full()
                .min_w(0.0),
        );

    // 3. Structured Metadata KV card
    let mut meta_card = card_shell(theme)
        .key("error-log-detail-meta-card")
        .gap(4.0)
        .child(kv_row(
            tr(lang, "error_logs.field_severity"),
            entry.severity.as_str(),
            theme,
        ))
        .child(kv_row(
            tr(lang, "error_logs.field_source"),
            source_label(lang, entry.source),
            theme,
        ))
        .child(kv_row(
            tr(lang, "error_logs.field_origin"),
            origin_label(lang, entry.origin),
            theme,
        ))
        .child(kv_row(
            tr(lang, "error_logs.field_target"),
            &entry.target,
            theme,
        ))
        .child(kv_row(
            tr(lang, "error_logs.field_timestamp"),
            &ts_utc,
            theme,
        ));

    if let Some(ref cid) = entry.cluster_id {
        meta_card = meta_card.child(kv_row(
            tr(lang, "error_logs.field_cluster"),
            cid.as_str(),
            theme,
        ));
    }
    if let Some(ref code) = entry.error_code {
        meta_card = meta_card.child(kv_row(tr(lang, "error_logs.field_error_code"), code, theme));
    }
    if let Some(errno) = entry.os_errno {
        meta_card = meta_card.child(kv_row(
            tr(lang, "error_logs.field_os_errno"),
            &errno.to_string(),
            theme,
        ));
    }
    if let Some(ref callsite) = entry.callsite {
        meta_card = meta_card.child(kv_row(
            tr(lang, "error_logs.field_callsite"),
            callsite,
            theme,
        ));
    }
    if let Some(ref thread_name) = entry.thread_name {
        meta_card = meta_card.child(kv_row(
            tr(lang, "error_logs.field_thread"),
            thread_name,
            theme,
        ));
    }
    if entry.session_id.is_some() || entry.app_version.is_some() {
        let mut parts = Vec::new();
        if let Some(ref sid) = entry.session_id {
            parts.push(sid.clone());
        }
        if let Some(ref ver) = entry.app_version {
            parts.push(format!("v{ver}"));
        }
        if let Some(sv) = entry.schema_version {
            parts.push(format!("schema v{sv}"));
        }
        meta_card = meta_card.child(kv_row(
            tr(lang, "error_logs.field_session_ver"),
            &parts.join(" • "),
            theme,
        ));
    }
    if entry.occurrence_count > 1 {
        let first = format_utc_datetime_secs(
            entry
                .first_seen_epoch_ms
                .unwrap_or(entry.timestamp_epoch_ms),
        );
        let last =
            format_utc_datetime_secs(entry.last_seen_epoch_ms.unwrap_or(entry.timestamp_epoch_ms));
        let range_text = tr_fmt(
            lang,
            "error_logs.occurrences_range",
            &[
                ("count", &entry.occurrence_count.to_string()),
                ("first", &first),
                ("last", &last),
            ],
        );
        meta_card = meta_card.child(kv_row(
            tr(lang, "error_logs.field_occurrences"),
            &range_text,
            theme,
        ));
    }
    if !entry.span_trace.is_empty() {
        meta_card = meta_card.child(kv_row(
            tr(lang, "error_logs.field_spans"),
            &entry.span_trace.join(" › "),
            theme,
        ));
    }

    let mut body_col = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(summary_strip)
        .child(message_card)
        .child(meta_card);

    // 4. Collapsible Raw Detail card with mini Copy Raw button
    if let Some(ref raw_detail) = entry.detail
        && !raw_detail.trim().is_empty()
    {
        let expanded = gui.app_error_raw_detail_expanded.contains(&entry_id);
        let (redacted_detail, _) = redact_diagnostic_text(raw_detail, true);
        let raw_body = col()
            .w_full()
            .min_w(0.0)
            .pt(6.0)
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(spacer())
                    .child(
                        Button::new(tr(lang, "error_logs.btn_copy_raw"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CopyErrorRawDetail(entry_id));
                            })
                            .build(k)
                            .key("error-log-copy-raw-btn"),
                    ),
            )
            .child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .radius(6.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_weak)
                    .child(
                        text(redacted_detail)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .selectable(true)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );

        body_col = body_col.child(
            card_shell(theme).key("error-log-detail-raw-card").child(
                Collapsible::new(tr(lang, "error_logs.field_detail"), expanded)
                    .control_size(ControlSize::Small)
                    .arrow_always()
                    .arrow_end()
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleErrorLogRawDetail(entry_id));
                    })
                    .child(raw_body)
                    .build(k),
            ),
        );
    }

    // 5. Copyable Redacted Markdown Bug Report preview
    let diag_env = gui.build_diagnostic_env();
    let (report_md, _) = format_single_error_markdown(entry, &gui.profile, &diag_env);
    let preview_card = card_shell(theme)
        .key("error-log-detail-report-preview")
        .gap(6.0)
        .child(
            text(tr(lang, "error_logs.field_report_preview").to_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .radius(6.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_weak)
                .child(
                    text(report_md)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .selectable(true)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    body_col = body_col.child(preview_card);

    // 6. Wrapping footer (Explain with AI, Open GitHub Issue, Copy Bug Report, Close)
    let footer = row()
        .key("error-log-detail-footer")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .justify_end()
        .center_y()
        .child(
            Button::new(tr(lang, "ai.explain_error"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AskAiAboutErrorLog(entry_id));
                })
                .build(k)
                .key("error-log-ask-ai-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_github_issue"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenPrefilledGithubIssue);
                })
                .build(k)
                .key("error-log-github-issue-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_copy_report"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyErrorBugReport);
                })
                .build(k)
                .key("error-log-copy-report-btn"),
        )
        .child(
            Button::new(tr(lang, "action.close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseErrorLogDetailModal);
                })
                .build(k)
                .key("error-log-close-modal-btn"),
        );

    Dialog::new(
        "error-log-detail-modal",
        tr(lang, "error_logs.detail_title"),
    )
    .open(true)
    .width(760.0)
    .fit()
    .body_scrollable(true)
    .click_outside(true)
    .close_label(tr(lang, "a11y.close_dialog"))
    .on_close(|s: &mut S| {
        let gui = s.gui_mut();
        gui.app_error_detail_modal_open = false;
        gui.maybe_flush_pending_update_modal();
        gui.bump_revision();
    })
    .child(body_col)
    .footer(footer)
    .build(k, layer);
}

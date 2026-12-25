//! Broomie-grade Application Error & Diagnostic Logs View (`F-18`, `ActiveView::ErrorLogs`).
//!
//! Displays live ring-buffer, SQLite-persisted, and `clustivo.log` tail entries with clickable
//! severity KPI cards, a clean 2-tier filter toolbar (search, segmented Severity/Session trays,
//! live-counted Source pills, active-filter Reset), crisp left-accented triage rows with lazy
//! per-row quick actions (Copy Markdown, Ask AI, Inspect), smart empty states, clean pagination,
//! and an enriched 760 px Detail Modal (`rune_kit::Dialog`) with structured metadata, collapsible
//! redacted raw detail, Markdown bug report preview, and prefilled GitHub Issue launch.

use std::collections::BTreeMap;

use clustivo_core::{format_single_error_markdown, redact_diagnostic_text};
use clustivo_i18n::{format_utc_datetime_secs, tr, tr_fmt};
use clustivo_types::{
    AppErrorLogEntry, AppErrorLogOrigin, AppErrorSessionFilter, AppErrorSeverity, AppErrorSource,
    DiagnosticExportFormat, Language,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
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

fn active_filter_count<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> usize {
    let gui = ctx.gui;
    usize::from(gui.app_error_severity_filter.is_some())
        + usize::from(gui.app_error_source_filter.is_some())
        + usize::from(gui.app_error_session_filter != AppErrorSessionFilter::All)
        + usize::from(!gui.app_error_search.trim().is_empty())
}

fn reset_all_filters<S: GuiHost>(s: &mut S, tx: &mut Tx, dispatch: fn(&mut S, &mut Tx, GuiAction)) {
    s.gui_mut().widgets.error_logs_search_edit = rune::TextEdit::new("");
    dispatch(s, tx, GuiAction::SetErrorLogSeverityFilter(None));
    dispatch(s, tx, GuiAction::SetErrorLogSourceFilter(None));
    dispatch(
        s,
        tx,
        GuiAction::SetErrorLogSessionFilter(AppErrorSessionFilter::All),
    );
    dispatch(s, tx, GuiAction::SetErrorLogSearch(String::new()));
    dispatch(s, tx, GuiAction::SetErrorLogPage(0));
}

fn apply_search_text<S: GuiHost>(
    s: &mut S,
    tx: &mut Tx,
    query: String,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    s.gui_mut().widgets.error_logs_search_edit = rune::TextEdit::new(&query);
    dispatch(s, tx, GuiAction::SetErrorLogSearch(query));
    dispatch(s, tx, GuiAction::SetErrorLogPage(0));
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
    let total_stored = gui.app_error_total_stored.max(total_loaded);
    let (all_count, err_count, warn_count, info_count) = gui.app_error_severity_counts();
    let (live_count, history_count) = gui.app_error_session_counts();
    let filters_active = active_filter_count(ctx);

    // Single pass computing per-source & active-cluster counts for pills and KPI strip.
    let mut source_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut extra_sources: Vec<AppErrorSource> = Vec::new();
    let active_cid = gui.active_cluster.as_ref().map(|c| c.as_str());
    let mut active_cluster_count = 0usize;
    for entry in &gui.app_error_logs {
        *source_counts.entry(entry.source.as_str()).or_insert(0) += 1;
        if !extra_sources.contains(&entry.source) {
            extra_sources.push(entry.source);
        }
        if let Some(cid) = active_cid
            && entry.cluster_id.as_ref().is_some_and(|c| c.as_str() == cid)
        {
            active_cluster_count += 1;
        }
    }

    let mut header_trailing = row()
        .shrink()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(chip_pill(
            &format!("{filtered_count} / {total_stored}"),
            theme,
        ));
    if filters_active > 0 {
        header_trailing = header_trailing.child(status_pill(
            &format!("{filters_active} filter"),
            k.c.info,
            theme,
        ));
    }

    // 1. Compact clickable KPI Summary Strip (fits comfortably above the fold at 960x620)
    let mut kpi_strip = row()
        .key("error-logs-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .child(kpi_filter_pill(
            "error-logs-kpi-errors",
            tr(lang, "error_logs.filter_errors"),
            err_count,
            theme.k8s.failed.fg,
            gui.app_error_severity_filter == Some(AppErrorSeverity::Error),
            move |s: &mut S, tx: &mut Tx| {
                let next = if s.gui().app_error_severity_filter == Some(AppErrorSeverity::Error) {
                    None
                } else {
                    Some(AppErrorSeverity::Error)
                };
                dispatch(s, tx, GuiAction::SetErrorLogSeverityFilter(next));
                dispatch(s, tx, GuiAction::SetErrorLogPage(0));
            },
            theme,
        ))
        .child(kpi_filter_pill(
            "error-logs-kpi-warnings",
            tr(lang, "error_logs.filter_warnings"),
            warn_count,
            theme.k8s.pending.fg,
            gui.app_error_severity_filter == Some(AppErrorSeverity::Warn),
            move |s: &mut S, tx: &mut Tx| {
                let next = if s.gui().app_error_severity_filter == Some(AppErrorSeverity::Warn) {
                    None
                } else {
                    Some(AppErrorSeverity::Warn)
                };
                dispatch(s, tx, GuiAction::SetErrorLogSeverityFilter(next));
                dispatch(s, tx, GuiAction::SetErrorLogPage(0));
            },
            theme,
        ))
        .child(kpi_filter_pill(
            "error-logs-kpi-info",
            tr(lang, "error_logs.filter_info"),
            info_count,
            k.c.info.fg,
            gui.app_error_severity_filter == Some(AppErrorSeverity::Info),
            move |s: &mut S, tx: &mut Tx| {
                let next = if s.gui().app_error_severity_filter == Some(AppErrorSeverity::Info) {
                    None
                } else {
                    Some(AppErrorSeverity::Info)
                };
                dispatch(s, tx, GuiAction::SetErrorLogSeverityFilter(next));
                dispatch(s, tx, GuiAction::SetErrorLogPage(0));
            },
            theme,
        ))
        .child(kpi_filter_pill(
            "error-logs-kpi-live",
            tr(lang, "error_logs.session_live"),
            live_count,
            theme.k8s.running.fg,
            gui.app_error_session_filter == AppErrorSessionFilter::CurrentSession,
            move |s: &mut S, tx: &mut Tx| {
                let next =
                    if s.gui().app_error_session_filter == AppErrorSessionFilter::CurrentSession {
                        AppErrorSessionFilter::All
                    } else {
                        AppErrorSessionFilter::CurrentSession
                    };
                dispatch(s, tx, GuiAction::SetErrorLogSessionFilter(next));
                dispatch(s, tx, GuiAction::SetErrorLogPage(0));
            },
            theme,
        ));
    if let Some(cid) = active_cid {
        let cid_query = cid.to_owned();
        let active_match = gui.app_error_search.trim() == cid;
        kpi_strip = kpi_strip.child(kpi_filter_pill(
            "error-logs-kpi-cluster",
            cid,
            active_cluster_count,
            k.c.text_accent,
            active_match,
            move |s: &mut S, tx: &mut Tx| {
                let next = if s.gui().app_error_search.trim() == cid_query {
                    String::new()
                } else {
                    cid_query.clone()
                };
                apply_search_text(s, tx, next, dispatch);
            },
            theme,
        ));
    }

    // 2. Upgraded 2-tier Filter Toolbar
    // Row A (`error-logs-actions-bar`): flex Search + Clear search + Copy/Export/File/Reload/Clear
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
        .min_w(160.0);

    let copy_all_label = tr_fmt(
        lang,
        "error_logs.btn_copy_all",
        &[("count", &filtered_count.to_string())],
    );
    let mut actions_row = row()
        .key("error-logs-actions-bar")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(7.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(search_input);

    if !gui.app_error_search.is_empty() {
        actions_row = actions_row.child(
            Button::new("×")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    apply_search_text(s, tx, String::new(), dispatch);
                })
                .build(k)
                .key("error-logs-search-clear-btn")
                .label(tr(lang, "table.clear")),
        );
    }

    actions_row = actions_row
        .child(
            el().w(1.0)
                .h(18.0)
                .fill(k.c.border_weak)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            Button::new(copy_all_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(filtered_count == 0)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyAllErrorBugReports);
                })
                .build(k)
                .key("error-logs-copy-all-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_export_md"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenAppLogFile);
                })
                .build(k)
                .key("error-logs-open-file-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_reload"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearAppErrorLogs);
                })
                .build(k)
                .key("error-logs-clear-btn"),
        );

    // Row B (`error-logs-sev-session-bar`): segmented Severity & Session trays + Reset Filters
    let sev_tray = row()
        .shrink()
        .min_w(0.0)
        .gap(2.0)
        .padding(2.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_muted)
        .flex_wrap()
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
        ));

    let session_tray = row()
        .shrink()
        .min_w(0.0)
        .gap(2.0)
        .padding(2.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_muted)
        .flex_wrap()
        .center_y()
        .child(
            text(tr(lang, "error_logs.session_label"))
                .px(4.0)
                .font(theme.ty_overline)
                .color(k.c.text_faint)
                .shrink_by(0.0),
        )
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

    let mut sev_session_row = row()
        .key("error-logs-sev-session-bar")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(sev_tray)
        .child(session_tray)
        .child(spacer());

    if filters_active > 0 {
        sev_session_row = sev_session_row.child(
            Button::new("Reset")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    reset_all_filters(s, tx, dispatch);
                })
                .build(k)
                .key("error-logs-reset-filters-btn"),
        );
    }

    // Row C (`error-logs-source-bar`): subtle `bg_deep` strip of live-counted Source pills
    let mut sources = vec![
        AppErrorSource::K8s,
        AppErrorSource::Core,
        AppErrorSource::Helm,
        AppErrorSource::Terminal,
        AppErrorSource::Updater,
        AppErrorSource::Gui,
        AppErrorSource::Panic,
    ];
    for src in extra_sources {
        if !sources.contains(&src) {
            sources.push(src);
        }
    }
    let mut source_row = row()
        .key("error-logs-source-bar")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(4.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
        .child(
            text(tr(lang, "error_logs.source_label"))
                .pr(2.0)
                .font(theme.ty_overline)
                .color(k.c.text_faint)
                .shrink_by(0.0),
        )
        .child(
            Button::new(tr(lang, "error_logs.source_all"))
                .variant(if gui.app_error_source_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetErrorLogSourceFilter(None));
                    dispatch(s, tx, GuiAction::SetErrorLogPage(0));
                })
                .build(k)
                .key("error-logs-src-all"),
        );
    for src in sources {
        let active = gui.app_error_source_filter == Some(src);
        let cnt = source_counts.get(src.as_str()).copied().unwrap_or(0);
        let label = if cnt > 0 {
            format!("{} ({cnt})", source_label(lang, src))
        } else {
            source_label(lang, src).to_owned()
        };
        source_row = source_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetErrorLogSourceFilter(Some(src)));
                    dispatch(s, tx, GuiAction::SetErrorLogPage(0));
                })
                .build(k)
                .key(format!("error-logs-src-{}", src.as_str())),
        );
    }

    let mut toolbar_card = col()
        .key("error-logs-toolbar")
        .w_full()
        .min_w(0.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
        .child(actions_row)
        .child(h_divider(k.c.border_muted))
        .child(sev_session_row)
        .child(h_divider(k.c.border_muted))
        .child(source_row);
    if !theme.card_shadow.is_empty() {
        toolbar_card = k.elevate(toolbar_card, &theme.card_shadow);
    }

    // 3. Paginated list body (50 entries/page) with smart empty states
    let total_pages = filtered_count.div_ceil(ERROR_LOGS_PAGE_SIZE).max(1);
    let page = gui.app_error_page.min(total_pages - 1);
    let start_idx = page * ERROR_LOGS_PAGE_SIZE;
    let end_idx = (start_idx + ERROR_LOGS_PAGE_SIZE).min(filtered_count);

    let list_body = if filtered.is_empty() {
        if total_loaded > 0 && filters_active > 0 {
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .center()
                .gap(8.0)
                .child(empty_state(
                    "No Matching Log Entries",
                    "Adjust your severity, session, source, or search filters to inspect recorded entries.",
                    theme,
                ))
                .child(
                    Button::new("Clear Filters")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            reset_all_filters(s, tx, dispatch);
                        })
                        .build(k)
                        .key("error-logs-empty-reset-btn"),
                )
        } else {
            empty_state(
                tr(lang, "error_logs.empty_title"),
                tr(lang, "error_logs.empty_body"),
                theme,
            )
        }
    } else {
        let mut rows_col = col().key("error-logs-list").w_full().min_w(0.0).gap(6.0);
        for (rel_idx, entry) in filtered[start_idx..end_idx].iter().enumerate() {
            let selected = gui.selected_app_error_id == Some(entry.id);
            rows_col = rows_col.child(render_error_log_row(entry, rel_idx, selected, ctx));
        }

        let prev_page = page.saturating_sub(1);
        let next_page = (page + 1).min(total_pages - 1);
        let pagination = row()
            .key("error-logs-pagination")
            .w_full()
            .min_w(0.0)
            .pt(6.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(format!(
                    "Showing {}–{} of {filtered_count}",
                    start_idx + 1,
                    end_idx
                ))
                .font(theme.ty_overline)
                .color(k.c.text_faint)
                .truncate()
                .shrink()
                .min_w(0.0),
            )
            .child(spacer())
            .child(
                Button::new("‹")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(page == 0)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetErrorLogPage(next_page));
                    })
                    .build(k)
                    .label(tr(lang, "a11y.next_page")),
            );
        rows_col = rows_col.child(pagination);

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

    // 4. Enriched Detail Modal mounted cleanly into `layer` when open
    if gui.app_error_detail_modal_open
        && let Some(selected_entry) = gui.selected_app_error_entry()
    {
        mount_error_log_detail_modal(ctx, selected_entry, layer);
    }

    let summary_24h_strip = gui
        .error_log_summary_24h
        .as_ref()
        .filter(|s| s.total > 0)
        .map(|sum| {
            let mut s_row = row()
                .key("error-logs-24h-summary-strip")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(6.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .child(
                    text("Last 24h")
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .shrink_by(0.0),
                )
                .child(chip_pill(&format!("{} total", sum.total), theme));
            if sum.panic_count > 0 {
                s_row = s_row.child(status_pill(
                    &format!("{} panic", sum.panic_count),
                    theme.k8s.failed,
                    theme,
                ));
            }
            if sum.error_count > 0 {
                s_row = s_row.child(status_pill(
                    &format!("{} error", sum.error_count),
                    theme.k8s.failed,
                    theme,
                ));
            }
            if sum.warn_count > 0 {
                s_row = s_row.child(status_pill(
                    &format!("{} warn", sum.warn_count),
                    theme.k8s.pending,
                    theme,
                ));
            }
            for (cid, cnt) in sum.top_clusters.iter().take(4) {
                let cid_query = cid.clone();
                s_row = s_row.child(
                    Button::new(format!("{cid} ({cnt})"))
                        .variant(if gui.app_error_search.trim() == cid {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let next = if s.gui().app_error_search.trim() == cid_query {
                                String::new()
                            } else {
                                cid_query.clone()
                            };
                            apply_search_text(s, tx, next, dispatch);
                        })
                        .build(k),
                );
            }
            s_row
        });

    let mut page = col()
        .key("error-logs-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(12.0)
        .gap(8.0)
        .child(view_header(
            tr(lang, "error_logs.title"),
            tr(lang, "error_logs.subtitle"),
            Some(header_trailing),
            theme,
        ))
        .child(kpi_strip);
    if let Some(strip) = summary_24h_strip {
        page = page.child(strip);
    }
    page.child(toolbar_card)
        .child(h_divider(k.c.border_weak))
        .child(list_body)
}

fn kpi_filter_pill<S: GuiHost>(
    key_id: &str,
    label: &str,
    count: usize,
    accent: rune::Color,
    active: bool,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    col()
        .key(key_id.to_owned())
        .role("button")
        .label(format!("{label}: {count}"))
        .grow(1.0)
        .shrink()
        .min_w(104.0)
        .radius(6.0)
        .fill(if active { k.c.layer_02 } else { k.c.layer_01 })
        .border(1.0, if active { accent } else { k.c.border_weak })
        .on_press(on_press)
        .child(el().w_full().h(2.0).radius(1.0).fill(accent).a11y_hidden())
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(4.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(label)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    text(count.to_string())
                        .font(theme.ty_mono_num)
                        .color(accent)
                        .shrink_by(0.0),
                ),
        )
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
            if matches!(sev, Some(AppErrorSeverity::Error | AppErrorSeverity::Panic)) {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Submit
            }
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetErrorLogSeverityFilter(sev));
            dispatch(s, tx, GuiAction::SetErrorLogPage(0));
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
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetErrorLogSessionFilter(session));
            dispatch(s, tx, GuiAction::SetErrorLogPage(0));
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

    let mut badges_row = row()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(entry.severity.as_str(), sev_colors, theme))
        .child(chip_pill(origin_label(lang, entry.origin), theme))
        .child(chip_pill(source_label(lang, entry.source), theme));

    if let Some(ref cid) = entry.cluster_id {
        let cid_query = cid.0.clone();
        badges_row = badges_row.child(
            Button::new(cid.0.clone())
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    apply_search_text(s, tx, cid_query.clone(), dispatch);
                })
                .build(k)
                .key(format!("error-log-row-cluster-{idx}")),
        );
    }
    if let Some(ref code) = entry.error_code {
        badges_row = badges_row.child(chip_pill(code, theme));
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
    badges_row = badges_row.child(spacer()).child(
        text(ts_utc)
            .font(theme.ty_mono_num)
            .color(k.c.text_faint)
            .shrink_by(0.0),
    );

    let footer_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(entry.target.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            Button::new("Copy")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let Some(found) = s
                        .gui()
                        .app_error_logs
                        .iter()
                        .find(|e| e.id == entry_id)
                        .cloned()
                    else {
                        return;
                    };
                    let diag_env = s.gui().build_diagnostic_env();
                    let (md, _) = format_single_error_markdown(&found, &s.gui().profile, &diag_env);
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: "Error Entry".to_owned(),
                            text: md,
                            sensitive: false,
                        },
                    );
                })
                .build(k)
                .key(format!("error-log-row-copy-{idx}")),
        )
        .child(
            Button::new("Ask AI")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AskAiAboutErrorLog(entry_id));
                })
                .build(k)
                .key(format!("error-log-row-ai-{idx}")),
        );

    let message_hit_area = col()
        .role("button")
        .label(format!(
            "[{}] {}: {}",
            entry.severity.as_str(),
            source_label(lang, entry.source),
            entry.message
        ))
        .w_full()
        .min_w(0.0)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SelectErrorLog(entry_id));
        })
        .child(
            text(entry.message.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .w_full()
                .shrink()
                .min_w(0.0),
        );

    let card_inner = col()
        .grow(1.0)
        .min_w(0.0)
        .px(11.0)
        .py(7.0)
        .gap(4.0)
        .child(badges_row)
        .child(message_hit_area)
        .child(footer_row);

    row()
        .key(format!("error-log-row-{idx}"))
        .w_full()
        .min_w(0.0)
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
        .child(
            el().w(3.0)
                .radius(2.0)
                .fill(sev_colors.fg)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(card_inner)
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

    // 2. Full wrapped Message card with severity accent bar + Copy Message button
    let copy_msg_header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .child(
            text(tr(lang, "error_logs.field_message").to_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            Button::new("Copy Message")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let Some(found) = s.gui().app_error_logs.iter().find(|e| e.id == entry_id)
                    else {
                        return;
                    };
                    let (redacted_msg, _) = redact_diagnostic_text(&found.message, true);
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: "Error Message".to_owned(),
                            text: redacted_msg,
                            sensitive: false,
                        },
                    );
                })
                .build(k)
                .key("error-log-copy-message-btn"),
        );

    let message_card = row()
        .key("error-log-detail-message-card")
        .w_full()
        .min_w(0.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            el().w(3.0)
                .radius(2.0)
                .fill(sev_colors.fg)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .padding(11.0)
                .gap(6.0)
                .child(copy_msg_header)
                .child(
                    text(entry.message.clone())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .selectable(true)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );

    // 3. Structured Metadata KV card with hairline dividers
    let mut meta_card = card_shell(theme)
        .key("error-log-detail-meta-card")
        .gap(3.0)
        .child(kv_row(
            tr(lang, "error_logs.field_severity"),
            entry.severity.as_str(),
            theme,
        ))
        .child(h_divider(k.c.border_muted))
        .child(kv_row(
            tr(lang, "error_logs.field_source"),
            source_label(lang, entry.source),
            theme,
        ))
        .child(h_divider(k.c.border_muted))
        .child(kv_row(
            tr(lang, "error_logs.field_origin"),
            origin_label(lang, entry.origin),
            theme,
        ))
        .child(h_divider(k.c.border_muted))
        .child(kv_row(
            tr(lang, "error_logs.field_target"),
            &entry.target,
            theme,
        ))
        .child(h_divider(k.c.border_muted))
        .child(kv_row(
            tr(lang, "error_logs.field_timestamp"),
            &ts_utc,
            theme,
        ));

    if let Some(ref cid) = entry.cluster_id {
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(kv_row(
            tr(lang, "error_logs.field_cluster"),
            cid.as_str(),
            theme,
        ));
    }
    if let Some(ref code) = entry.error_code {
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(kv_row(
            tr(lang, "error_logs.field_error_code"),
            code,
            theme,
        ));
    }
    if let Some(errno) = entry.os_errno {
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(kv_row(
            tr(lang, "error_logs.field_os_errno"),
            &errno.to_string(),
            theme,
        ));
    }
    if let Some(ref callsite) = entry.callsite {
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(col().grow(1.0).min_w(0.0).child(kv_row(
                    tr(lang, "error_logs.field_callsite"),
                    callsite,
                    theme,
                )))
                .child(
                    Button::new("Copy")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let Some(cs) = s
                                .gui()
                                .app_error_logs
                                .iter()
                                .find(|e| e.id == entry_id)
                                .and_then(|e| e.callsite.as_deref())
                            else {
                                return;
                            };
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "Callsite".to_owned(),
                                    text: cs.to_owned(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k)
                        .key("error-log-copy-callsite-btn"),
                ),
        );
    }
    if let Some(ref thread_name) = entry.thread_name {
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(kv_row(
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
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(kv_row(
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
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(kv_row(
            tr(lang, "error_logs.field_occurrences"),
            &range_text,
            theme,
        ));
    }
    if !entry.span_trace.is_empty() {
        meta_card = meta_card.child(h_divider(k.c.border_muted)).child(kv_row(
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
                            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AskAiAboutErrorLog(entry_id));
                })
                .build(k)
                .key("error-log-ask-ai-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_github_issue"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenPrefilledGithubIssue);
                })
                .build(k)
                .key("error-log-github-issue-btn"),
        )
        .child(
            Button::new(tr(lang, "error_logs.btn_copy_report"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyErrorBugReport);
                })
                .build(k)
                .key("error-log-copy-report-btn"),
        )
        .child(
            Button::new(tr(lang, "action.close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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

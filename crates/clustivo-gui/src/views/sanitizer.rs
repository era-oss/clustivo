//! Agentless Popeye-Style Cluster Sanitizer view (`:san`) with Score Gauge (0-100 + Grade A-F),
//! category mini-bars, severity filter pills (`All`/`Error`/`Warning`/`Info`), and `CLV-xxx` findings.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use clustivo_i18n::tr;
use clustivo_types::SanitizerSeverity;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, score_ring, status_pill, view_header,
};

fn category_filter_store() -> &'static Mutex<Option<String>> {
    static STORE: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(None))
}

fn namespace_filter_store() -> &'static Mutex<Option<String>> {
    static STORE: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(None))
}

fn read_filter(store: &Mutex<Option<String>>) -> Option<String> {
    store.lock().ok().and_then(|g| g.clone())
}

fn write_filter(store: &Mutex<Option<String>>, val: Option<String>) {
    if let Ok(mut g) = store.lock() {
        *g = val;
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new(tr(lang, "sanitizer.run"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunSanitizer);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "table.export_json"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSanitizer { sarif: false });
                })
                .build(k)
                .key("sanitizer-export-json-btn"),
        )
        .child(
            Button::new(tr(lang, "security.export_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSanitizer { sarif: true });
                })
                .build(k)
                .key("sanitizer-export-sarif-btn"),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.sanitizer"),
            "Pure-Rust agentless cluster linter (CLV-101..CLV-599) — zero in-cluster agents",
            Some(trailing),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|c| c.sanitizer_report.as_ref())
    else {
        return content.child(empty_state(
            "Sanitizer Report Not Run",
            "Click `Run Sanitizer` or run `:san` to audit your active cluster.",
            theme,
        ));
    };

    let err_count = report
        .findings
        .iter()
        .filter(|f| f.severity == SanitizerSeverity::Error)
        .count();
    let warn_count = report
        .findings
        .iter()
        .filter(|f| f.severity == SanitizerSeverity::Warn)
        .count();
    let info_count = report
        .findings
        .iter()
        .filter(|f| f.severity == SanitizerSeverity::Info)
        .count();

    let score_colors = if report.score >= 85 {
        theme.k8s.running
    } else if report.score >= 65 {
        theme.k8s.pending
    } else {
        theme.k8s.failed
    };

    // Popeye Score Gauge Card + Category Score Breakdown
    let mut cat_bars = col().grow(1.0).min_w(220.0).gap(6.0);
    for (cat, score) in &report.category_scores {
        cat_bars = cat_bars.child(
            Progress::new(Some((*score as f32 / 100.0).clamp(0.0, 1.0)))
                .label(cat.clone())
                .show_value()
                .build(k),
        );
    }

    let gauge_card = card_shell(theme).key("sanitizer-score-card").child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(18.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                row()
                    .gap(14.0)
                    .center_y()
                    .shrink_by(0.0)
                    .child(score_ring(
                        report.score as f32 / 100.0,
                        64.0,
                        score_colors.fg,
                        k.c.icon_muted,
                        "Cluster Sanitizer Score",
                    ))
                    .child(
                        col()
                            .gap(4.0)
                            .child(
                                text(format!("{} / 100", report.score))
                                    .font(theme.ty_kpi)
                                    .color(score_colors.fg),
                            )
                            .child(
                                row()
                                    .gap(6.0)
                                    .center_y()
                                    .child(status_pill(
                                        &format!("Grade {}", report.grade),
                                        score_colors,
                                        theme,
                                    ))
                                    .child(chip_pill(
                                        &format!("{} findings", report.findings.len()),
                                        theme,
                                    )),
                            )
                            .child(
                                text(format!("{} suppressed rules", report.suppressed_count))
                                    .font(k.ty.small)
                                    .color(k.c.text_faint),
                            ),
                    ),
            )
            .child(cat_bars),
    );
    content = content.child(gauge_card);

    // Severity Filter Pills
    let filters = [
        (None, format!("All ({})", report.findings.len())),
        (
            Some(SanitizerSeverity::Error),
            format!("Error ({err_count})"),
        ),
        (
            Some(SanitizerSeverity::Warn),
            format!("Warning ({warn_count})"),
        ),
        (
            Some(SanitizerSeverity::Info),
            format!("Info ({info_count})"),
        ),
    ];
    let mut filter_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for (sev, label) in filters {
        let active = gui.sanitizer_severity_filter == sev;
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    match sev {
                        Some(SanitizerSeverity::Error) => ButtonVariant::Danger,
                        _ => ButtonVariant::Submit,
                    }
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSanitizerSeverityFilter(sev));
                })
                .build(k),
        );
    }
    // Category & Namespace filter chips (`T4-53`)
    let active_cat = read_filter(category_filter_store());
    let active_ns = read_filter(namespace_filter_store());

    let mut cat_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut ns_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in &report.findings {
        *cat_counts.entry(f.category.clone()).or_insert(0) += 1;
        let ns_key = f
            .target
            .namespace
            .clone()
            .unwrap_or_else(|| "(cluster)".to_owned());
        *ns_counts.entry(ns_key).or_insert(0) += 1;
    }

    if active_cat.is_some() || active_ns.is_some() || gui.sanitizer_severity_filter.is_some() {
        filter_bar = filter_bar.child(
            Button::new("Reset Filters")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    write_filter(category_filter_store(), None);
                    write_filter(namespace_filter_store(), None);
                    dispatch(s, tx, GuiAction::SetSanitizerSeverityFilter(None));
                })
                .build(k)
                .key("sanitizer-reset-filters-btn"),
        );
    }
    filter_bar = filter_bar.child(spacer());
    content = content.child(filter_bar);

    if !cat_counts.is_empty() {
        let mut cat_bar = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text("Category:")
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            )
            .child(
                Button::new("All")
                    .variant(if active_cat.is_none() {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                        write_filter(category_filter_store(), None);
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key("sanitizer-cat-all"),
            );
        for (cat, count) in &cat_counts {
            let is_active = active_cat.as_deref() == Some(cat.as_str());
            let cat_click = cat.clone();
            cat_bar = cat_bar.child(
                Button::new(format!("{cat} ({count})"))
                    .variant(if is_active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                        write_filter(category_filter_store(), Some(cat_click.clone()));
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key(format!("sanitizer-cat-{cat}")),
            );
        }
        content = content.child(cat_bar);
    }

    if !ns_counts.is_empty() {
        let mut ns_bar = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text("Namespace:")
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            )
            .child(
                Button::new("All")
                    .variant(if active_ns.is_none() {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                        write_filter(namespace_filter_store(), None);
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key("sanitizer-ns-all"),
            );
        for (ns, count) in &ns_counts {
            let is_active = active_ns.as_deref() == Some(ns.as_str());
            let ns_click = ns.clone();
            ns_bar = ns_bar.child(
                Button::new(format!("{ns} ({count})"))
                    .variant(if is_active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                        write_filter(namespace_filter_store(), Some(ns_click.clone()));
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key(format!("sanitizer-ns-{ns}")),
            );
        }
        content = content.child(ns_bar);
    }

    // Categorized Findings Table / Cards
    let filtered: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            gui.sanitizer_severity_filter
                .is_none_or(|sev| f.severity == sev)
                && active_cat.as_deref().is_none_or(|cat| f.category == cat)
                && active_ns
                    .as_deref()
                    .is_none_or(|ns| f.target.namespace.as_deref().unwrap_or("(cluster)") == ns)
        })
        .collect();

    if filtered.is_empty() {
        content = content.child(empty_state(
            "No Matching Findings",
            "Relax the severity filter above to inspect all sanitizer results.",
            theme,
        ));
    } else {
        let mut table_card = card_shell(theme).gap(6.0);
        table_card = table_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .pb(2.0)
                .center_y()
                .child(
                    text(format!("FINDINGS ({})", filtered.len()))
                        .font(theme.ty_overline)
                        .color(k.c.text_faint),
                )
                .child(spacer())
                .child(
                    text("Click Inspect to open resource drawer")
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );

        for finding in filtered {
            let (sev_label, colors) = match finding.severity {
                SanitizerSeverity::Error => ("ERROR", theme.k8s.failed),
                SanitizerSeverity::Warn => ("WARN", theme.k8s.pending),
                SanitizerSeverity::Info => ("INFO", k.c.info),
            };
            let nav_key = finding.target.clone();
            table_card = table_card.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(5.0)
                    .radius(6.0)
                    .fill(k.c.bg_base)
                    .border(1.0, colors.border.alpha(0.6))
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(status_pill(
                                &format!("{} · {sev_label}", finding.rule_id),
                                colors,
                                theme,
                            ))
                            .child(
                                text(finding.target.display_qualified())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0)
                                    .min_w(120.0),
                            )
                            .child(chip_pill(&finding.category, theme))
                            .child(
                                Button::new("Inspect")
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::OpenInspector {
                                                key: nav_key.clone(),
                                                tab: InspectorTab::Overview,
                                            },
                                        );
                                    })
                                    .build(k),
                            ),
                    )
                    .child(
                        text(finding.message.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(
                        text(format!("Remediation: {}", finding.remediation))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
        content = content.child(table_card);
    }

    col()
        .key("sanitizer-view")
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

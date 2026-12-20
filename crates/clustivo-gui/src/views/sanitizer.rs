//! Agentless Popeye-Style Cluster Sanitizer view (`:san`) with Score Gauge (0-100 + Grade A-F),
//! category mini-bars, severity filter pills (`All`/`Error`/`Warning`/`Info`), and `CLV-xxx` findings.

use clustivo_i18n::tr;
use clustivo_types::SanitizerSeverity;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, score_ring, status_pill, view_header,
};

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
    filter_bar = filter_bar.child(spacer());
    content = content.child(filter_bar);

    // Categorized Findings Table / Cards
    let filtered: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            gui.sanitizer_severity_filter
                .is_none_or(|sev| f.severity == sev)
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

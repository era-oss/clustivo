//! Agentless Popeye-Style Cluster Sanitizer view (`:san`, Track F upgradeable module).

use clustivo_i18n::tr;
use clustivo_types::SanitizerSeverity;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let run_btn = Button::new(tr(lang, "sanitizer.run"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RunSanitizer);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.sanitizer"),
            "Pure-Rust agentless cluster linter (`CLV-101..CLV-599`)",
            Some(run_btn),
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

    let score_colors = if report.score >= 85 {
        theme.k8s.running
    } else if report.score >= 65 {
        theme.k8s.pending
    } else {
        theme.k8s.failed
    };

    content = content.child(
        card_shell(theme).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .center_y()
                .child(
                    text(format!("{} / 100", report.score))
                        .font(theme.ty_kpi)
                        .color(score_colors.fg),
                )
                .child(status_pill(
                    &format!("Grade {}", report.grade),
                    score_colors,
                    theme,
                ))
                .child(chip_pill(
                    &format!("{} findings", report.findings.len()),
                    theme,
                ))
                .child(spacer()),
        ),
    );

    for finding in &report.findings {
        let colors = match finding.severity {
            SanitizerSeverity::Error => theme.k8s.failed,
            SanitizerSeverity::Warn => theme.k8s.pending,
            SanitizerSeverity::Info => k.c.info,
        };
        let nav_key = finding.target.clone();
        content = content.child(
            card_shell(theme)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(status_pill(&finding.rule_id, colors, theme))
                        .child(chip_pill(&finding.category, theme))
                        .child(
                            text(finding.target.display_qualified())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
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

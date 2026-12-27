//! Universal Policy Reports Hub (`F-20.3`, `:policies`).
//!
//! Aggregates `wgpolicyk8s.io` PolicyReport / ClusterPolicyReport, Gatekeeper, Kyverno, Trivy,
//! Kubescape, Falco, and `MutatingAdmissionPolicy` findings with Pass/Fail/Warn KPI strip,
//! engine/source filters, severity pills, and clickable resource jumps.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ClusterConnectionState, PolicyReportFinding, PolicyReportResult, SecuritySeverity,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{
    KpiItem, empty_state_with_action, kpi_strip as ds_kpi_strip, workbench_header,
};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_SECURITY;
use crate::state::{GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, chrome};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn result_label(lang: clustivo_types::Language, result: PolicyReportResult) -> &'static str {
    match result {
        PolicyReportResult::Pass => tr(lang, "policy_reports.pass"),
        PolicyReportResult::Fail => tr(lang, "policy_reports.fail"),
        PolicyReportResult::Warn => tr(lang, "policy_reports.warn"),
        PolicyReportResult::Error => tr(lang, "pf.state_error"),
        PolicyReportResult::Skip => tr(lang, "security.skip"),
    }
}

fn result_colors(result: PolicyReportResult, theme: &ClustivoTheme) -> StateColors {
    match result {
        PolicyReportResult::Pass => theme.k8s.running,
        PolicyReportResult::Fail | PolicyReportResult::Error => theme.k8s.failed,
        PolicyReportResult::Warn => theme.k8s.pending,
        PolicyReportResult::Skip => theme.k8s.neutral,
    }
}

fn severity_label(lang: clustivo_types::Language, sev: SecuritySeverity) -> &'static str {
    match sev {
        SecuritySeverity::Critical => tr(lang, "rca.step_critical"),
        SecuritySeverity::High => tr(lang, "security.kpi_high"),
        SecuritySeverity::Medium => tr(lang, "security.sev_medium"),
        SecuritySeverity::Low => tr(lang, "security.sev_low"),
        SecuritySeverity::Unknown => tr(lang, "inspector.conditions.state_unknown"),
    }
}

fn result_glyph(result: PolicyReportResult) -> StatusGlyph {
    match result {
        PolicyReportResult::Pass => StatusGlyph::CircleFilled,
        PolicyReportResult::Fail | PolicyReportResult::Error => StatusGlyph::Diamond,
        PolicyReportResult::Warn => StatusGlyph::Triangle,
        PolicyReportResult::Skip => StatusGlyph::CircleDashed,
    }
}

fn severity_glyph(sev: SecuritySeverity) -> StatusGlyph {
    match sev {
        SecuritySeverity::Critical | SecuritySeverity::High => StatusGlyph::Diamond,
        SecuritySeverity::Medium => StatusGlyph::Triangle,
        SecuritySeverity::Low => StatusGlyph::CirclePartial,
        SecuritySeverity::Unknown => StatusGlyph::CircleDashed,
    }
}

fn severity_colors(sev: SecuritySeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        SecuritySeverity::Critical | SecuritySeverity::High => theme.k8s.failed,
        SecuritySeverity::Medium => theme.k8s.pending,
        SecuritySeverity::Low => theme.kit.c.info,
        SecuritySeverity::Unknown => theme.k8s.neutral,
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectPolicyReports);
        })
        .build(k)
        .key("policy-reports-refresh-btn");

    let mut root = col()
        .key("view-policy-reports")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "policy_reports.title"),
            tr(lang, "policy_reports.nav"),
            Some(&ICON_SECURITY),
            Some(refresh_btn),
            theme,
        ));

    let is_connecting = gui.active_cluster_state().is_some_and(|cs| {
        matches!(
            cs.entry.connection_state,
            ClusterConnectionState::Connecting
        )
    });
    let Some(summary) = gui
        .active_cluster_state()
        .and_then(|cs| cs.policy_reports.as_ref())
    else {
        if is_connecting {
            return root.child(skeleton_table_rows(
                6,
                ctx.reduced_motion,
                theme,
                tr(lang, "policy_reports.loading"),
            ));
        }
        return root.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "policy_reports.title"),
            tr(lang, "policy_reports.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectPolicyReports);
            }),
        ));
    };

    // 1. Pass / Fail / Warn / Error / Skip KPI strip
    let pass_s = summary.pass_count.to_string();
    let fail_s = summary.fail_count.to_string();
    let warn_s = summary.warn_count.to_string();
    let err_s = summary.error_count.to_string();
    let skip_s = summary.skip_count.to_string();
    let kpi_strip = ds_kpi_strip(
        &[
            KpiItem {
                key: "policy-kpi-pass",
                label: tr(lang, "policy_reports.pass"),
                value: &pass_s,
                value_color: Some(theme.k8s.running.fg),
                active: false,
            },
            KpiItem {
                key: "policy-kpi-fail",
                label: tr(lang, "policy_reports.fail"),
                value: &fail_s,
                value_color: Some(theme.k8s.failed.fg),
                active: false,
            },
            KpiItem {
                key: "policy-kpi-warn",
                label: tr(lang, "policy_reports.warn"),
                value: &warn_s,
                value_color: Some(theme.k8s.pending.fg),
                active: false,
            },
            KpiItem {
                key: "policy-kpi-error",
                label: tr(lang, "pf.state_error"),
                value: &err_s,
                value_color: Some(theme.k8s.failed.fg),
                active: false,
            },
            KpiItem {
                key: "policy-kpi-skip",
                label: tr(lang, "security.skip"),
                value: &skip_s,
                value_color: Some(theme.k8s.neutral.fg),
                active: false,
            },
        ],
        theme,
    )
    .key("policy-reports-kpi-strip");

    // 2. Engine source filter pills
    let mut source_bar = row()
        .key("policy-reports-source-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(tr(lang, "policy_reports.source_filter"), theme))
        .child(
            Button::new(tr_fmt(
                lang,
                "security.filter_all_count",
                &[("count", &summary.findings.len().to_string())],
            ))
            .variant(if gui.policy_source_filter.is_none() {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetPolicySourceFilter(None));
            })
            .build(k)
            .key("policy-source-all"),
        );

    for src in &summary.detected_sources {
        let active = gui.policy_source_filter.as_deref() == Some(src.as_str());
        let src_owned = src.clone();
        source_bar = source_bar.child(
            Button::new(src.clone())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetPolicySourceFilter(Some(src_owned.clone())),
                    );
                })
                .build(k)
                .key(format!("policy-source-{src}")),
        );
    }

    // 3. Severity breakdown pills
    let filtered: Vec<&PolicyReportFinding> = summary
        .findings
        .iter()
        .filter(|f| {
            gui.policy_source_filter
                .as_deref()
                .is_none_or(|src| f.source.eq_ignore_ascii_case(src))
        })
        .collect();

    let crit = filtered
        .iter()
        .filter(|f| f.severity == SecuritySeverity::Critical)
        .count();
    let high = filtered
        .iter()
        .filter(|f| f.severity == SecuritySeverity::High)
        .count();
    let med = filtered
        .iter()
        .filter(|f| f.severity == SecuritySeverity::Medium)
        .count();
    let low = filtered
        .iter()
        .filter(|f| f.severity == SecuritySeverity::Low)
        .count();

    let has_mutating = summary.findings.iter().any(|f| {
        f.category.to_ascii_lowercase().contains("mutating")
            || f.source.to_ascii_lowercase().contains("mutating")
            || f.policy.to_ascii_lowercase().contains("mutating")
    });

    let mut sev_row = row()
        .key("policy-reports-severity-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(
            &tr_fmt(
                lang,
                "policy_reports.critical_count",
                &[("count", &crit.to_string())],
            ),
            if crit > 0 {
                StatusGlyph::Diamond
            } else {
                StatusGlyph::CircleFilled
            },
            theme.k8s.failed,
            theme,
        ))
        .child(ds_status_pill(
            &tr_fmt(
                lang,
                "policy_reports.high_count",
                &[("count", &high.to_string())],
            ),
            if high > 0 {
                StatusGlyph::Diamond
            } else {
                StatusGlyph::CircleFilled
            },
            theme.k8s.failed,
            theme,
        ))
        .child(ds_status_pill(
            &tr_fmt(
                lang,
                "policy_reports.medium_count",
                &[("count", &med.to_string())],
            ),
            if med > 0 {
                StatusGlyph::Triangle
            } else {
                StatusGlyph::CircleFilled
            },
            theme.k8s.pending,
            theme,
        ))
        .child(ds_status_pill(
            &tr_fmt(
                lang,
                "policy_reports.low_count",
                &[("count", &low.to_string())],
            ),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
            theme,
        ));
    if has_mutating {
        sev_row = sev_row.child(chip_pill(
            tr(lang, "policy_reports.mutating_admission"),
            theme,
        ));
    }

    root = root.child(
        card_shell(theme)
            .gap(8.0)
            .child(kpi_strip)
            .child(source_bar)
            .child(sev_row),
    );

    if filtered.is_empty() {
        return root.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "security.no_matching_findings"),
            tr(lang, "policy_reports.empty_filter_detail"),
            Some(tr(lang, "policy_reports.show_all_sources")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetPolicySourceFilter(None));
            }),
        ));
    }

    let mut list_col = col()
        .key("policy-reports-findings-list")
        .w_full()
        .min_w(0.0)
        .gap(6.0);
    for (idx, finding) in filtered.iter().enumerate() {
        list_col = list_col.child(render_finding_row(finding, idx, ctx));
    }

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list_col)
            .scroll_bar(k),
    )
}

fn render_finding_row<S: GuiHost>(
    finding: &PolicyReportFinding,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };
    let mut header_row = row()
        .w_full()
        .min_w(0.0)
        .min_h(row_h)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(
            result_label(lang, finding.result),
            result_glyph(finding.result),
            result_colors(finding.result, theme),
            theme,
        ))
        .child(ds_status_pill(
            severity_label(lang, finding.severity),
            severity_glyph(finding.severity),
            severity_colors(finding.severity, theme),
            theme,
        ))
        .child(chip_pill(&finding.source, theme))
        .child(chip_pill(&finding.category, theme))
        .child(spacer());

    if let Some(target) = &finding.target {
        let target_key = target.clone();
        let target_label = match &target.namespace {
            Some(ns) => format!("{}/{}:{}", ns, target.kind.kind, target.name),
            None => format!("{}:{}", target.kind.kind, target.name),
        };
        header_row = header_row.child(
            Button::new(target_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: target_key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("policy-finding-jump-{idx}")),
        );
    }

    card_shell(theme)
        .key(format!("policy-finding-row-{idx}"))
        .child(header_row)
        .child(
            text(format!("{} / {}", finding.policy, finding.rule))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(h_divider(k.c.border_weak))
        .child(
            text(finding.message.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

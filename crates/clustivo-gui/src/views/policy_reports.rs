//! Universal Policy Reports Hub (`F-20.3`, `:policies`).
//!
//! Aggregates `wgpolicyk8s.io` PolicyReport / ClusterPolicyReport, Gatekeeper, Kyverno, Trivy,
//! Kubescape, Falco, and `MutatingAdmissionPolicy` findings with Pass/Fail/Warn KPI strip,
//! engine/source filters, severity pills, and clickable resource jumps.

use clustivo_i18n::tr;
use clustivo_types::{PolicyReportFinding, PolicyReportResult, SecuritySeverity};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

fn result_label(lang: clustivo_types::Language, result: PolicyReportResult) -> &'static str {
    match result {
        PolicyReportResult::Pass => tr(lang, "policy_reports.pass"),
        PolicyReportResult::Fail => tr(lang, "policy_reports.fail"),
        PolicyReportResult::Warn => tr(lang, "policy_reports.warn"),
        PolicyReportResult::Error => "Error",
        PolicyReportResult::Skip => "Skip",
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

fn severity_label(sev: SecuritySeverity) -> &'static str {
    match sev {
        SecuritySeverity::Critical => "Critical",
        SecuritySeverity::High => "High",
        SecuritySeverity::Medium => "Medium",
        SecuritySeverity::Low => "Low",
        SecuritySeverity::Unknown => "Unknown",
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(view_header(
            tr(lang, "policy_reports.title"),
            tr(lang, "policy_reports.nav"),
            Some(refresh_btn),
            theme,
        ));

    let Some(summary) = gui
        .active_cluster_state()
        .and_then(|cs| cs.policy_reports.as_ref())
    else {
        return root.child(empty_state(
            tr(lang, "policy_reports.title"),
            "No wgpolicyk8s.io, Gatekeeper, or MutatingAdmissionPolicy reports loaded yet.",
            theme,
        ));
    };

    // 1. Pass / Fail / Warn / Error / Skip KPI strip
    let kpi_strip = row()
        .key("policy-reports-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(kpi_card(
            tr(lang, "policy_reports.pass"),
            summary.pass_count,
            theme.k8s.running,
            theme,
        ))
        .child(kpi_card(
            tr(lang, "policy_reports.fail"),
            summary.fail_count,
            theme.k8s.failed,
            theme,
        ))
        .child(kpi_card(
            tr(lang, "policy_reports.warn"),
            summary.warn_count,
            theme.k8s.pending,
            theme,
        ))
        .child(kpi_card(
            "Error",
            summary.error_count,
            theme.k8s.failed,
            theme,
        ))
        .child(kpi_card(
            "Skip",
            summary.skip_count,
            theme.k8s.neutral,
            theme,
        ));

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
            Button::new(format!("All ({})", summary.findings.len()))
                .variant(if gui.policy_source_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(status_pill(
            &format!("Critical: {crit}"),
            theme.k8s.failed,
            theme,
        ))
        .child(status_pill(
            &format!("High: {high}"),
            theme.k8s.failed,
            theme,
        ))
        .child(status_pill(
            &format!("Medium: {med}"),
            theme.k8s.pending,
            theme,
        ))
        .child(status_pill(&format!("Low: {low}"), theme.kit.c.info, theme));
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
        return root.child(empty_state(
            "No Matching Findings",
            "All policy findings are filtered out by the selected engine source.",
            theme,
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

    let mut header_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            result_label(lang, finding.result),
            result_colors(finding.result, theme),
            theme,
        ))
        .child(status_pill(
            severity_label(finding.severity),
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

fn kpi_card(label: &str, count: usize, colors: StateColors, theme: &ClustivoTheme) -> El {
    col()
        .shrink()
        .min_w(104.0)
        .px(10.0)
        .py(6.0)
        .gap(2.0)
        .radius(6.0)
        .fill(colors.bg)
        .border(1.0, colors.border)
        .child(
            text(label)
                .font(theme.kit.ty.small)
                .color(colors.fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(count.to_string())
                .font(theme.ty_section)
                .color(colors.fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

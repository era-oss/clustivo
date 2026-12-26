//! Agentless Popeye-Style Cluster Sanitizer view (`:san`) with Score Gauge (0-100 + Grade A-F),
//! category mini-bars, severity filter pills (`All`/`Error`/`Warning`/`Info`), and `CLV-xxx` findings.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

const MAX_SANITIZER_FINDINGS_DISPLAY: usize = 100;

type SanitizerFacetKey = (String, usize, u64);
type SanitizerFacetCounts = (BTreeMap<String, usize>, BTreeMap<String, usize>);

thread_local! {
    static SANITIZER_FACET_CACHE: RefCell<Option<(SanitizerFacetKey, SanitizerFacetCounts)>> =
        const { RefCell::new(None) };
}

fn cached_sanitizer_facets(
    cluster_id: &str,
    findings: &[clustivo_types::SanitizerFinding],
) -> SanitizerFacetCounts {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for f in findings {
        f.rule_id.hash(&mut h);
        f.category.hash(&mut h);
        f.target.namespace.hash(&mut h);
    }
    let key = (cluster_id.to_owned(), findings.len(), h.finish());
    SANITIZER_FACET_CACHE.with(|slot| {
        if let Some((cached_key, cached_val)) = slot.borrow().as_ref()
            && *cached_key == key
        {
            return cached_val.clone();
        }
        let mut cat_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut ns_counts: BTreeMap<String, usize> = BTreeMap::new();
        for f in findings {
            *cat_counts.entry(f.category.clone()).or_insert(0) += 1;
            let ns_key = f
                .target
                .namespace
                .clone()
                .unwrap_or_else(|| "(cluster)".to_owned());
            *ns_counts.entry(ns_key).or_insert(0) += 1;
        }
        let out = (cat_counts, ns_counts);
        *slot.borrow_mut() = Some((key, out.clone()));
        out
    })
}

use clustivo_i18n::tr;
use clustivo_types::SanitizerSeverity;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, Progress, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, score_ring, status_pill, view_header,
};

/// Maps a Sanitizer finding rule ID or message to one of the 6 deterministic `F-22.2`
/// auto-fix rule IDs defined in `clustivo_analysis::autofix::SUPPORTED_AUTOFIX_RULES`.
fn match_autofix_rule_id(rule_id: &str, message: &str) -> Option<&'static str> {
    match rule_id.trim().to_ascii_lowercase().as_str() {
        "allow-privilege-escalation" | "clv-305" => return Some("allow-privilege-escalation"),
        "read-only-root-filesystem" | "readonly-root-fs" | "clv-304" => {
            return Some("read-only-root-filesystem");
        }
        "run-as-non-root" | "non-root" | "clv-302" => return Some("run-as-non-root"),
        "automount-sa-token" | "disable-automount-sa-token" | "clv-307" => {
            return Some("automount-sa-token");
        }
        "image-pull-policy" | "if-not-present" | "clv-105" => return Some("image-pull-policy"),
        "resource-requests-limits" | "missing-resources" | "clv-102" => {
            return Some("resource-requests-limits");
        }
        _ => {}
    }
    let msg = message.to_ascii_lowercase();
    if msg.contains("allowprivilegeescalation") || msg.contains("privilege escalation") {
        Some("allow-privilege-escalation")
    } else if msg.contains("readonlyrootfilesystem") || msg.contains("read-only root") {
        Some("read-only-root-filesystem")
    } else if msg.contains("runasnonroot") || msg.contains("run as root") {
        Some("run-as-non-root")
    } else if msg.contains("automountserviceaccounttoken") || msg.contains("automount") {
        Some("automount-sa-token")
    } else if msg.contains("imagepullpolicy") || msg.contains("pull policy") {
        Some("image-pull-policy")
    } else if msg.contains("resource requests") || msg.contains("cpu/memory requests") {
        Some("resource-requests-limits")
    } else {
        None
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunSanitizer);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "table.export_json"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSanitizer { sarif: false });
                })
                .build(k)
                .key("sanitizer-export-json-btn"),
        )
        .child(
            Button::new(tr(lang, "security.export_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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

    // Inline auto-fix unified diff preview card (`F-22.2`)
    if let Some(proposal) = gui
        .active_cluster_state()
        .and_then(|c| c.autofix_proposal.as_ref())
    {
        let patch_copy = proposal.patch_yaml.clone();
        content = content.child(
            card_shell(theme)
                .key("sanitizer-autofix-preview-card")
                .gap(6.0)
                .border(1.0, k.c.info.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(&proposal.rule_id, k.c.info, theme))
                        .child(
                            text(proposal.title.clone())
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(120.0),
                        )
                        .child(chip_pill(&proposal.target.display_qualified(), theme))
                        .child(if proposal.requires_restart {
                            status_pill("Rollout Restart", theme.k8s.pending, theme)
                        } else {
                            chip_pill("No Restart", theme)
                        })
                        .child(
                            Button::new("Copy Patch YAML")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyText {
                                            label: "Auto-Fix Patch YAML".to_owned(),
                                            text: patch_copy.clone(),
                                            sensitive: false,
                                        },
                                    );
                                })
                                .build(k),
                        ),
                )
                .child(
                    text(proposal.rationale.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    CodeView::new(&proposal.unified_diff_preview)
                        .language("diff")
                        .line_numbers(true)
                        .build(k),
                ),
        );
    }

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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSanitizerSeverityFilter(sev));
                })
                .build(k),
        );
    }
    // Category & Namespace filter chips (`T4-53`, per-instance state `U-12`)
    let active_cat = gui.view_states.sanitizer.category_filter.clone();
    let active_ns = gui.view_states.sanitizer.namespace_filter.clone();

    let cid_key = gui
        .active_cluster
        .as_ref()
        .map(|c| c.0.as_str())
        .unwrap_or("");
    let (cat_counts, ns_counts) = cached_sanitizer_facets(cid_key, &report.findings);

    if active_cat.is_some() || active_ns.is_some() || gui.sanitizer_severity_filter.is_some() {
        filter_bar = filter_bar.child(
            Button::new("Reset Filters")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    s.gui_mut().view_states.sanitizer.reset();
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
                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                        s.gui_mut().view_states.sanitizer.category_filter = None;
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
                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                        s.gui_mut().view_states.sanitizer.category_filter = Some(cat_click.clone());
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
                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                        s.gui_mut().view_states.sanitizer.namespace_filter = None;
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
                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                        s.gui_mut().view_states.sanitizer.namespace_filter = Some(ns_click.clone());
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

        let total_filtered = filtered.len();
        for finding in filtered.into_iter().take(MAX_SANITIZER_FINDINGS_DISPLAY) {
            let (sev_label, colors) = match finding.severity {
                SanitizerSeverity::Error => ("ERROR", theme.k8s.failed),
                SanitizerSeverity::Warn => ("WARN", theme.k8s.pending),
                SanitizerSeverity::Info => ("INFO", k.c.info),
            };
            let nav_key = finding.target.clone();
            let autofix_rule = match_autofix_rule_id(&finding.rule_id, &finding.message);
            let mut finding_header = row()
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
                .child(chip_pill(&finding.category, theme));
            if let Some(rule_id) = autofix_rule {
                let fix_target = finding.target.clone();
                finding_header = finding_header.child(
                    Button::new(tr(lang, "compliance.preview_fix"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::GenerateAutoFixPatch {
                                    target: fix_target.clone(),
                                    rule_id: rule_id.to_owned(),
                                },
                            );
                        })
                        .build(k),
                );
            }
            finding_header = finding_header.child(
                Button::new("Inspect")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
            );
            table_card = table_card.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(5.0)
                    .radius(6.0)
                    .fill(k.c.bg_base)
                    .border(1.0, colors.border.alpha(0.6))
                    .child(finding_header)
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
        if total_filtered > MAX_SANITIZER_FINDINGS_DISPLAY {
            table_card = table_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(10.0)
                    .py(6.0)
                    .radius(6.0)
                    .fill(k.c.layer_02)
                    .child(
                        text(format!(
                            "Showing {MAX_SANITIZER_FINDINGS_DISPLAY} of {total_filtered} findings. Use severity, category, or namespace filters above to narrow results."
                        ))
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

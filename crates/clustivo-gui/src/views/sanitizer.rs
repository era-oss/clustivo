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

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{ClusterConnectionState, SanitizerSeverity};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, Progress, ScrollBar};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_SECURITY;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, score_ring};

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
        .child(workbench_header(
            tr(lang, "nav.sanitizer"),
            tr(lang, "sanitizer.subtitle"),
            Some(&ICON_SECURITY),
            Some(trailing),
            theme,
        ));

    let is_connecting = gui
        .active_cluster_state()
        .is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    let Some(report) = gui
        .active_cluster_state()
        .and_then(|c| c.sanitizer_report.as_ref())
    else {
        if is_connecting {
            return content
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "sanitizer.loading"),
                ))
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "sanitizer.loading"),
                ));
        }
        return content.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "sanitizer.empty_title"),
            tr(lang, "sanitizer.empty_detail"),
            Some(tr(lang, "sanitizer.run")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RunSanitizer);
            }),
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
                        tr(lang, "overview.sanitizer_score_a11y"),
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
                                    .flex_wrap()
                                    .shrink()
                                    .center_y()
                                    .child(ds_status_pill(
                                        &tr_fmt(
                                            lang,
                                            "overview.sanitizer_grade",
                                            &[("grade", &report.grade.to_string())],
                                        ),
                                        if report.score >= 85 {
                                            StatusGlyph::CircleFilled
                                        } else if report.score >= 65 {
                                            StatusGlyph::Triangle
                                        } else {
                                            StatusGlyph::Diamond
                                        },
                                        score_colors,
                                        theme,
                                    ))
                                    .child(chip_pill(
                                        &tr_fmt(
                                            lang,
                                            "sanitizer.findings_count",
                                            &[("count", &report.findings.len().to_string())],
                                        ),
                                        theme,
                                    )),
                            )
                            .child(
                                text(tr_fmt(
                                    lang,
                                    "sanitizer.suppressed_count",
                                    &[("count", &report.suppressed_count.to_string())],
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_faint),
                            ),
                    ),
            )
            .child(cat_bars),
    );
    let score_s = format!("{}/100", report.score);
    let err_s = err_count.to_string();
    let warn_s = warn_count.to_string();
    let info_s = info_count.to_string();
    content = content.child(gauge_card).child(
        kpi_strip(
            &[
                KpiItem {
                    key: "sanitizer-kpi-score",
                    label: tr(lang, "sanitizer.kpi_health_score"),
                    value: &score_s,
                    value_color: Some(score_colors.fg),
                    active: false,
                },
                KpiItem {
                    key: "sanitizer-kpi-errors",
                    label: tr(lang, "sanitizer.kpi_errors"),
                    value: &err_s,
                    value_color: Some(if err_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: gui.sanitizer_severity_filter == Some(SanitizerSeverity::Error),
                },
                KpiItem {
                    key: "sanitizer-kpi-warnings",
                    label: tr(lang, "sanitizer.kpi_warnings"),
                    value: &warn_s,
                    value_color: Some(if warn_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: gui.sanitizer_severity_filter == Some(SanitizerSeverity::Warn),
                },
                KpiItem {
                    key: "sanitizer-kpi-info",
                    label: tr(lang, "sanitizer.kpi_info"),
                    value: &info_s,
                    value_color: Some(k.c.info.fg),
                    active: gui.sanitizer_severity_filter == Some(SanitizerSeverity::Info),
                },
            ],
            theme,
        )
        .key("sanitizer-kpi-strip"),
    );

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
                        .child(ds_status_pill(
                            &proposal.rule_id,
                            StatusGlyph::CirclePartial,
                            k.c.info,
                            theme,
                        ))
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
                            ds_status_pill(
                                tr(lang, "action.restart"),
                                StatusGlyph::Triangle,
                                theme.k8s.pending,
                                theme,
                            )
                        } else {
                            chip_pill(tr(lang, "security.no_restart"), theme)
                        })
                        .child(
                            Button::new(tr(lang, "security.copy_patch_yaml"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyText {
                                            label: tr(lang, "security.autofix_patch_label")
                                                .to_owned(),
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
        (
            None,
            tr_fmt(
                lang,
                "security.filter_all_count",
                &[("count", &report.findings.len().to_string())],
            ),
        ),
        (
            Some(SanitizerSeverity::Error),
            tr_fmt(lang, "sanitizer.filter_error_count", &[("count", &err_s)]),
        ),
        (
            Some(SanitizerSeverity::Warn),
            tr_fmt(lang, "sanitizer.filter_warn_count", &[("count", &warn_s)]),
        ),
        (
            Some(SanitizerSeverity::Info),
            tr_fmt(lang, "sanitizer.filter_info_count", &[("count", &info_s)]),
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
            Button::new(tr(lang, "security.reset_filters"))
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
                text(tr(lang, "sanitizer.category_label"))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            )
            .child(
                Button::new(tr(lang, "catalog.filter_all"))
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
                text(tr(lang, "sanitizer.namespace_label"))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            )
            .child(
                Button::new(tr(lang, "catalog.filter_all"))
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
        content = content.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "security.no_matching_findings"),
            tr(lang, "sanitizer.empty_filter_detail"),
            Some(tr(lang, "security.reset_filters")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                s.gui_mut().view_states.sanitizer.reset();
                dispatch(s, tx, GuiAction::SetSanitizerSeverityFilter(None));
            }),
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
                    text(tr_fmt(
                        lang,
                        "sanitizer.findings_heading",
                        &[("count", &filtered.len().to_string())],
                    ))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
                )
                .child(spacer())
                .child(
                    text(tr(lang, "sanitizer.inspect_hint"))
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );

        let total_filtered = filtered.len();
        for finding in filtered.into_iter().take(MAX_SANITIZER_FINDINGS_DISPLAY) {
            let (sev_label, sev_glyph, colors) = match finding.severity {
                SanitizerSeverity::Error => (
                    tr(lang, "sanitizer.sev_error_upper"),
                    StatusGlyph::Diamond,
                    theme.k8s.failed,
                ),
                SanitizerSeverity::Warn => (
                    tr(lang, "sanitizer.sev_warn_upper"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                ),
                SanitizerSeverity::Info => (
                    tr(lang, "sanitizer.kpi_info"),
                    StatusGlyph::CirclePartial,
                    k.c.info,
                ),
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
                .child(ds_status_pill(
                    &format!("{} · {sev_label}", finding.rule_id),
                    sev_glyph,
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
                Button::new(tr(lang, "table.inspect"))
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
                        text(tr_fmt(
                            lang,
                            "security.remediation_detail",
                            &[("detail", &finding.remediation)],
                        ))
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
                        text(tr_fmt(
                            lang,
                            "sanitizer.display_cap_notice",
                            &[
                                ("shown", &MAX_SANITIZER_FINDINGS_DISPLAY.to_string()),
                                ("total", &total_filtered.to_string()),
                            ],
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

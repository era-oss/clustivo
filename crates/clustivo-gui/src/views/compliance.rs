//! Hardening Compliance Scorecard view (`F-21.2` + `F-22.2`, `:compliance`).
//!
//! Offline evaluation against NSA-CISA Hardening Guide, CIS Kubernetes Benchmark (API), and
//! MITRE ATT&CK for Containers, with SARIF 2.1.0 export and diff-gated safe auto-fix previews
//! (never mutates the cluster directly).

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{ClusterConnectionState, ComplianceFramework, ComplianceSeverity, Language};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::correlation::{COMPLIANCE_COLLAPSED_RESOURCE_LIMIT, compliance_visible_resources};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_SECURITY;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, resource_jump_chip, score_ring};

fn framework_short_label(fw: ComplianceFramework) -> &'static str {
    match fw {
        ComplianceFramework::NsaCisa => "NSA-CISA",
        ComplianceFramework::CisK8sApi => "CIS K8s",
        ComplianceFramework::MitreAttackContainers => "MITRE ATT&CK",
    }
}

fn severity_badge(
    lang: Language,
    sev: ComplianceSeverity,
    theme: &crate::theme::ClustivoTheme,
) -> (&'static str, StatusGlyph, rune_kit::StateColors) {
    match sev {
        ComplianceSeverity::Critical => (
            tr(lang, "overview.severity_critical"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        ComplianceSeverity::High => (
            tr(lang, "security.kpi_high"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        ComplianceSeverity::Medium => (
            tr(lang, "security.sev_medium_upper"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        ComplianceSeverity::Low => (
            tr(lang, "security.sev_low_upper"),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
        ),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let active_cluster_state = gui.active_cluster_state();
    let active_fw = active_cluster_state
        .map(|c| c.compliance_framework)
        .unwrap_or(ComplianceFramework::NsaCisa);
    let scorecard = active_cluster_state.and_then(|c| c.compliance_scorecard.as_ref());
    let sarif_opt = scorecard.and_then(|sc| sc.sarif_json.clone());

    let mut fw_bar = row().gap(4.0).flex_wrap().shrink().min_w(0.0);
    for fw in ComplianceFramework::ALL {
        let is_active = fw == active_fw;
        fw_bar = fw_bar.child(
            Button::new(framework_short_label(fw))
                .variant(if is_active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunComplianceScorecard(fw));
                })
                .build(k)
                .key(format!("compliance-fw-{}", fw.slug())),
        );
    }

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(fw_bar)
        .child(
            Button::new(tr(lang, "compliance.export_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(sarif_opt.is_none())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if let Some(json) = sarif_opt.clone() {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                label: tr(lang, "compliance.sarif_label").to_owned(),
                                text: json,
                                sensitive: false,
                            },
                        );
                    }
                })
                .build(k)
                .key("compliance-export-sarif-btn"),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "compliance.title"),
            active_fw.display_name(),
            Some(&ICON_SECURITY),
            Some(trailing),
            theme,
        ));

    let is_connecting = active_cluster_state
        .is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    let Some(sc) = scorecard else {
        let placeholder = if is_connecting {
            col()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "compliance.loading"),
                ))
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "compliance.loading"),
                ))
        } else {
            empty_state_with_action(
                Some(&ICON_SECURITY),
                tr(lang, "compliance.title"),
                tr(lang, "compliance.empty_detail"),
                Some(framework_short_label(active_fw)),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunComplianceScorecard(active_fw));
                }),
            )
        };
        return col()
            .key("compliance-view")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content.child(placeholder))
            .scroll_bar(k);
    };

    let pct = sc.score_percent.clamp(0.0, 100.0);
    let score_colors = if pct >= 85.0 {
        theme.k8s.running
    } else if pct >= 65.0 {
        theme.k8s.pending
    } else {
        theme.k8s.failed
    };

    let pct_s = format!("{pct:.1}%");
    let pass_s = sc.passed_controls.to_string();
    let fail_s = sc.failed_controls.to_string();
    let total_s = sc.total_controls.to_string();

    // Score ring KPI header
    let header_card = card_shell(theme).key("compliance-score-card").child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(16.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(score_ring(
                (pct / 100.0) as f32,
                64.0,
                score_colors.fg,
                k.c.icon_muted,
                tr(lang, "compliance.score_a11y"),
            ))
            .child(
                col()
                    .gap(4.0)
                    .min_w(0.0)
                    .child(
                        text(format!("{pct:.1}%"))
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
                                &tr_fmt(lang, "compliance.passed_count", &[("count", &pass_s)]),
                                StatusGlyph::CircleFilled,
                                theme.k8s.running,
                                theme,
                            ))
                            .child(ds_status_pill(
                                &tr_fmt(lang, "compliance.failed_count", &[("count", &fail_s)]),
                                if sc.failed_controls > 0 {
                                    StatusGlyph::Diamond
                                } else {
                                    StatusGlyph::CircleFilled
                                },
                                if sc.failed_controls > 0 {
                                    theme.k8s.failed
                                } else {
                                    theme.k8s.running
                                },
                                theme,
                            ))
                            .child(chip_pill(
                                &tr_fmt(lang, "compliance.total_count", &[("count", &total_s)]),
                                theme,
                            )),
                    ),
            ),
    );
    content = content.child(header_card).child(
        kpi_strip(
            &[
                KpiItem {
                    key: "compliance-kpi-score",
                    label: tr(lang, "compliance.kpi_score"),
                    value: &pct_s,
                    value_color: Some(score_colors.fg),
                    active: false,
                },
                KpiItem {
                    key: "compliance-kpi-passed",
                    label: tr(lang, "compliance.kpi_passed"),
                    value: &pass_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
                KpiItem {
                    key: "compliance-kpi-failed",
                    label: tr(lang, "helm.kpi_failed"),
                    value: &fail_s,
                    value_color: Some(if sc.failed_controls > 0 {
                        theme.k8s.failed.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
                KpiItem {
                    key: "compliance-kpi-total",
                    label: tr(lang, "compliance.kpi_total_controls"),
                    value: &total_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
            ],
            theme,
        )
        .key("compliance-kpi-strip"),
    );

    // Inline auto-fix unified diff preview card (`F-22.2`)
    if let Some(proposal) = active_cluster_state.and_then(|c| c.autofix_proposal.as_ref()) {
        let patch_copy = proposal.patch_yaml.clone();
        content = content.child(
            card_shell(theme)
                .key("compliance-autofix-preview-card")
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

    // Controls list
    let mut controls_card = card_shell(theme)
        .key("compliance-controls-card")
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr_fmt(
                        lang,
                        "compliance.controls_heading",
                        &[("count", &sc.controls.len().to_string())],
                    ))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
                )
                .child(spacer())
                .child(
                    text(tr(lang, "compliance.readonly_hint"))
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );

    for (idx, ctrl) in sc.controls.iter().enumerate() {
        let (sev_label, sev_glyph, sev_colors) = severity_badge(lang, ctrl.severity, theme);
        let mut header = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(ds_status_pill(
                &format!("{} · {sev_label}", ctrl.control_id),
                sev_glyph,
                sev_colors,
                theme,
            ))
            .child(chip_pill(&ctrl.section, theme))
            .child(chip_pill(
                &tr_fmt(
                    lang,
                    "compliance.pass_count",
                    &[("count", &ctrl.passed_count.to_string())],
                ),
                theme,
            ))
            .child(ds_status_pill(
                &tr_fmt(
                    lang,
                    "compliance.fail_count",
                    &[("count", &ctrl.failed_count.to_string())],
                ),
                if ctrl.failed_count > 0 {
                    StatusGlyph::Diamond
                } else {
                    StatusGlyph::CircleFilled
                },
                if ctrl.failed_count > 0 {
                    theme.k8s.failed
                } else {
                    theme.k8s.running
                },
                theme,
            ));

        if let Some(first_failed) = ctrl.failed_resources.first().cloned() {
            let inspect_key = first_failed.clone();
            header = header.child(
                Button::new(tr(lang, "table.inspect"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: inspect_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k),
            );
            if let Some(rule_id) = ctrl.autofix_rule_id.clone() {
                let fix_target = first_failed;
                header = header.child(
                    Button::new(tr(lang, "compliance.preview_fix"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::GenerateAutoFixPatch {
                                    target: fix_target.clone(),
                                    rule_id: rule_id.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("compliance-autofix-btn-{idx}")),
                );
            }
        }

        let mut item = col()
            .key(format!("compliance-control-{idx}"))
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(5.0)
            .radius(6.0)
            .fill(k.c.bg_base)
            .border(
                1.0,
                if ctrl.failed_count > 0 {
                    sev_colors.border.alpha(0.6)
                } else {
                    k.c.border_weak
                },
            )
            .child(header)
            .child(
                text(ctrl.title.clone())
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
                    &[("detail", &ctrl.remediation)],
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );

        if !ctrl.failed_resources.is_empty() {
            let expanded = gui.view_states.compliance.is_expanded(&ctrl.control_id);
            let (visible_resources, hidden_count) = compliance_visible_resources(
                &ctrl.failed_resources,
                expanded,
                COMPLIANCE_COLLAPSED_RESOURCE_LIMIT,
            );
            let mut affected_bar = row()
                .key(format!("compliance-affected-bar-{idx}"))
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr_fmt(
                        lang,
                        "compliance.affected_heading",
                        &[("count", &ctrl.failed_resources.len().to_string())],
                    ))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
                );
            for (r_idx, res_key) in visible_resources.iter().enumerate() {
                let mut chip_group =
                    row()
                        .gap(3.0)
                        .center_y()
                        .shrink()
                        .min_w(0.0)
                        .child(resource_jump_chip(
                            &res_key.display_qualified(),
                            res_key.clone(),
                            InspectorTab::Overview,
                            format!("compliance-affected-inspect-{idx}-{r_idx}"),
                            ctx,
                        ));
                if let Some(rule_id) = ctrl.autofix_rule_id.clone() {
                    let fix_target = res_key.clone();
                    chip_group = chip_group.child(
                        Button::new(tr(lang, "compliance.fix_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::GenerateAutoFixPatch {
                                        target: fix_target.clone(),
                                        rule_id: rule_id.clone(),
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("compliance-affected-fix-{idx}-{r_idx}")),
                    );
                }
                affected_bar = affected_bar.child(chip_group);
            }
            if hidden_count > 0 || expanded {
                let toggle_id = ctrl.control_id.clone();
                let toggle_label = if expanded {
                    tr(lang, "security.show_fewer").to_owned()
                } else {
                    tr_fmt(
                        lang,
                        "security.plus_more",
                        &[("count", &hidden_count.to_string())],
                    )
                };
                affected_bar = affected_bar.child(
                    Button::new(toggle_label)
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            s.gui_mut()
                                .view_states
                                .compliance
                                .toggle_expanded(&toggle_id);
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key(format!("compliance-affected-toggle-{idx}")),
                );
            }
            item = item.child(affected_bar);
        }

        controls_card = controls_card.child(item);
    }
    content = content.child(controls_card);

    col()
        .key("compliance-view")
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

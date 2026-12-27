//! Security Center (`F-13.5`, `F-13.6`, `F-13.7`):
//! - **Trivy & CRDs**: local `trivy` CLI scans + Trivy Operator CRDs (`VulnerabilityReport`,
//!   `ConfigAuditReport`, `RbacAssessmentReport`, `SbomReport`) with severity pills.
//! - **Cloud IAM ↔ RBAC**: EKS IRSA/Pod Identity/`aws-auth`, GKE WIF, AKS Workload ID insights.
//! - **Policy Packs & SARIF 2.1.0**: custom guardrail pack runner + SARIF export.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    CloudIamProvider, ClusterConnectionState, HealthLevel, Language, PodCertRequestState,
    SecurityReportKind,
};
use rune::{El, ScrollSpec, Tx, col, icon, row, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{
    StatusGlyph, classify_status_glyph, status_pill as ds_status_pill,
};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_SECURITY, ICON_WARNING_TRIANGLE};
use crate::state::{GuiAction, InspectorTab, SecuritySubTab, TrivyScanMode};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn iam_provider_label(provider: CloudIamProvider, lang: Language) -> &'static str {
    match provider {
        CloudIamProvider::AwsIrsa => tr(lang, "enum.iam.aws_irsa"),
        CloudIamProvider::AwsPodIdentity => tr(lang, "enum.iam.aws_pod_identity"),
        CloudIamProvider::AwsAuthConfigMap => tr(lang, "enum.iam.aws_auth_configmap"),
        CloudIamProvider::GcpWorkloadIdentity => tr(lang, "enum.iam.gcp_workload_identity"),
        CloudIamProvider::AzureWorkloadIdentity => tr(lang, "enum.iam.azure_workload_identity"),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let cs = gui.active_cluster_state();

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new(tr(lang, "security.run_trivy"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let img = s
                        .gui()
                        .widgets
                        .security_trivy_image_edit
                        .text
                        .trim()
                        .to_owned();
                    dispatch(
                        s,
                        tx,
                        GuiAction::RunLocalTrivyScan {
                            target_image: (!img.is_empty()).then_some(img),
                        },
                    );
                })
                .build(k)
                .key("security-run-trivy-cli-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunSecurityScan);
                })
                .build(k)
                .key("security-refresh-crds-btn"),
        )
        .child(
            Button::new(tr(lang, "security.export_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSarifPack);
                })
                .build(k),
        );

    let header = workbench_header(
        tr(lang, "security.title"),
        tr(lang, "security.subtitle"),
        Some(&ICON_SECURITY),
        Some(trailing),
        theme,
    );

    let tabs = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .child(sub_tab_btn(
            tr(lang, "security.tab_trivy_crds"),
            SecuritySubTab::Reports,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "security.cloud_iam"),
            SecuritySubTab::CloudIam,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "security.policy_packs"),
            SecuritySubTab::PolicySarif,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "pcr.tab_title"),
            SecuritySubTab::PodCerts,
            ctx,
        ));

    let body_content = match gui.security_sub_tab {
        SecuritySubTab::Reports => render_reports(cs, ctx),
        SecuritySubTab::CloudIam => render_cloud_iam(cs, ctx),
        SecuritySubTab::PolicySarif => render_policy_sarif(cs, ctx),
        SecuritySubTab::PodCerts => render_pod_cert_requests(cs, ctx),
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(tabs)
        .child(h_divider(k.c.border_weak))
        .child(body_content);

    col()
        .key("security-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k)
}

fn render_reports<S: GuiHost>(
    cs: Option<&crate::state::ClusterRuntimeState>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let reports = cs.map(|c| c.security_reports.as_slice()).unwrap_or(&[]);

    let mut mode_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(ctx.lang, "security.scan_mode_label"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
    for mode in TrivyScanMode::ALL {
        let active = gui.trivy_scan_mode == mode;
        let label = match mode {
            TrivyScanMode::SbomOnly => tr(ctx.lang, "security.mode_sbom_only"),
            _ => mode.label(),
        };
        mode_row = mode_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTrivyScanMode(mode));
                })
                .build(k)
                .key(format!("security-trivy-mode-{mode:?}")),
        );
    }
    if gui.trivy_scan_mode == TrivyScanMode::SbomOnly {
        mode_row = mode_row.child(ds_status_pill(
            tr(ctx.lang, "security.skip_cve_hint"),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
            theme,
        ));
    }

    let primary_scan_label = match gui.trivy_scan_mode {
        TrivyScanMode::SbomOnly => tr(ctx.lang, "security.gen_sbom_btn"),
        TrivyScanMode::Both => tr(ctx.lang, "security.scan_cve_sbom_btn"),
        TrivyScanMode::CveOnly => tr(ctx.lang, "security.scan_cve_cli_btn"),
    };

    let scan_bar = card_shell(theme).gap(8.0).child(mode_row).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                TextInput::new(&gui.widgets.security_trivy_image_edit)
                    .placeholder(tr(ctx.lang, "security.image_placeholder"))
                    .label(tr(ctx.lang, "security.image_label"))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.security_trivy_image_edit)
                    .build(k)
                    .grow(1.0)
                    .min_w(200.0),
            )
            .child(
                Button::new(primary_scan_label)
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let img = s
                            .gui()
                            .widgets
                            .security_trivy_image_edit
                            .text
                            .trim()
                            .to_owned();
                        dispatch(
                            s,
                            tx,
                            GuiAction::RunLocalTrivyScan {
                                target_image: (!img.is_empty()).then_some(img),
                            },
                        );
                    })
                    .build(k)
                    .key("security-trivy-scan-primary-btn"),
            )
            .child(
                Button::new(tr(ctx.lang, "security.sbom_only_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        // BUG-13: 1-click CycloneDX SBOM generation with `skip_cve: true`.
                        dispatch(s, tx, GuiAction::SetTrivyScanMode(TrivyScanMode::SbomOnly));
                        let img = s
                            .gui()
                            .widgets
                            .security_trivy_image_edit
                            .text
                            .trim()
                            .to_owned();
                        dispatch(
                            s,
                            tx,
                            GuiAction::RunLocalTrivyScan {
                                target_image: (!img.is_empty()).then_some(img),
                            },
                        );
                    })
                    .build(k)
                    .key("security-trivy-sbom-only-btn"),
            ),
    );

    let is_connecting =
        cs.is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    if reports.is_empty() {
        if is_connecting {
            return col()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .child(scan_bar)
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(ctx.lang, "security.loading_reports"),
                ))
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(ctx.lang, "security.loading_reports"),
                ));
        }
        return col()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(scan_bar)
            .child(empty_state_with_action(
                Some(&ICON_SECURITY),
                tr(ctx.lang, "security.empty_title"),
                tr(ctx.lang, "security.empty_detail"),
                Some(tr(ctx.lang, "shell.refresh")),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunSecurityScan);
                }),
            ));
    }

    let total_crit: usize = reports.iter().map(|r| r.critical as usize).sum();
    let total_high: usize = reports.iter().map(|r| r.high as usize).sum();
    let total_med_low: usize = reports.iter().map(|r| (r.medium + r.low) as usize).sum();
    let rep_count_s = reports.len().to_string();
    let crit_s = total_crit.to_string();
    let high_s = total_high.to_string();
    let med_low_s = total_med_low.to_string();
    let kpis = kpi_strip(
        &[
            KpiItem {
                key: "security-kpi-reports",
                label: tr(ctx.lang, "security.kpi_reports"),
                value: &rep_count_s,
                value_color: Some(k.c.info.fg),
                active: false,
            },
            KpiItem {
                key: "security-kpi-critical",
                label: tr(ctx.lang, "security.kpi_critical"),
                value: &crit_s,
                value_color: Some(if total_crit > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "security-kpi-high",
                label: tr(ctx.lang, "security.kpi_high"),
                value: &high_s,
                value_color: Some(if total_high > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "security-kpi-med-low",
                label: tr(ctx.lang, "security.kpi_med_low"),
                value: &med_low_s,
                value_color: Some(k.c.text_muted),
                active: false,
            },
        ],
        theme,
    )
    .key("security-kpi-strip");

    let mut list = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(scan_bar)
        .child(kpis);
    for rep in reports {
        let health = if rep.critical > 0 {
            HealthLevel::Error
        } else if rep.high > 0 {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        };
        let kind_label = match rep.kind {
            SecurityReportKind::TrivyCliImage => tr(ctx.lang, "security.kind_cli_image"),
            SecurityReportKind::TrivyCliManifest => tr(ctx.lang, "security.kind_cli_manifest"),
            SecurityReportKind::VulnerabilityReport => "VulnerabilityReport",
            SecurityReportKind::ConfigAuditReport => "ConfigAuditReport",
            SecurityReportKind::RbacAssessmentReport => "RbacAssessmentReport",
            SecurityReportKind::SbomReport => "SbomReport",
        };
        let mut card = card_shell(theme).gap(6.0).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(kind_label, theme))
                .child(
                    text(rep.resource_name.clone())
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                )
                .child(ds_status_pill(
                    &tr_fmt(
                        ctx.lang,
                        "security.badge_crit",
                        &[("count", &rep.critical.to_string())],
                    ),
                    if rep.critical > 0 {
                        StatusGlyph::Diamond
                    } else {
                        StatusGlyph::CircleFilled
                    },
                    theme.status_colors("Error", health),
                    theme,
                ))
                .child(ds_status_pill(
                    &tr_fmt(
                        ctx.lang,
                        "security.badge_high",
                        &[("count", &rep.high.to_string())],
                    ),
                    if rep.high > 0 {
                        StatusGlyph::Triangle
                    } else {
                        StatusGlyph::CircleFilled
                    },
                    theme.k8s.pending,
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        ctx.lang,
                        "security.badge_med",
                        &[("count", &rep.medium.to_string())],
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        ctx.lang,
                        "security.badge_low",
                        &[("count", &rep.low.to_string())],
                    ),
                    theme,
                )),
        );
        if let Some(img) = &rep.image {
            card = card.child(
                text(tr_fmt(ctx.lang, "security.image_line", &[("image", img)]))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            );
        }
        if let Some(cnt) = rep.sbom_component_count {
            card = card.child(chip_pill(
                &format!("{cnt} {}", tr(ctx.lang, "security.sbom")),
                theme,
            ));
        }
        for item in &rep.items {
            card = card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill(&item.vuln_id, theme))
                    .child(
                        text(format!("{} — {}", item.pkg_name, item.title))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .grow(1.0)
                            .min_w(140.0),
                    ),
            );
        }
        list = list.child(card);
    }
    list
}

fn render_cloud_iam<S: GuiHost>(
    cs: Option<&crate::state::ClusterRuntimeState>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let refresh = Button::new(tr(ctx.lang, "security.analyze_iam_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::AnalyzeCloudIam);
        })
        .build(k);

    let is_connecting =
        cs.is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    let Some(report) = cs.and_then(|c| c.cloud_iam.as_ref()) else {
        if is_connecting {
            return col().w_full().gap(8.0).child(refresh).child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr(ctx.lang, "security.loading_iam"),
            ));
        }
        return col()
            .w_full()
            .gap(8.0)
            .child(refresh)
            .child(empty_state_with_action(
                Some(&ICON_SECURITY),
                tr(ctx.lang, "security.iam_empty_title"),
                tr(ctx.lang, "security.iam_empty_detail"),
                Some(tr(ctx.lang, "security.analyze_iam_btn")),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AnalyzeCloudIam);
                }),
            ));
    };

    let mut list = col().w_full().min_w(0.0).gap(8.0).child(refresh);
    for b in &report.bindings {
        let mut card = card_shell(theme)
            .gap(5.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill(iam_provider_label(b.provider, ctx.lang), theme))
                    .child(
                        text(format!(
                            "{}/{}",
                            b.namespace.as_deref().unwrap_or("cluster"),
                            b.service_account
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(120.0),
                    )
                    .child(if b.has_cluster_admin {
                        ds_status_pill(
                            "cluster-admin",
                            StatusGlyph::Diamond,
                            theme.k8s.failed,
                            theme,
                        )
                    } else {
                        ds_status_pill(
                            tr(ctx.lang, "security.iam_scoped"),
                            StatusGlyph::CircleFilled,
                            theme.k8s.running,
                            theme,
                        )
                    }),
            )
            .child(
                text(tr_fmt(
                    ctx.lang,
                    "security.iam_line",
                    &[("id", &b.cloud_identity)],
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            )
            .child(
                text(tr_fmt(
                    ctx.lang,
                    "security.roles_line",
                    &[("roles", &b.k8s_roles.join(", "))],
                ))
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        if let Some(notes) = b.notes.as_deref().filter(|s| !s.trim().is_empty()) {
            card = card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(5.0)
                    .gap(6.0)
                    .center_y()
                    .radius(6.0)
                    .fill(theme.k8s.pending.bg)
                    .border(1.0, theme.k8s.pending.border)
                    .child(
                        icon(&ICON_WARNING_TRIANGLE, 13.0)
                            .color(theme.k8s.pending.fg)
                            .shrink_by(0.0)
                            .a11y_hidden(),
                    )
                    .child(
                        text(notes.to_owned())
                            .font(k.ty.small)
                            .color(theme.k8s.pending.fg)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }
        list = list.child(card);
    }
    list
}

fn render_policy_sarif<S: GuiHost>(
    cs: Option<&crate::state::ClusterRuntimeState>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(
            Button::new(tr(ctx.lang, "security.run_default_pack"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RunCustomPolicyPack("builtin-pss-restricted".to_owned()),
                    );
                })
                .build(k)
                .key("security-run-default-pack-btn"),
        )
        .child(
            Button::new(tr(ctx.lang, "security.generate_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSarifPack);
                })
                .build(k),
        )
        .child(
            Button::new(tr(ctx.lang, "security.save_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SaveSarifToFile);
                })
                .build(k)
                .key("security-save-sarif-btn"),
        );

    let mut content = col().w_full().min_w(0.0).gap(10.0).child(bar);
    if let Some(pol) = cs.and_then(|c| c.policy_report.as_ref()) {
        content = content.child(
            card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr_fmt(
                            ctx.lang,
                            "security.pack_line",
                            &[("pack", &pol.pack_id)],
                        ))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                    )
                    .child(chip_pill(
                        &tr_fmt(
                            ctx.lang,
                            "security.checked_count",
                            &[("count", &pol.checked_resources.to_string())],
                        ),
                        theme,
                    ))
                    .child(ds_status_pill(
                        &tr_fmt(
                            ctx.lang,
                            "security.violations_count",
                            &[("count", &pol.violations.len().to_string())],
                        ),
                        if pol.violations.is_empty() {
                            classify_status_glyph("Healthy", HealthLevel::Healthy)
                        } else {
                            StatusGlyph::Triangle
                        },
                        if pol.violations.is_empty() {
                            theme.k8s.running
                        } else {
                            theme.k8s.pending
                        },
                        theme,
                    )),
            ),
        );
        for v in &pol.violations {
            content = content.child(
                card_shell(theme)
                    .gap(4.0)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(chip_pill(&v.rule_id, theme))
                            .child(
                                text(v.target.display_qualified())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base),
                            ),
                    )
                    .child(
                        text(v.message.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
    }

    if let Some(sarif) = cs.and_then(|c| c.last_sarif_json.as_ref()) {
        let sarif_copy = sarif.clone();
        content = content.child(
            card_shell(theme)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(ctx.lang, "security.sarif_preview_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .grow(1.0)
                                .min_w(120.0),
                        )
                        .child(
                            Button::new(tr(ctx.lang, "security.save_sarif"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SaveSarifToFile);
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(ctx.lang, "action.copy"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyText {
                                            label: "SARIF 2.1.0".to_owned(),
                                            text: sarif_copy.clone(),
                                            sensitive: false,
                                        },
                                    );
                                })
                                .build(k)
                                .key("security-copy-sarif-btn"),
                        ),
                )
                .child(
                    CodeView::new(sarif)
                        .language("json")
                        .line_numbers(true)
                        .build(k),
                ),
        );
    }

    content
}

fn pcr_state_meta(
    state: PodCertRequestState,
    lang: Language,
    theme: &crate::theme::ClustivoTheme,
) -> (&'static str, StatusGlyph, rune_kit::StateColors) {
    match state {
        PodCertRequestState::Pending => (
            tr(lang, "pcr.state_pending"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        PodCertRequestState::Issued => (
            tr(lang, "pcr.state_issued"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        PodCertRequestState::Denied => (
            tr(lang, "pcr.state_denied"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        PodCertRequestState::Failed => (
            tr(lang, "pcr.state_failed"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        PodCertRequestState::Expired => (
            tr(lang, "pcr.state_expired"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
    }
}

fn render_pod_cert_requests<S: GuiHost>(
    cs: Option<&crate::state::ClusterRuntimeState>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "pcr.refresh_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(gui.active_cluster.is_none() || gui.pcr_loading)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectPodCertificateRequests);
        })
        .build(k)
        .key("pcr-refresh-btn");

    let header_card = card_shell(theme).gap(6.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                col()
                    .grow(1.0)
                    .min_w(160.0)
                    .gap(2.0)
                    .child(
                        text(tr(lang, "pcr.title"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(tr(lang, "pcr.subtitle"))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            )
            .child(refresh_btn),
    );

    let mut content = col()
        .key("security-pcr-section")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(header_card);

    if let Some(err) = gui.pcr_error.as_deref().filter(|e| !e.trim().is_empty()) {
        content = content.child(
            row()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(6.0)
                .gap(6.0)
                .center_y()
                .radius(6.0)
                .fill(theme.k8s.failed.bg)
                .border(1.0, theme.k8s.failed.border)
                .child(
                    icon(&ICON_WARNING_TRIANGLE, 13.0)
                        .color(theme.k8s.failed.fg)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(
                    text(err.to_owned())
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }

    let items = gui
        .active_cluster
        .as_ref()
        .and_then(|cid| gui.pod_cert_requests_by_cluster.get(cid))
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let is_connecting =
        cs.is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    if items.is_empty() {
        if gui.pcr_loading || is_connecting {
            return content
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "pcr.title"),
                ))
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "pcr.title"),
                ));
        }
        return content.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "pcr.empty_title"),
            tr(lang, "pcr.empty_detail"),
            gui.active_cluster
                .is_some()
                .then_some(tr(lang, "pcr.refresh_btn")),
            theme,
            gui.active_cluster
                .is_some()
                .then_some(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectPodCertificateRequests);
                }),
        ));
    }

    let issued_count = items
        .iter()
        .filter(|p| p.state == PodCertRequestState::Issued)
        .count();
    let pending_count = items
        .iter()
        .filter(|p| p.state == PodCertRequestState::Pending)
        .count();
    let issue_count = items
        .iter()
        .filter(|p| {
            matches!(
                p.state,
                PodCertRequestState::Denied
                    | PodCertRequestState::Failed
                    | PodCertRequestState::Expired
            )
        })
        .count();

    let total_s = items.len().to_string();
    let issued_s = issued_count.to_string();
    let pending_s = pending_count.to_string();
    let issues_s = issue_count.to_string();

    content = content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "pcr-kpi-total",
                    label: tr(lang, "pcr.tab_title"),
                    value: &total_s,
                    value_color: Some(k.c.info.fg),
                    active: false,
                },
                KpiItem {
                    key: "pcr-kpi-issued",
                    label: tr(lang, "pcr.state_issued"),
                    value: &issued_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
                KpiItem {
                    key: "pcr-kpi-pending",
                    label: tr(lang, "pcr.state_pending"),
                    value: &pending_s,
                    value_color: Some(if pending_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
                KpiItem {
                    key: "pcr-kpi-issues",
                    label: tr(lang, "pcr.state_failed"),
                    value: &issues_s,
                    value_color: Some(if issue_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: issue_count > 0,
                },
            ],
            theme,
        )
        .key("pcr-kpi-strip"),
    );

    for (idx, pcr) in items.iter().enumerate() {
        let (st_label, st_glyph, st_colors) = pcr_state_meta(pcr.state, lang, theme);
        let pcr_key = pcr.key.clone();

        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(ds_status_pill(st_label, st_glyph, st_colors, theme))
            .child(
                Button::new(pcr.key.display_qualified())
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: pcr_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("pcr-open-{idx}")),
            );

        if let Some(days) = pcr.days_remaining {
            let exp_label = tr_fmt(lang, "pcr.days_remaining", &[("days", &days.to_string())]);
            let (exp_glyph, exp_colors) = if days <= 0 {
                (StatusGlyph::Diamond, theme.k8s.failed)
            } else if days <= 7 {
                (StatusGlyph::Triangle, theme.k8s.pending)
            } else {
                (StatusGlyph::CircleFilled, theme.k8s.running)
            };
            hdr = hdr.child(ds_status_pill(
                &format!("{}: {exp_label}", tr(lang, "pcr.expiry")),
                exp_glyph,
                exp_colors,
                theme,
            ));
        }

        let mut binding_parts = vec![pcr.pod_name.clone()];
        if let Some(node) = pcr.node_name.as_deref().filter(|n| !n.is_empty()) {
            binding_parts.push(node.to_owned());
        }
        if let Some(sa) = pcr
            .service_account_name
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            binding_parts.push(format!("sa:{sa}"));
        }

        let mut card = card_shell(theme)
            .key(format!("pcr-card-{idx}"))
            .gap(5.0)
            .child(hdr)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill(
                        &format!("{}: {}", tr(lang, "pcr.signer"), pcr.signer_name),
                        theme,
                    )),
            )
            .child(
                text(format!(
                    "{}: {}",
                    tr(lang, "pcr.pod_binding"),
                    binding_parts.join(" · ")
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );

        if let Some(spiffe) = pcr.spiffe_id.as_deref().filter(|s| !s.trim().is_empty()) {
            card = card.child(
                text(format!("{}: {spiffe}", tr(lang, "pcr.spiffe_id")))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        if let Some(msg) = pcr
            .condition_message
            .as_deref()
            .filter(|m| !m.trim().is_empty())
        {
            let msg_color = if matches!(
                pcr.state,
                PodCertRequestState::Denied
                    | PodCertRequestState::Failed
                    | PodCertRequestState::Expired
            ) {
                theme.k8s.failed.fg
            } else {
                k.c.text_muted
            };
            card = card.child(
                text(msg.to_owned())
                    .font(k.ty.small)
                    .color(msg_color)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        content = content.child(card);
    }

    content
}

fn sub_tab_btn<S: GuiHost>(label: &str, tab: SecuritySubTab, ctx: &ViewRenderCtx<'_, S>) -> El {
    let active = ctx.gui.security_sub_tab == tab;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetSecuritySubTab(tab));
        })
        .build(&ctx.theme.kit)
}

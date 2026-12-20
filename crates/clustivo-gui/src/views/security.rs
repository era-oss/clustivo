//! Security Center (`F-13.5`, `F-13.6`, `F-13.7`):
//! - **Trivy & CRDs**: local `trivy` CLI scans + Trivy Operator CRDs (`VulnerabilityReport`,
//!   `ConfigAuditReport`, `RbacAssessmentReport`, `SbomReport`) with severity pills.
//! - **Cloud IAM ↔ RBAC**: EKS IRSA/Pod Identity/`aws-auth`, GKE WIF, AKS Workload ID insights.
//! - **Policy Packs & SARIF 2.1.0**: custom guardrail pack runner + SARIF export.

use clustivo_i18n::tr;
use clustivo_types::{CloudIamProvider, HealthLevel, Language, SecurityReportKind};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, SecuritySubTab, TrivyScanMode};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunSecurityScan);
                })
                .build(k)
                .key("security-refresh-crds-btn"),
        )
        .child(
            Button::new(tr(lang, "security.export_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSarifPack);
                })
                .build(k),
        );

    let header = view_header(
        tr(lang, "security.title"),
        "Local Trivy CLI & Operator CRDs, Cloud IAM ↔ RBAC Insights & Policy Guardrail SARIF 2.1.0",
        Some(trailing),
        theme,
    );

    let tabs = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .child(sub_tab_btn("Trivy & CRDs", SecuritySubTab::Reports, ctx))
        .child(sub_tab_btn(
            tr(lang, "security.cloud_iam"),
            SecuritySubTab::CloudIam,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "security.policy_packs"),
            SecuritySubTab::PolicySarif,
            ctx,
        ));

    let body_content = match gui.security_sub_tab {
        SecuritySubTab::Reports => render_reports(cs, ctx),
        SecuritySubTab::CloudIam => render_cloud_iam(cs, ctx),
        SecuritySubTab::PolicySarif => render_policy_sarif(cs, ctx),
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
            text(if ctx.lang == Language::Vi {
                "Chế độ quét:"
            } else {
                "Scan Mode:"
            })
            .font(theme.ty_overline)
            .color(k.c.text_muted),
        );
    for mode in TrivyScanMode::ALL {
        let active = gui.trivy_scan_mode == mode;
        let label = match mode {
            TrivyScanMode::SbomOnly => {
                if ctx.lang == Language::Vi {
                    "Chỉ SBOM (CycloneDX)"
                } else {
                    "SBOM Only (CycloneDX)"
                }
            }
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTrivyScanMode(mode));
                })
                .build(k)
                .key(format!("security-trivy-mode-{mode:?}")),
        );
    }
    if gui.trivy_scan_mode == TrivyScanMode::SbomOnly {
        mode_row = mode_row.child(status_pill(
            if ctx.lang == Language::Vi {
                "skip_cve: chỉ tạo CycloneDX SBOM"
            } else {
                "skip_cve: CycloneDX SBOM only"
            },
            theme.kit.c.info,
            theme,
        ));
    }

    let primary_scan_label = match gui.trivy_scan_mode {
        TrivyScanMode::SbomOnly => {
            if ctx.lang == Language::Vi {
                "Tạo CycloneDX SBOM"
            } else {
                "Generate CycloneDX SBOM"
            }
        }
        TrivyScanMode::Both => {
            if ctx.lang == Language::Vi {
                "Quét CVE + SBOM"
            } else {
                "Scan CVE + SBOM"
            }
        }
        TrivyScanMode::CveOnly => {
            if ctx.lang == Language::Vi {
                "Quét CVE (Trivy CLI)"
            } else {
                "Scan CVEs (Trivy CLI)"
            }
        }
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
                    .placeholder(
                        "Container image (e.g. nginx:1.27) or leave blank to scan active YAML",
                    )
                    .label("Trivy CLI Image Target")
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.security_trivy_image_edit)
                    .build(k)
                    .grow(1.0)
                    .min_w(200.0),
            )
            .child(
                Button::new(primary_scan_label)
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                Button::new(if ctx.lang == Language::Vi {
                    "Chỉ SBOM (Không CVE)"
                } else {
                    "SBOM-Only Scan"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    if reports.is_empty() {
        return col().w_full().min_w(0.0).gap(10.0).child(scan_bar).child(
            empty_state(
                "No Security Reports Loaded",
                "Run a local Trivy CLI scan above or click Refresh CRDs to load Trivy Operator reports.",
                theme,
            ),
        );
    }

    let mut list = col().w_full().min_w(0.0).gap(10.0).child(scan_bar);
    for rep in reports {
        let health = if rep.critical > 0 {
            HealthLevel::Error
        } else if rep.high > 0 {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        };
        let kind_label = match rep.kind {
            SecurityReportKind::TrivyCliImage => "Trivy CLI Image",
            SecurityReportKind::TrivyCliManifest => "Trivy CLI Manifest",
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
                .child(status_pill(
                    &format!("CRIT {}", rep.critical),
                    theme.status_colors("Error", health),
                    theme,
                ))
                .child(status_pill(
                    &format!("HIGH {}", rep.high),
                    theme.k8s.pending,
                    theme,
                ))
                .child(chip_pill(&format!("MED {}", rep.medium), theme))
                .child(chip_pill(&format!("LOW {}", rep.low), theme)),
        );
        if let Some(img) = &rep.image {
            card = card.child(
                text(format!("Image: {img}"))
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

    let refresh = Button::new("Analyze Cloud IAM")
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::AnalyzeCloudIam);
        })
        .build(k);

    let Some(report) = cs.and_then(|c| c.cloud_iam.as_ref()) else {
        return col()
            .w_full()
            .gap(8.0)
            .child(refresh)
            .child(empty_state(
                "No Cloud IAM Analysis Loaded",
                "Inspect EKS IRSA / Pod Identity / aws-auth, GKE WIF, and AKS Workload Identity bindings.",
                theme,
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
                        status_pill("cluster-admin", theme.k8s.failed, theme)
                    } else {
                        status_pill("scoped", theme.k8s.running, theme)
                    }),
            )
            .child(
                text(format!("IAM: {}", b.cloud_identity))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text(format!("Roles: {}", b.k8s_roles.join(", ")))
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
                    .radius(6.0)
                    .fill(theme.k8s.pending.bg)
                    .border(1.0, theme.k8s.pending.border)
                    .child(
                        text(format!("⚠ {notes}"))
                            .font(k.ty.small)
                            .color(theme.k8s.pending.fg)
                            .wrap()
                            .w_full()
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
            Button::new("Run Default Guardrail Pack")
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            Button::new("Generate SARIF 2.1.0")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSarifPack);
                })
                .build(k),
        )
        .child(
            Button::new("Save .sarif.json")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        text(format!("Pack: {}", pol.pack_id))
                            .font(theme.ty_section)
                            .color(k.c.text_base),
                    )
                    .child(chip_pill(
                        &format!("{} checked", pol.checked_resources),
                        theme,
                    ))
                    .child(status_pill(
                        &format!("{} violations", pol.violations.len()),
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
                            text("SARIF 2.1.0 Export Preview")
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .grow(1.0)
                                .min_w(120.0),
                        )
                        .child(
                            Button::new("Save .sarif.json")
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SaveSarifToFile);
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(ctx.lang, "action.copy"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetSecuritySubTab(tab));
        })
        .build(&ctx.theme.kit)
}

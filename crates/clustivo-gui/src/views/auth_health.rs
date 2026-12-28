//! Multi-Cluster Kubeconfig Auth Health & Expiry Hygiene View (`:auth-health`).
//!
//! 100% offline & read-only:
//! - Never mutates kubeconfig files and never executes exec credential binaries.
//! - Flags expired / expiring-soon (`<7d` / `<30d`) X.509 client & CA certificates, missing exec
//!   credential binaries on `PATH`, `insecure-skip-tls-verify`, duplicate/dangling contexts, and
//!   broken token/CA/cert/key file paths, with copyable remediation commands.

use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key};
use clustivo_types::{
    AuthContextHealthRow, AuthHealthSeverity, AuthIssueKind, KubeconfigPermissionFinding,
    KubeconfigPermissionStatus, Language,
};
use rune::{El, ScrollSpec, Tx, col, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{
    KpiItem, empty_state_with_action, kpi_strip as ds_kpi_strip, workbench_header,
};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_RBAC, ICON_STAR};
use crate::state::GuiAction;
use crate::state_models::AuthHealthFilter;
use crate::theme::{ClustivoTheme, chrome, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider, kv_row};

fn perm_reason_label(lang: Language, reason: &str) -> &'static str {
    match reason {
        "world-readable" => tr_key(lang, MsgKey::KubeconfigPermReasonWorldReadable),
        "world-writable" => tr_key(lang, MsgKey::KubeconfigPermReasonWorldWritable),
        "group-readable" => tr_key(lang, MsgKey::KubeconfigPermReasonGroupReadable),
        "group-writable" => tr_key(lang, MsgKey::KubeconfigPermReasonGroupWritable),
        "other-exec" => tr_key(lang, MsgKey::KubeconfigPermReasonOtherExec),
        "group-exec" => tr_key(lang, MsgKey::KubeconfigPermReasonGroupExec),
        _ => tr_key(lang, MsgKey::KubeconfigPermReasonWorldReadable),
    }
}

fn perm_badge(
    lang: Language,
    finding: &KubeconfigPermissionFinding,
    theme: &ClustivoTheme,
) -> (String, StatusGlyph, StateColors) {
    match finding.status {
        KubeconfigPermissionStatus::Ok => (
            tr_key(lang, MsgKey::KubeconfigPermOk).to_owned(),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        KubeconfigPermissionStatus::OverlyPermissive => {
            let mode = finding.mode_octal.as_deref().unwrap_or("????");
            let reason = finding
                .reasons
                .first()
                .map(|r| perm_reason_label(lang, r))
                .unwrap_or(tr_key(lang, MsgKey::KubeconfigPermReasonWorldReadable));
            (
                format!("{mode} {reason}"),
                StatusGlyph::Triangle,
                theme.k8s.pending,
            )
        }
        KubeconfigPermissionStatus::Unreadable => (
            tr_key(lang, MsgKey::KubeconfigPermUnreadable).to_owned(),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        KubeconfigPermissionStatus::NotApplicable => (
            tr_key(lang, MsgKey::KubeconfigPermNa).to_owned(),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
        ),
    }
}

fn sev_colors(sev: AuthHealthSeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        AuthHealthSeverity::Healthy => theme.k8s.running,
        AuthHealthSeverity::Warning => theme.k8s.pending,
        AuthHealthSeverity::Critical => theme.k8s.failed,
    }
}

fn sev_glyph(sev: AuthHealthSeverity) -> StatusGlyph {
    match sev {
        AuthHealthSeverity::Healthy => StatusGlyph::CircleFilled,
        AuthHealthSeverity::Warning => StatusGlyph::Triangle,
        AuthHealthSeverity::Critical => StatusGlyph::Diamond,
    }
}

fn sev_label(lang: Language, sev: AuthHealthSeverity) -> &'static str {
    match sev {
        AuthHealthSeverity::Healthy => tr(lang, "inspector.conditions.healthy"),
        AuthHealthSeverity::Warning => tr(lang, "overview.ev_reason_warning"),
        AuthHealthSeverity::Critical => tr(lang, "rca.step_critical"),
    }
}

fn cert_countdown_badge(
    lang: Language,
    days: i64,
    theme: &ClustivoTheme,
) -> (String, StatusGlyph, StateColors) {
    if days <= 0 {
        let abs_s = days.abs().to_string();
        (
            tr_fmt(lang, "auth_health.cert_expired_ago", &[("days", &abs_s)]),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        )
    } else if days < 7 {
        let days_s = days.to_string();
        (
            tr_fmt(lang, "auth_health.cert_expires_in", &[("days", &days_s)]),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        )
    } else if days < 30 {
        let days_s = days.to_string();
        (
            tr_fmt(lang, "auth_health.cert_expires_in", &[("days", &days_s)]),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        )
    } else {
        let days_s = days.to_string();
        (
            tr_fmt(lang, "auth_health.cert_valid", &[("days", &days_s)]),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        )
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let ui = &gui.auth_health_ui;

    let rescan_btn = Button::new(tr(lang, "auth_health.rescan"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectAuthHealth);
        })
        .build(k)
        .key("auth-health-rescan-btn");

    let root = col()
        .key("view-auth-health")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(10.0)
        .child(workbench_header(
            tr(lang, "auth_health.title"),
            tr(lang, "auth_health.subtitle"),
            Some(&ICON_RBAC),
            Some(rescan_btn),
            theme,
        ));

    let Some(report) = gui.auth_health.as_ref() else {
        return root.child(empty_state_with_action(
            Some(&ICON_RBAC),
            tr(lang, "auth_health.empty_title"),
            tr(lang, "auth_health.empty_detail"),
            Some(tr(lang, "auth_health.rescan")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectAuthHealth);
            }),
        ));
    };

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    // 1. Offline Hygiene KPI Strip
    let total_s = report.total_contexts.to_string();
    let crit_s = report.critical_count.to_string();
    let warn_s = report.warning_count.to_string();
    let healthy_s = report.healthy_count.to_string();
    let exp_s = report.expired_certs_count.to_string();
    let soon_s = report.expiring_soon_certs_count.to_string();
    let exec_s = report.missing_exec_binaries_count.to_string();
    let tls_s = report.insecure_tls_count.to_string();
    let kpi_strip = col()
        .key("auth-health-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .child(ds_kpi_strip(
            &[
                KpiItem {
                    key: "auth-health-kpi-contexts",
                    label: tr(lang, "auth_health.kpi_contexts"),
                    value: &total_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "auth-health-kpi-critical",
                    label: tr(lang, "overview.severity_critical"),
                    value: &crit_s,
                    value_color: Some(if report.critical_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        theme.k8s.neutral.fg
                    }),
                    active: ui.filter == AuthHealthFilter::Critical,
                },
                KpiItem {
                    key: "auth-health-kpi-warning",
                    label: tr(lang, "overview.severity_warning"),
                    value: &warn_s,
                    value_color: Some(if report.warning_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.neutral.fg
                    }),
                    active: ui.filter == AuthHealthFilter::Warning,
                },
                KpiItem {
                    key: "auth-health-kpi-healthy",
                    label: tr(lang, "auth_health.kpi_healthy"),
                    value: &healthy_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
            ],
            theme,
        ))
        .child(ds_kpi_strip(
            &[
                KpiItem {
                    key: "auth-health-kpi-expired",
                    label: tr(lang, "auth_health.kpi_expired"),
                    value: &exp_s,
                    value_color: Some(if report.expired_certs_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: ui.filter == AuthHealthFilter::CertExpiry,
                },
                KpiItem {
                    key: "auth-health-kpi-soon",
                    label: tr(lang, "auth_health.kpi_expiring_soon"),
                    value: &soon_s,
                    value_color: Some(if report.expiring_soon_certs_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
                KpiItem {
                    key: "auth-health-kpi-exec",
                    label: tr(lang, "auth_health.kpi_missing_exec"),
                    value: &exec_s,
                    value_color: Some(if report.missing_exec_binaries_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: ui.filter == AuthHealthFilter::MissingExec,
                },
                KpiItem {
                    key: "auth-health-kpi-tls",
                    label: tr(lang, "auth_health.kpi_insecure_tls"),
                    value: &tls_s,
                    value_color: Some(if report.insecure_tls_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: ui.filter == AuthHealthFilter::InsecureTls,
                },
            ],
            theme,
        ));
    body = body.child(kpi_strip);

    // SEC-KC: Local Kubeconfig File Permissions Card
    let perm_findings: &[KubeconfigPermissionFinding] = if !report.permission_findings.is_empty() {
        &report.permission_findings
    } else {
        &gui.kubeconfig_permission_findings
    };
    if !perm_findings.is_empty() {
        let bad_perm_findings: Vec<&KubeconfigPermissionFinding> = perm_findings
            .iter()
            .filter(|f| f.status == KubeconfigPermissionStatus::OverlyPermissive)
            .collect();
        let all_chmod_cmd = (bad_perm_findings.len() > 1)
            .then(|| {
                clustivo_types::format_chmod_600_command_many(
                    bad_perm_findings
                        .iter()
                        .map(|f| (f.path.as_str(), Some(f.display_path.as_str()))),
                )
            })
            .flatten();
        let mut header_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr_key(lang, MsgKey::KubeconfigPermTitle))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            );
        if let Some(all_cmd) = all_chmod_cmd {
            let copy_all_label = tr_key(lang, MsgKey::KubeconfigPermCopyChmodAll).to_owned();
            header_row = header_row.child(
                Button::new(tr_key(lang, MsgKey::KubeconfigPermCopyChmodAll))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                label: copy_all_label.clone(),
                                text: all_cmd.clone(),
                                sensitive: false,
                            },
                        );
                    })
                    .build(k)
                    .key("auth-health-copy-chmod-all"),
            );
        }
        let mut perms_card = card_shell(theme)
            .key("auth-health-kubeconfig-perms-card")
            .gap(6.0)
            .child(header_row);
        for (pidx, finding) in perm_findings.iter().enumerate() {
            let (lbl, glyph, colors) = perm_badge(lang, finding, theme);
            let mut prow = row()
                .key(format!("auth-health-perm-row-{pidx}"))
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(finding.display_path.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(ds_status_pill(&lbl, glyph, colors, theme));
            if finding.status == KubeconfigPermissionStatus::OverlyPermissive
                && let Some(ref cmd_text) = finding.remediation_command
            {
                let cmd_clone = cmd_text.clone();
                prow = prow.child(
                    Button::new(tr_key(lang, MsgKey::KubeconfigPermCopyChmod))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: tr_key(lang, MsgKey::KubeconfigPermCopyChmod).to_owned(),
                                    text: cmd_clone.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("auth-health-copy-chmod-{pidx}")),
                );
            }
            perms_card = perms_card.child(prow);
        }
        body = body.child(perms_card);
    }

    // 2. Search & Category Filter Bar
    let search_q = gui
        .widgets
        .auth_health_search_edit
        .text
        .trim()
        .to_ascii_lowercase();

    let mut filter_bar = row()
        .key("auth-health-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            TextInput::new(&gui.widgets.auth_health_search_edit)
                .placeholder(tr(lang, "auth_health.search_placeholder"))
                .label(tr(lang, "auth_health.search_placeholder"))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.auth_health_search_edit)
                .build(k)
                .key("auth-health-search-input")
                .w(230.0),
        );

    for (label, f) in [
        (tr(lang, "catalog.filter_all"), AuthHealthFilter::All),
        (tr(lang, "rca.step_critical"), AuthHealthFilter::Critical),
        (
            tr(lang, "overview.ev_reason_warning"),
            AuthHealthFilter::Warning,
        ),
        (
            tr(lang, "auth_health.filter_cert_expiry"),
            AuthHealthFilter::CertExpiry,
        ),
        (
            tr(lang, "auth_health.filter_exec_binaries"),
            AuthHealthFilter::MissingExec,
        ),
        (
            tr(lang, "auth_health.filter_insecure_tls"),
            AuthHealthFilter::InsecureTls,
        ),
    ] {
        let active = ui.filter == f;
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAuthHealthFilter(f));
                })
                .build(k),
        );
    }
    body = body.child(filter_bar);

    // Filter contexts
    let filtered: Vec<&AuthContextHealthRow> = report
        .contexts
        .iter()
        .filter(|c| {
            let filter_ok = match ui.filter {
                AuthHealthFilter::All => true,
                AuthHealthFilter::Critical => c.severity == AuthHealthSeverity::Critical,
                AuthHealthFilter::Warning => c.severity == AuthHealthSeverity::Warning,
                AuthHealthFilter::CertExpiry => c.issues.iter().any(|i| {
                    matches!(
                        i.kind,
                        AuthIssueKind::CertExpired
                            | AuthIssueKind::CertExpiringUnder7d
                            | AuthIssueKind::CertExpiringUnder30d
                            | AuthIssueKind::CaCertExpired
                            | AuthIssueKind::CaCertExpiringSoon
                    )
                }),
                AuthHealthFilter::MissingExec => c.exec_binary_found == Some(false),
                AuthHealthFilter::InsecureTls => c.insecure_skip_tls_verify,
            };
            if !filter_ok {
                return false;
            }
            if !search_q.is_empty() {
                return c.context_name.to_ascii_lowercase().contains(&search_q)
                    || c.cluster_name.to_ascii_lowercase().contains(&search_q)
                    || c.kubeconfig_path.to_ascii_lowercase().contains(&search_q)
                    || c.auth_mechanism.to_ascii_lowercase().contains(&search_q);
            }
            true
        })
        .collect();

    if filtered.is_empty() {
        body = body.child(empty_state_with_action(
            Some(&ICON_RBAC),
            tr(lang, "auth_health.empty_filter_title"),
            tr(lang, "auth_health.empty_filter_detail"),
            Some(tr(lang, "shell.ns_clear_filter")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                s.gui_mut().widgets.auth_health_search_edit = rune::TextEdit::new("");
                dispatch(s, tx, GuiAction::SetAuthHealthFilter(AuthHealthFilter::All));
            }),
        ));
    } else {
        let selected_ctx = ui
            .selected_context_key
            .as_deref()
            .and_then(|key| {
                filtered
                    .iter()
                    .copied()
                    .find(|c| format!("{}@{}", c.context_name, c.kubeconfig_path) == key)
            })
            .unwrap_or(filtered[0]);

        // 3. Context Health List Card
        let filtered_count_s = filtered.len().to_string();
        let files_count_s = report.scanned_files.len().to_string();
        let mut list_card = card_shell(theme)
            .key("auth-health-list-card")
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .center_y()
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .child(
                        text(tr_fmt(
                            lang,
                            "auth_health.scanned_contexts",
                            &[("count", &filtered_count_s)],
                        ))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    )
                    .child(spacer())
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "auth_health.files_count",
                            &[("count", &files_count_s)],
                        ),
                        theme,
                    )),
            );

        let row_h = if theme.dense {
            chrome::TABLE_ROW_H_DENSE
        } else {
            chrome::TABLE_ROW_H
        };
        for (idx, c) in filtered.iter().take(50).enumerate() {
            let ctx_key = format!("{}@{}", c.context_name, c.kubeconfig_path);
            let is_sel = format!(
                "{}@{}",
                selected_ctx.context_name, selected_ctx.kubeconfig_path
            ) == ctx_key;
            let ctx_key_owned = ctx_key.clone();

            let mut name_row = row().w_full().min_w(0.0).gap(4.0).center_y();
            if c.is_current_context {
                name_row = name_row.child(
                    icon(&ICON_STAR, 12.0)
                        .color(k.c.text_accent)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                );
            }
            name_row = name_row.child(
                text(if c.is_current_context {
                    tr_fmt(
                        lang,
                        "auth_health.current_suffix",
                        &[("name", &c.context_name)],
                    )
                } else {
                    c.context_name.clone()
                })
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
            );

            let mut ctx_row = row()
                .key(format!("auth-health-row-{idx}"))
                .role("button")
                .w_full()
                .min_w(0.0)
                .min_h(row_h)
                .px(8.0)
                .py(6.0)
                .gap(8.0)
                .radius(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .fill(if is_sel { k.c.layer_02 } else { k.c.layer_01 })
                .border(
                    if is_sel { 1.5 } else { 1.0 },
                    if is_sel {
                        k.c.text_accent
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectAuthHealthContext(Some(ctx_key_owned.clone())),
                    );
                })
                .child(ds_status_pill(
                    sev_label(lang, c.severity),
                    sev_glyph(c.severity),
                    sev_colors(c.severity, theme),
                    theme,
                ))
                .child(
                    col().grow(1.0).min_w(160.0).gap(2.0).child(name_row).child(
                        text(format!("{} · {}", c.auth_mechanism, c.kubeconfig_path))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
                );

            if let Some(days) = c.cert_days_remaining {
                let (lbl, glyph, col) = cert_countdown_badge(lang, days, theme);
                ctx_row = ctx_row.child(ds_status_pill(&lbl, glyph, col, theme));
            }
            if let Some(ref bin) = c.exec_binary {
                let found = c.exec_binary_found.unwrap_or(false);
                let exec_status = if found {
                    tr(lang, "audit.status_ok")
                } else {
                    tr(lang, "auth_health.exec_missing")
                };
                ctx_row = ctx_row.child(ds_status_pill(
                    &tr_fmt(
                        lang,
                        "auth_health.exec_status",
                        &[("bin", bin), ("status", exec_status)],
                    ),
                    if found {
                        StatusGlyph::CircleFilled
                    } else {
                        StatusGlyph::Diamond
                    },
                    if found {
                        theme.k8s.running
                    } else {
                        theme.k8s.failed
                    },
                    theme,
                ));
            }
            if c.insecure_skip_tls_verify {
                ctx_row = ctx_row.child(ds_status_pill(
                    tr(lang, "auth_health.filter_insecure_tls"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ));
            }
            if let Some(finding) = perm_findings
                .iter()
                .find(|f| f.path == c.kubeconfig_path || f.display_path == c.kubeconfig_path)
            {
                let (plbl, pglyph, pcolors) = perm_badge(lang, finding, theme);
                ctx_row = ctx_row.child(ds_status_pill(&plbl, pglyph, pcolors, theme));
            }
            list_card = list_card.child(ctx_row);
        }
        body = body.child(list_card);

        // 4. Selected Context Hygiene Detail & Copyable Remediation Panel
        let issues_count_s = selected_ctx.issues.len().to_string();
        let mut detail_card = card_shell(theme)
            .key("auth-health-detail-card")
            .gap(6.0)
            .child(
                text(tr_fmt(
                    lang,
                    "auth_health.context_detail",
                    &[("name", &selected_ctx.context_name)],
                ))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
            )
            .child(h_divider(k.c.border_weak))
            .child(kv_row(
                tr(lang, "auth_health.kv_kubeconfig"),
                &selected_ctx.kubeconfig_path,
                theme,
            ))
            .child(kv_row(
                tr(lang, "col.cluster"),
                &selected_ctx.cluster_name,
                theme,
            ))
            .child(kv_row(
                tr(lang, "auth_health.kv_server"),
                selected_ctx.server_url.as_deref().unwrap_or("—"),
                theme,
            ))
            .child(kv_row(
                tr(lang, "helm.values_mode_user"),
                selected_ctx.user_name.as_deref().unwrap_or("—"),
                theme,
            ))
            .child(kv_row(
                tr(lang, "auth_health.kv_auth"),
                &selected_ctx.auth_mechanism,
                theme,
            ));

        if let Some(ref subj) = selected_ctx.cert_subject {
            detail_card =
                detail_card.child(kv_row(tr(lang, "auth_health.kv_cert_subject"), subj, theme));
        }
        if let Some(ref resolved) = selected_ctx.exec_binary_resolved_path {
            detail_card = detail_card.child(kv_row(
                tr(lang, "auth_health.kv_exec_path"),
                resolved,
                theme,
            ));
        }

        if selected_ctx.issues.is_empty() {
            detail_card = detail_card.child(ds_status_pill(
                tr(lang, "auth_health.all_passed"),
                StatusGlyph::CircleFilled,
                theme.k8s.running,
                theme,
            ));
        } else {
            detail_card = detail_card.child(h_divider(k.c.border_weak)).child(
                text(tr_fmt(
                    lang,
                    "auth_health.findings_count",
                    &[("count", &issues_count_s)],
                ))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
            );
            for (iidx, issue) in selected_ctx.issues.iter().enumerate() {
                let mut issue_box = col()
                    .key(format!("auth-health-issue-{iidx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(4.0)
                    .radius(6.0)
                    .fill(k.c.layer_02)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(ds_status_pill(
                                sev_label(lang, issue.severity),
                                sev_glyph(issue.severity),
                                sev_colors(issue.severity, theme),
                                theme,
                            ))
                            .child(
                                text(issue.title.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    )
                    .child(
                        text(issue.detail.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    );
                if let Some(ref cmd_text) = issue.remediation_command {
                    let cmd_clone = cmd_text.clone();
                    issue_box = issue_box.child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                text(cmd_text.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base)
                                    .selectable(true)
                                    .wrap()
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(
                                Button::new(tr(lang, "auth_health.copy_cmd"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::CopyText {
                                                label: tr(
                                                    lang,
                                                    "auth_health.remediation_cmd_label",
                                                )
                                                .to_owned(),
                                                text: cmd_clone.clone(),
                                                sensitive: false,
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key(format!("auth-health-copy-cmd-{iidx}")),
                            ),
                    );
                }
                detail_card = detail_card.child(issue_box);
            }
        }
        body = body.child(detail_card);
    }

    let scroll = col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k);

    root.child(scroll)
}

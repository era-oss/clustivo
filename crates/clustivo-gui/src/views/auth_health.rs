//! Multi-Cluster Kubeconfig Auth Health & Expiry Hygiene View (`:auth-health`).
//!
//! 100% offline & read-only:
//! - Never mutates kubeconfig files and never executes exec credential binaries.
//! - Flags expired / expiring-soon (`<7d` / `<30d`) X.509 client & CA certificates, missing exec
//!   credential binaries on `PATH`, `insecure-skip-tls-verify`, duplicate/dangling contexts, and
//!   broken token/CA/cert/key file paths, with copyable remediation commands.

use clustivo_i18n::tr;
use clustivo_types::{AuthContextHealthRow, AuthHealthSeverity, AuthIssueKind, Language};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::state_models::AuthHealthFilter;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, kv_row, status_pill, view_header,
};

fn sev_colors(sev: AuthHealthSeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        AuthHealthSeverity::Healthy => theme.k8s.running,
        AuthHealthSeverity::Warning => theme.k8s.pending,
        AuthHealthSeverity::Critical => theme.k8s.failed,
    }
}

fn sev_label(sev: AuthHealthSeverity) -> &'static str {
    match sev {
        AuthHealthSeverity::Healthy => "Healthy",
        AuthHealthSeverity::Warning => "Warning",
        AuthHealthSeverity::Critical => "Critical",
    }
}

fn cert_countdown_badge(days: i64, theme: &ClustivoTheme) -> (String, StateColors) {
    if days <= 0 {
        (
            format!("Cert Expired {}d ago", days.abs()),
            theme.k8s.failed,
        )
    } else if days < 7 {
        (format!("Cert Expires in {days}d"), theme.k8s.failed)
    } else if days < 30 {
        (format!("Cert Expires in {days}d"), theme.k8s.pending)
    } else {
        (format!("Cert Valid {days}d"), theme.k8s.running)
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(view_header(
            tr(lang, "auth_health.title"),
            tr(lang, "auth_health.subtitle"),
            Some(rescan_btn),
            theme,
        ));

    let Some(report) = gui.auth_health.as_ref() else {
        return root.child(empty_state(
            tr(lang, "auth_health.empty_title"),
            tr(lang, "auth_health.empty_detail"),
            theme,
        ));
    };

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    // 1. Offline Hygiene KPI Strip
    let kpi_strip = row()
        .key("auth-health-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .child(chip_pill(
            &format!("{} Contexts", report.total_contexts),
            theme,
        ))
        .child(status_pill(
            &format!("{} Critical", report.critical_count),
            if report.critical_count > 0 {
                theme.k8s.failed
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill(
            &format!("{} Warning", report.warning_count),
            if report.warning_count > 0 {
                theme.k8s.pending
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill(
            &format!("{} Healthy", report.healthy_count),
            theme.k8s.running,
            theme,
        ))
        .child(chip_pill(
            &format!("Expired Certs: {}", report.expired_certs_count),
            theme,
        ))
        .child(chip_pill(
            &format!("Expiring <30d: {}", report.expiring_soon_certs_count),
            theme,
        ))
        .child(chip_pill(
            &format!("Missing Exec: {}", report.missing_exec_binaries_count),
            theme,
        ))
        .child(chip_pill(
            &format!("Insecure TLS: {}", report.insecure_tls_count),
            theme,
        ));
    body = body.child(kpi_strip);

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
                .placeholder(if lang == Language::Vi {
                    "Tìm context, cluster, file kubeconfig..."
                } else {
                    "Filter context, cluster, kubeconfig file..."
                })
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.auth_health_search_edit)
                .build(k)
                .key("auth-health-search-input")
                .w(230.0),
        );

    for (label, f) in [
        ("All", AuthHealthFilter::All),
        ("Critical", AuthHealthFilter::Critical),
        ("Warning", AuthHealthFilter::Warning),
        ("Cert Expiry", AuthHealthFilter::CertExpiry),
        ("Exec Binaries", AuthHealthFilter::MissingExec),
        ("Insecure TLS", AuthHealthFilter::InsecureTls),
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        body = body.child(empty_state(
            "No contexts match filter",
            "Clear search or switch filter pills to inspect all kubeconfig contexts.",
            theme,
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
                        text(format!("Scanned Contexts ({})", filtered.len()))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(chip_pill(
                        &format!("Files: {}", report.scanned_files.len()),
                        theme,
                    )),
            );

        for (idx, c) in filtered.iter().take(50).enumerate() {
            let ctx_key = format!("{}@{}", c.context_name, c.kubeconfig_path);
            let is_sel = format!(
                "{}@{}",
                selected_ctx.context_name, selected_ctx.kubeconfig_path
            ) == ctx_key;
            let ctx_key_owned = ctx_key.clone();

            let mut ctx_row = row()
                .key(format!("auth-health-row-{idx}"))
                .role("button")
                .w_full()
                .min_w(0.0)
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectAuthHealthContext(Some(ctx_key_owned.clone())),
                    );
                })
                .child(status_pill(
                    sev_label(c.severity),
                    sev_colors(c.severity, theme),
                    theme,
                ))
                .child(
                    col()
                        .grow(1.0)
                        .min_w(160.0)
                        .gap(2.0)
                        .child(
                            text(if c.is_current_context {
                                format!("★ {} (current)", c.context_name)
                            } else {
                                c.context_name.clone()
                            })
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            text(format!("{} · {}", c.auth_mechanism, c.kubeconfig_path))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                );

            if let Some(days) = c.cert_days_remaining {
                let (lbl, col) = cert_countdown_badge(days, theme);
                ctx_row = ctx_row.child(status_pill(&lbl, col, theme));
            }
            if let Some(ref bin) = c.exec_binary {
                let found = c.exec_binary_found.unwrap_or(false);
                ctx_row = ctx_row.child(status_pill(
                    &format!("exec:{bin} {}", if found { "OK" } else { "MISSING" }),
                    if found {
                        theme.k8s.running
                    } else {
                        theme.k8s.failed
                    },
                    theme,
                ));
            }
            if c.insecure_skip_tls_verify {
                ctx_row = ctx_row.child(status_pill("Insecure TLS", theme.k8s.pending, theme));
            }
            list_card = list_card.child(ctx_row);
        }
        body = body.child(list_card);

        // 4. Selected Context Hygiene Detail & Copyable Remediation Panel
        let mut detail_card = card_shell(theme)
            .key("auth-health-detail-card")
            .gap(6.0)
            .child(
                text(format!("Context Detail: {}", selected_ctx.context_name))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(h_divider(k.c.border_weak))
            .child(kv_row("Kubeconfig", &selected_ctx.kubeconfig_path, theme))
            .child(kv_row("Cluster", &selected_ctx.cluster_name, theme))
            .child(kv_row(
                "Server",
                selected_ctx.server_url.as_deref().unwrap_or("—"),
                theme,
            ))
            .child(kv_row(
                "User",
                selected_ctx.user_name.as_deref().unwrap_or("—"),
                theme,
            ))
            .child(kv_row("Auth", &selected_ctx.auth_mechanism, theme));

        if let Some(ref subj) = selected_ctx.cert_subject {
            detail_card = detail_card.child(kv_row("Cert Subject", subj, theme));
        }
        if let Some(ref resolved) = selected_ctx.exec_binary_resolved_path {
            detail_card = detail_card.child(kv_row("Exec Path", resolved, theme));
        }

        if selected_ctx.issues.is_empty() {
            detail_card = detail_card.child(status_pill(
                "All credential & certificate hygiene checks passed",
                theme.k8s.running,
                theme,
            ));
        } else {
            detail_card = detail_card.child(h_divider(k.c.border_weak)).child(
                text(format!(
                    "Hygiene Findings & Copyable Remediations ({})",
                    selected_ctx.issues.len()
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
                            .child(status_pill(
                                sev_label(issue.severity),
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
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::CopyText {
                                                label: "Remediation command".to_owned(),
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

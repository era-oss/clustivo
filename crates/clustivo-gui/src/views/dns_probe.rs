//! Live DNS & Connectivity Prober View (`:dns-probe`).
//!
//! - **Default 100% Read-Only** (zero pods created): CoreDNS/kube-dns health,
//!   `Service -> Endpoints/EndpointSlice -> NetworkPolicy -> Pod` readiness matrix,
//!   selector mismatch diagnostics, and `ndots`/search-domain checks.
//! - **Optional Active In-Cluster Probe**: strictly gated behind `SafetyGuard` + explicit user
//!   confirmation toggle (plus typed host confirmation on Production clusters) with clean teardown.

use clustivo_i18n::tr;
use clustivo_types::{DnsProbeSeverity, Language};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::state_models::DnsProbeSubTab;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, kv_row, status_pill, view_header,
};

fn sev_colors(sev: DnsProbeSeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        DnsProbeSeverity::Healthy => theme.k8s.running,
        DnsProbeSeverity::Warning => theme.k8s.pending,
        DnsProbeSeverity::Critical => theme.k8s.failed,
    }
}

fn sev_label(sev: DnsProbeSeverity) -> &'static str {
    match sev {
        DnsProbeSeverity::Healthy => "Healthy",
        DnsProbeSeverity::Warning => "Warning",
        DnsProbeSeverity::Critical => "Critical",
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let ui = &gui.dns_probe_ui;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RunDnsProbeStatic);
        })
        .build(k)
        .key("dns-probe-refresh-btn");

    let root = col()
        .key("view-dns-probe")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "dns_probe.title"),
            tr(lang, "dns_probe.subtitle"),
            Some(refresh_btn),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.dns_probe.as_ref())
    else {
        return root.child(empty_state(
            tr(lang, "dns_probe.empty_title"),
            tr(lang, "dns_probe.empty_detail"),
            theme,
        ));
    };

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    // 1. CoreDNS / kube-dns Health Card
    let coredns = &report.coredns;
    let mut coredns_card = card_shell(theme)
        .key("dns-probe-coredns-card")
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
                    text(format!("Cluster DNS ({})", coredns.provider))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    sev_label(coredns.status),
                    sev_colors(coredns.status, theme),
                    theme,
                ))
                .child(chip_pill(
                    &format!("Pods {}/{} Ready", coredns.ready_pods, coredns.total_pods),
                    theme,
                ))
                .child(chip_pill(
                    &format!("Restarts: {}", coredns.total_restarts),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "ClusterIP: {}",
                        coredns.service_cluster_ip.as_deref().unwrap_or("—")
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!("Endpoints: {}", coredns.service_endpoints_ready),
                    theme,
                )),
        );
    let mut ha_row = row()
        .key("dns-probe-ha-advisories")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    let mut has_ha_badge = false;
    if coredns.total_pods >= 2 && coredns.ready_pods == coredns.total_pods {
        ha_row = ha_row.child(status_pill("HA Ready (2+ pods)", theme.k8s.running, theme));
        has_ha_badge = true;
    } else if coredns.total_pods == 1 {
        ha_row = ha_row.child(status_pill(
            "Single replica (no HA)",
            theme.k8s.pending,
            theme,
        ));
        has_ha_badge = true;
    }
    let has_external_name = report.findings.iter().any(|f| {
        f.title.to_ascii_lowercase().contains("externalname")
            || f.detail.to_ascii_lowercase().contains("externalname")
    });
    let has_headless = report.findings.iter().any(|f| {
        f.title.to_ascii_lowercase().contains("headless")
            || f.detail.to_ascii_lowercase().contains("headless")
    });
    let has_pdb_or_aa = report.findings.iter().any(|f| {
        let t = f.title.to_ascii_lowercase();
        let d = f.detail.to_ascii_lowercase();
        t.contains("pdb")
            || t.contains("poddisruptionbudget")
            || t.contains("anti-affinity")
            || d.contains("pdb")
            || d.contains("poddisruptionbudget")
            || d.contains("anti-affinity")
    });
    if has_external_name {
        ha_row = ha_row.child(status_pill(
            "ExternalName advisory",
            theme.k8s.pending,
            theme,
        ));
        has_ha_badge = true;
    }
    if has_headless {
        ha_row = ha_row.child(status_pill("Headless advisory", k.c.info, theme));
        has_ha_badge = true;
    }
    if has_pdb_or_aa {
        ha_row = ha_row.child(status_pill("HA policy advisory", theme.k8s.pending, theme));
        has_ha_badge = true;
    }
    if has_ha_badge {
        coredns_card = coredns_card.child(ha_row);
    }

    for note in &coredns.notes {
        coredns_card = coredns_card.child(
            text(note.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    body = body.child(coredns_card);

    // 2. KPI Summary Strip
    let kpi_strip = row()
        .key("dns-probe-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(status_pill(
            &format!("{} Healthy", report.services_healthy),
            theme.k8s.running,
            theme,
        ))
        .child(status_pill(
            &format!("{} Degraded", report.services_degraded),
            theme.k8s.pending,
            theme,
        ))
        .child(status_pill(
            &format!("{} Broken", report.services_broken),
            theme.k8s.failed,
            theme,
        ))
        .child(chip_pill(
            &format!("{} Findings", report.findings.len()),
            theme,
        ))
        .child(chip_pill(
            &format!("{} ndots Checked", report.ndots_diagnostics.len()),
            theme,
        ))
        .child(status_pill(
            "Static: 100% Read-Only",
            theme.k8s.neutral,
            theme,
        ));
    body = body.child(kpi_strip);

    // 3. Sub-Tab & Filter Bar
    let mut tab_filter_bar = row()
        .key("dns-probe-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(tab_btn(
            tr(lang, "dns_probe.tab_matrix"),
            ui.sub_tab == DnsProbeSubTab::Matrix,
            DnsProbeSubTab::Matrix,
            dispatch,
            theme,
        ))
        .child(tab_btn(
            tr(lang, "dns_probe.tab_ndots"),
            ui.sub_tab == DnsProbeSubTab::Ndots,
            DnsProbeSubTab::Ndots,
            dispatch,
            theme,
        ))
        .child(tab_btn(
            tr(lang, "dns_probe.tab_findings"),
            ui.sub_tab == DnsProbeSubTab::Findings,
            DnsProbeSubTab::Findings,
            dispatch,
            theme,
        ))
        .child(
            TextInput::new(&gui.widgets.dns_probe_search_edit)
                .placeholder(if lang == Language::Vi {
                    "Lọc service, namespace, FQDN..."
                } else {
                    "Filter service, namespace, FQDN..."
                })
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.dns_probe_search_edit)
                .build(k)
                .key("dns-probe-search-input")
                .w(210.0),
        );

    for (label, sev_opt) in [
        ("All", None),
        ("Critical", Some(DnsProbeSeverity::Critical)),
        ("Warning", Some(DnsProbeSeverity::Warning)),
        ("Healthy", Some(DnsProbeSeverity::Healthy)),
    ] {
        let active = ui.severity_filter == sev_opt;
        tab_filter_bar = tab_filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDnsProbeSeverityFilter(sev_opt));
                })
                .build(k),
        );
    }
    body = body.child(tab_filter_bar);

    let search_q = gui
        .widgets
        .dns_probe_search_edit
        .text
        .trim()
        .to_ascii_lowercase();

    // 4. Main Tab Content
    match ui.sub_tab {
        DnsProbeSubTab::Matrix => {
            let filtered: Vec<_> = report
                .service_matrix
                .iter()
                .filter(|r| {
                    if let Some(sev) = ui.severity_filter
                        && r.severity != sev
                    {
                        return false;
                    }
                    if !search_q.is_empty() {
                        return r.service_name.to_ascii_lowercase().contains(&search_q)
                            || r.namespace.to_ascii_lowercase().contains(&search_q)
                            || r.fqdn.to_ascii_lowercase().contains(&search_q)
                            || r.diagnosis.to_ascii_lowercase().contains(&search_q);
                    }
                    true
                })
                .collect();

            let mut matrix_card = card_shell(theme)
                .key("dns-probe-matrix-card")
                .gap(6.0)
                .child(
                    text(format!(
                        "Service → Endpoints → NetworkPolicy → Pod Matrix ({})",
                        filtered.len()
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                );

            if filtered.is_empty() {
                matrix_card = matrix_card.child(
                    text("No Services match the current filter.")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
                body = body.child(matrix_card);
            } else {
                let selected_row = ui
                    .selected_service_key
                    .as_deref()
                    .and_then(|sk| {
                        filtered
                            .iter()
                            .copied()
                            .find(|r| format!("{}/{}", r.namespace, r.service_name) == sk)
                    })
                    .unwrap_or(filtered[0]);

                for (idx, r) in filtered.iter().take(40).enumerate() {
                    let row_key = format!("{}/{}", r.namespace, r.service_name);
                    let is_sel =
                        format!("{}/{}", selected_row.namespace, selected_row.service_name)
                            == row_key;
                    let row_key_owned = row_key.clone();

                    let mut svc_row = row()
                        .key(format!("dns-matrix-row-{idx}"))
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SelectDnsProbeService(Some(row_key_owned.clone())),
                            );
                        })
                        .child(status_pill(
                            sev_label(r.severity),
                            sev_colors(r.severity, theme),
                            theme,
                        ))
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(160.0)
                                .gap(2.0)
                                .child(
                                    text(format!(
                                        "{}/{} ({})",
                                        r.namespace, r.service_name, r.service_type
                                    ))
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                                )
                                .child(
                                    text(r.fqdn.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_muted)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                ),
                        )
                        .child(chip_pill(
                            &format!("Pods {}/{}", r.matching_pods_ready, r.matching_pods_total),
                            theme,
                        ))
                        .child(chip_pill(
                            &format!("EP {} R / {} NR", r.endpoints_ready, r.endpoints_not_ready),
                            theme,
                        ))
                        .child(chip_pill(&r.network_policy_verdict, theme));

                    if r.selector_mismatch {
                        svc_row = svc_row.child(status_pill(
                            "Selector Mismatch",
                            theme.k8s.failed,
                            theme,
                        ));
                    }
                    matrix_card = matrix_card.child(svc_row);
                }

                // Selected service diagnosis detail
                let sel_selector = if selected_row.selector.is_empty() {
                    "<none>".to_owned()
                } else {
                    selected_row
                        .selector
                        .iter()
                        .map(|(sk, sv)| format!("{sk}={sv}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let mut diag_card = card_shell(theme)
                    .key("dns-probe-detail-card")
                    .gap(6.0)
                    .child(
                        text(format!(
                            "Diagnosis: {}/{}",
                            selected_row.namespace, selected_row.service_name
                        ))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    )
                    .child(h_divider(k.c.border_weak))
                    .child(kv_row("FQDN", &selected_row.fqdn, theme))
                    .child(kv_row("Selector", &sel_selector, theme))
                    .child(kv_row(
                        "Ports",
                        &if selected_row.ports.is_empty() {
                            "—".to_owned()
                        } else {
                            selected_row.ports.join(", ")
                        },
                        theme,
                    ))
                    .child(kv_row(
                        "NetPol",
                        &selected_row.network_policy_verdict,
                        theme,
                    ))
                    .child(kv_row("Diagnosis", &selected_row.diagnosis, theme));
                if let Some(ref rem) = selected_row.remediation {
                    diag_card = diag_card.child(kv_row("Remediation", rem, theme));
                }
                body = body.child(matrix_card).child(diag_card);
            }
        }
        DnsProbeSubTab::Ndots => {
            let mut ndots_card = card_shell(theme)
                .key("dns-probe-ndots-card")
                .gap(6.0)
                .child(
                    text(format!(
                        "Pod ndots & Search Domain Diagnostics ({})",
                        report.ndots_diagnostics.len()
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                );
            for (idx, d) in report.ndots_diagnostics.iter().take(40).enumerate() {
                ndots_card = ndots_card.child(
                    col()
                        .key(format!("dns-ndots-row-{idx}"))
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
                                    sev_label(d.severity),
                                    sev_colors(d.severity, theme),
                                    theme,
                                ))
                                .child(
                                    text(format!("{}/{}", d.namespace, d.pod_name))
                                        .font(k.ty.small_medium)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(chip_pill(&format!("policy: {}", d.dns_policy), theme))
                                .child(chip_pill(&format!("ndots: {}", d.ndots), theme))
                                .child(chip_pill(
                                    &format!("searches: {}", d.searches.len()),
                                    theme,
                                )),
                        )
                        .child(
                            text(d.issue.clone())
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        )
                        .child(
                            text(d.recommendation.clone())
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                );
            }
            body = body.child(ndots_card);
        }
        DnsProbeSubTab::Findings => {
            let mut findings_card = card_shell(theme)
                .key("dns-probe-findings-card")
                .gap(6.0)
                .child(
                    text(format!(
                        "DNS & Connectivity Findings ({})",
                        report.findings.len()
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                );
            if report.findings.is_empty() {
                findings_card = findings_card.child(
                    text("No DNS or connectivity issues detected.")
                        .font(k.ty.small)
                        .color(theme.k8s.running.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            } else {
                for (idx, f) in report.findings.iter().take(40).enumerate() {
                    findings_card = findings_card.child(
                        col()
                            .key(format!("dns-finding-row-{idx}"))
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
                                        sev_label(f.severity),
                                        sev_colors(f.severity, theme),
                                        theme,
                                    ))
                                    .child(chip_pill(&f.category, theme))
                                    .child(
                                        text(f.title.clone())
                                            .font(k.ty.small_medium)
                                            .color(k.c.text_base)
                                            .wrap()
                                            .grow(1.0)
                                            .min_w(0.0),
                                    ),
                            )
                            .child(
                                text(f.detail.clone())
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            )
                            .child(
                                text(format!("Remediation: {}", f.remediation))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            ),
                    );
                }
            }
            body = body.child(findings_card);
        }
    }

    // 5. Opt-In Active In-Cluster Ephemeral Debug Pod Probe Card (SafetyGuard-Gated!)
    let is_read_only = gui.is_active_cluster_read_only();
    let is_prod = gui.is_active_cluster_production();
    let confirmed = ui.active_confirmed;
    let host_non_empty = !gui.widgets.dns_probe_host_edit.text.trim().is_empty();
    let prod_ok = !is_prod
        || gui.widgets.dns_probe_confirm_edit.text.trim()
            == gui.widgets.dns_probe_host_edit.text.trim();
    let can_run_active = !is_read_only && confirmed && host_non_empty && prod_ok;

    let mut active_card = card_shell(theme)
        .key("dns-probe-active-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "dns_probe.active_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    if is_read_only {
                        "Blocked by Read-Only Lock"
                    } else {
                        "SafetyGuard Gated"
                    },
                    if is_read_only {
                        theme.k8s.failed
                    } else {
                        theme.k8s.pending
                    },
                    theme,
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.dns_probe_host_edit)
                        .placeholder("payments.default.svc.cluster.local")
                        .label("Target Host / FQDN")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.dns_probe_host_edit)
                        .build(k)
                        .key("dns-probe-host-input")
                        .grow(1.0)
                        .min_w(200.0),
                )
                .child(
                    TextInput::new(&gui.widgets.dns_probe_port_edit)
                        .placeholder("8080 (optional)")
                        .label("TCP Port")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.dns_probe_port_edit)
                        .build(k)
                        .key("dns-probe-port-input")
                        .w(110.0),
                )
                .child(
                    TextInput::new(&gui.widgets.dns_probe_image_edit)
                        .placeholder("busybox:1.36")
                        .label("Debug Image")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.dns_probe_image_edit)
                        .build(k)
                        .key("dns-probe-image-input")
                        .w(160.0),
                ),
        );

    if is_prod {
        active_card = active_card.child(
            TextInput::new(&gui.widgets.dns_probe_confirm_edit)
                .placeholder("Type exact Target Host to confirm Production ephemeral probe")
                .label("Production SafetyGuard Confirmation")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.dns_probe_confirm_edit)
                .build(k)
                .key("dns-probe-prod-confirm-input")
                .w_full()
                .min_w(0.0),
        );
    }

    active_card = active_card.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                Button::new(if confirmed {
                    "[x] Confirmed: Spawn & Auto-Delete Ephemeral Debug Pod"
                } else {
                    "[ ] Confirm: Spawn & Auto-Delete Ephemeral Debug Pod"
                })
                .variant(if confirmed {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleDnsProbeActiveConfirm);
                })
                .build(k)
                .key("dns-probe-confirm-toggle-btn"),
            )
            .child(spacer())
            .child(
                Button::new(tr(lang, "dns_probe.run_active"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(!can_run_active)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunDnsProbeActive);
                    })
                    .build(k)
                    .key("dns-probe-run-active-btn"),
            ),
    );

    if let Some(res) = &report.active_probe {
        active_card = active_card
            .child(h_divider(k.c.border_weak))
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        if res.dns_resolved {
                            "DNS Resolved"
                        } else {
                            "DNS Failed"
                        },
                        if res.dns_resolved {
                            theme.k8s.running
                        } else {
                            theme.k8s.failed
                        },
                        theme,
                    ))
                    .child(chip_pill(
                        &format!(
                            "IPs: {}",
                            if res.resolved_ips.is_empty() {
                                "—".to_owned()
                            } else {
                                res.resolved_ips.join(", ")
                            }
                        ),
                        theme,
                    ))
                    .child(chip_pill(
                        &format!(
                            "TCP: {}",
                            match res.tcp_reachable {
                                Some(true) => "Reachable",
                                Some(false) => "Failed",
                                None => "Not Tested",
                            }
                        ),
                        theme,
                    ))
                    .child(status_pill(
                        if res.cleaned_up {
                            "Ephemeral Pod Cleaned Up"
                        } else {
                            "Cleanup Pending"
                        },
                        if res.cleaned_up {
                            theme.k8s.running
                        } else {
                            theme.k8s.pending
                        },
                        theme,
                    )),
            )
            .child(kv_row("Probe Pod", &res.ephemeral_pod_name, theme));
        if !res.raw_output.trim().is_empty() {
            active_card = active_card.child(
                text(res.raw_output.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
    }

    body = body.child(active_card);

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

fn tab_btn<S: GuiHost>(
    label: &'static str,
    active: bool,
    tab: DnsProbeSubTab,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
    theme: &ClustivoTheme,
) -> El {
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetDnsProbeSubTab(tab));
        })
        .build(&theme.kit)
}

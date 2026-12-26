//! Auto-detected OpenEverest v2 (`core.openeverest.io/*`, `backup.openeverest.io/*`,
//! `monitoring.openeverest.io/*`, `extensions.openeverest.io/*`) view, with legacy v1
//! (`everest.percona.com/v1alpha1`) fallback compatibility.

use clustivo_i18n::tr;
use clustivo_types::{
    HealthLevel, NamespaceScope, OpenEverestBackupRow, OpenEverestDashboardReport,
    OpenEverestExtensionRow, OpenEverestInstanceRow, OpenEverestProviderRow, OpenEverestRestoreRow,
    OpenEverestStorageRow,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, InspectorTab, OpenEverestSubTab};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

fn sanitize_key(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "item".to_owned()
    } else {
        cleaned
    }
}

fn health_colors(health: HealthLevel, theme: &ClustivoTheme) -> StateColors {
    match health {
        HealthLevel::Healthy => theme.k8s.running,
        HealthLevel::Error => theme.k8s.failed,
        HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending,
        HealthLevel::Unknown => theme.k8s.neutral,
    }
}

fn kpi_card(
    key: &str,
    title: &str,
    total: String,
    detail: String,
    accent: StateColors,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    col()
        .key(key.to_owned())
        .shrink()
        .grow(1.0)
        .min_w(136.0)
        .padding(10.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, accent.border)
        .child(
            text(title)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(total)
                .font(theme.ty_page_title)
                .color(accent.fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(detail)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

fn format_everest_summary_md(report: &OpenEverestDashboardReport) -> String {
    let api_label = if report.is_v2 {
        "OpenEverest v2 (*.openeverest.io)"
    } else {
        "OpenEverest v1 (everest.percona.com)"
    };
    let mut out = format!(
        "## OpenEverest Diagnostics (`{}`)\n\n- **API:** `{}`\n- **Instances:** `{}/{}` ready (`{}` degraded)\n- **Providers:** `{}/{}` ready\n- **Backups:** `{}` succeeded / `{}` failed / `{}` running\n- **Restores:** `{}` succeeded / `{}` failed\n- **Storages:** `{}`\n- **Monitoring / Plugins:** `{}` bindings / `{}` extensions\n",
        report.cluster_id,
        api_label,
        report.kpis.instances_ready,
        report.kpis.instances_total,
        report.kpis.instances_degraded,
        report.kpis.providers_ready,
        report.kpis.providers_total,
        report.kpis.backups_succeeded,
        report.kpis.backups_failed,
        report.kpis.backups_running,
        report.kpis.restores_succeeded,
        report.kpis.restores_failed,
        report.kpis.backup_storages_total,
        report.kpis.monitoring_bindings_total,
        report.kpis.extensions_total,
    );
    let bad: Vec<_> = report
        .instances
        .iter()
        .filter(|i| matches!(i.health, HealthLevel::Error | HealthLevel::Warning))
        .collect();
    if !bad.is_empty() {
        out.push_str("\n### Degraded Instances\n");
        for i in bad {
            out.push_str(&format!(
                "- `{}/{}` (provider `{}`, phase `{}`){}\n",
                i.namespace,
                i.name,
                i.provider,
                i.phase,
                i.message
                    .as_deref()
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default()
            ));
        }
    }
    clustivo_core::redact_diagnostic_text(&out, true).0
}

fn render_instance_row<S: GuiHost>(
    inst: &OpenEverestInstanceRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(inst.health, theme);
    let key_open = inst.key.clone();
    let key_yaml = inst.key.clone();
    let ns_pods = inst.namespace.clone();
    let md = clustivo_core::redact_diagnostic_text(
        &format!(
            "### OpenEverest Instance `{}/{}`\n- Provider: `{}`\n- Version: `{}`\n- Topology: `{}`\n- Phase: `{}`\n- API: `{}`\n{}",
            inst.namespace,
            inst.name,
            inst.provider,
            inst.version.as_deref().unwrap_or("-"),
            inst.topology.as_deref().unwrap_or("-"),
            inst.phase,
            if inst.is_v1 { "v1" } else { "v2" },
            inst.message
                .as_deref()
                .map(|m| format!("- Message: {m}\n"))
                .unwrap_or_default()
        ),
        true,
    )
    .0;

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .child(status_pill(&inst.phase, sc, theme))
        .child(
            text(format!("{}/{}", inst.namespace, inst.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(if inst.is_v1 { "v1" } else { "v2" }, theme))
        .child(chip_pill(&inst.provider, theme));
    if inst.stalled {
        header = header.child(status_pill("Stalled", theme.k8s.failed, theme));
    }
    if inst.pending_maintenance {
        header = header.child(status_pill("Maintenance", theme.k8s.pending, theme));
    }
    header = header
        .child(spacer())
        .child(
            Button::new("Inspect")
                .control_size(ControlSize::Small)
                .variant(ButtonVariant::Ghost)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key_open.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k),
        )
        .child(
            Button::new("YAML")
                .control_size(ControlSize::Small)
                .variant(ButtonVariant::Ghost)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key_yaml.clone(),
                            tab: InspectorTab::Yaml,
                        },
                    );
                })
                .build(k),
        )
        .child(
            Button::new("Pods")
                .control_size(ControlSize::Small)
                .variant(ButtonVariant::Ghost)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectNamespace(NamespaceScope::Named(ns_pods.clone())),
                    );
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectResourceKind(clustivo_types::ResourceKindRef::pod()),
                    );
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
                })
                .build(k),
        )
        .child(
            Button::new("Copy")
                .control_size(ControlSize::Small)
                .variant(ButtonVariant::Ghost)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: "OpenEverest Instance".to_owned(),
                            text: md.clone(),
                            sensitive: false,
                        },
                    );
                })
                .build(k),
        );

    let mut chips = Vec::new();
    if let Some(v) = inst.version.as_deref() {
        chips.push(chip_pill(&format!("v{v}"), theme));
    }
    if let Some(t) = inst.topology.as_deref() {
        chips.push(chip_pill(&format!("topology: {t}"), theme));
    }
    for comp in &inst.components {
        let rep = match (comp.ready_replicas, comp.replicas) {
            (Some(r), Some(d)) => format!("{}: {r}/{d}", comp.name),
            (_, Some(d)) => format!("{}: {d}", comp.name),
            _ => comp.name.clone(),
        };
        chips.push(chip_pill(&rep, theme));
        if let Some(sz) = comp.storage_size.as_deref() {
            chips.push(chip_pill(&format!("disk: {sz}"), theme));
        }
    }

    let mut card = col()
        .key(format!(
            "oe-inst-{}-{}",
            sanitize_key(&inst.namespace),
            sanitize_key(&inst.name)
        ))
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(6.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(header)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .min_w(0.0)
                .children(chips),
        );
    if let Some(msg) = inst.message.as_deref() {
        card = card.child(
            text(msg)
                .font(k.ty.small)
                .color(sc.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    card
}

fn render_provider_row<S: GuiHost>(
    p: &OpenEverestProviderRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(p.health, theme);
    let key_open = p.key.clone();
    let mut r = row()
        .key(format!("oe-prov-{}", sanitize_key(&p.name)))
        .w_full()
        .min_w(0.0)
        .padding(9.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(status_pill(&p.status, sc, theme))
        .child(
            text(&p.name)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            if p.is_v1 {
                "DatabaseEngine (v1)"
            } else {
                "Provider (v2)"
            },
            theme,
        ));
    if let Some(dv) = p.default_version.as_deref() {
        r = r.child(chip_pill(&format!("default: {dv}"), theme));
    }
    if let Some(cv) = p.contract_version.as_deref() {
        r = r.child(chip_pill(&format!("contract: {cv}"), theme));
    }
    if p.versions_count > 0 {
        r = r.child(chip_pill(&format!("{} versions", p.versions_count), theme));
    }
    r.child(spacer()).child(
        Button::new("YAML")
            .control_size(ControlSize::Small)
            .variant(ButtonVariant::Ghost)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: key_open.clone(),
                        tab: InspectorTab::Yaml,
                    },
                );
            })
            .build(k),
    )
}

fn render_backup_row<S: GuiHost>(
    b: &OpenEverestBackupRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(b.health, theme);
    let key_open = b.key.clone();
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .child(status_pill(&b.state, sc, theme))
        .child(
            text(format!("{}/{}", b.namespace, b.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(&format!("instance: {}", b.instance_name), theme));
    if let Some(st) = b.storage_name.as_deref() {
        header = header.child(chip_pill(&format!("storage: {st}"), theme));
    }
    if let Some(sz) = b.size.as_deref() {
        header = header.child(chip_pill(sz, theme));
    }
    header = header.child(spacer()).child(
        Button::new("YAML")
            .control_size(ControlSize::Small)
            .variant(ButtonVariant::Ghost)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: key_open.clone(),
                        tab: InspectorTab::Yaml,
                    },
                );
            })
            .build(k),
    );
    let mut card = col()
        .key(format!(
            "oe-backup-{}-{}",
            sanitize_key(&b.namespace),
            sanitize_key(&b.name)
        ))
        .w_full()
        .min_w(0.0)
        .padding(9.0)
        .gap(5.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(header);
    if let Some(msg) = b.message.as_deref() {
        card = card.child(
            text(msg)
                .font(k.ty.small)
                .color(sc.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    card
}

fn render_restore_row<S: GuiHost>(
    r: &OpenEverestRestoreRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(r.health, theme);
    let key_open = r.key.clone();
    row()
        .key(format!(
            "oe-restore-{}-{}",
            sanitize_key(&r.namespace),
            sanitize_key(&r.name)
        ))
        .w_full()
        .min_w(0.0)
        .padding(9.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(status_pill(&r.state, sc, theme))
        .child(
            text(format!("{}/{}", r.namespace, r.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(&format!("instance: {}", r.instance_name), theme))
        .child(spacer())
        .child(
            Button::new("YAML")
                .control_size(ControlSize::Small)
                .variant(ButtonVariant::Ghost)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key_open.clone(),
                            tab: InspectorTab::Yaml,
                        },
                    );
                })
                .build(k),
        )
}

fn render_storage_row(st: &OpenEverestStorageRow, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let sc = health_colors(st.health, theme);
    let mut r = row()
        .key(format!(
            "oe-storage-{}-{}",
            sanitize_key(&st.kind),
            sanitize_key(&st.name)
        ))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(status_pill(&st.status, sc, theme))
        .child(chip_pill(&st.kind, theme))
        .child(
            text(match st.namespace.as_deref() {
                Some(ns) => format!("{ns}/{}", st.name),
                None => st.name.clone(),
            })
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        );
    if let Some(b) = st.bucket.as_deref() {
        r = r.child(chip_pill(&format!("bucket: {b}"), theme));
    }
    if let Some(rg) = st.region.as_deref() {
        r = r.child(chip_pill(&format!("region: {rg}"), theme));
    }
    r
}

fn render_extension_row(ext: &OpenEverestExtensionRow, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let sc = health_colors(ext.health, theme);
    row()
        .key(format!(
            "oe-ext-{}-{}",
            sanitize_key(&ext.kind),
            sanitize_key(&ext.name)
        ))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(status_pill(&ext.status, sc, theme))
        .child(chip_pill(&ext.kind, theme))
        .child(
            text(match ext.namespace.as_deref() {
                Some(ns) => format!("{ns}/{}", ext.name),
                None => ext.name.clone(),
            })
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        )
        .child(chip_pill(&ext.summary, theme))
}

/// Renders the OpenEverest v2 (with v1 fallback) management view.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let report = ctx
        .gui
        .active_cluster_state()
        .and_then(|cs| cs.open_everest.as_ref());
    let active_tab = ctx.gui.openeverest_sub_tab;

    let mut header_row = row().gap(6.0).flex_wrap().shrink().min_w(0.0).child(
        Button::new(tr(lang, "common.refresh"))
            .control_size(ControlSize::Small)
            .variant(ButtonVariant::Ghost)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectOpenEverest);
            })
            .build(k)
            .key("oe-refresh-btn"),
    );
    if let Some(r) = report {
        let md_copy = format_everest_summary_md(r);
        let md_ai = md_copy.clone();
        header_row = header_row
            .child(
                Button::new("Copy Summary")
                    .control_size(ControlSize::Small)
                    .variant(ButtonVariant::Ghost)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                label: "OpenEverest Summary".to_owned(),
                                text: md_copy.clone(),
                                sensitive: false,
                            },
                        );
                    })
                    .build(k)
                    .key("oe-copy-summary-btn"),
            )
            .child(
                Button::new("Ask AI")
                    .control_size(ControlSize::Small)
                    .variant(ButtonVariant::Submit)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenAiTerminal {
                                agent_id: None,
                                initial_prompt: Some(md_ai.clone()),
                            },
                        );
                    })
                    .build(k)
                    .key("oe-ask-ai-btn"),
            );
    }

    let tabs = [
        (
            OpenEverestSubTab::Dashboard,
            tr(lang, "everest.tab_dashboard"),
        ),
        (
            OpenEverestSubTab::Instances,
            tr(lang, "everest.tab_instances"),
        ),
        (
            OpenEverestSubTab::Providers,
            tr(lang, "everest.tab_providers"),
        ),
        (OpenEverestSubTab::Backups, tr(lang, "everest.tab_backups")),
        (
            OpenEverestSubTab::Extensions,
            tr(lang, "everest.tab_extensions"),
        ),
    ];
    let tab_bar = row()
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .children(tabs.into_iter().map(|(tab, label)| {
            Button::new(label)
                .control_size(ControlSize::Small)
                .variant(if active_tab == tab {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetOpenEverestSubTab(tab));
                })
                .build(k)
        }));

    let subtitle = match report {
        Some(r) if r.is_v2 => {
            "core.openeverest.io/v1alpha1 — Modular DBaaS instances, providers, backups & plugins"
        }
        Some(_) => "everest.percona.com/v1alpha1 (v1 compatibility mode)",
        None => "OpenEverest v2 (*.openeverest.io) with v1 (everest.percona.com) fallback",
    };

    let body = if let Some(r) = report {
        let mut sections: Vec<El> = Vec::new();
        match active_tab {
            OpenEverestSubTab::Dashboard => {
                let kpis = &r.kpis;
                sections.push(
                    row()
                        .w_full()
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .min_w(0.0)
                        .child(kpi_card(
                            "oe-kpi-instances",
                            tr(lang, "everest.tab_instances"),
                            format!("{}/{}", kpis.instances_ready, kpis.instances_total),
                            format!("{} degraded", kpis.instances_degraded),
                            if kpis.instances_degraded > 0 {
                                theme.k8s.failed
                            } else {
                                theme.k8s.running
                            },
                            theme,
                        ))
                        .child(kpi_card(
                            "oe-kpi-providers",
                            tr(lang, "everest.tab_providers"),
                            format!("{}/{}", kpis.providers_ready, kpis.providers_total),
                            if r.is_v2 {
                                "OpenEverest v2".to_owned()
                            } else {
                                "Legacy v1 engines".to_owned()
                            },
                            theme.k8s.neutral,
                            theme,
                        ))
                        .child(kpi_card(
                            "oe-kpi-backups",
                            "Backups / Restores",
                            format!("{}/{}", kpis.backups_succeeded, kpis.backups_total),
                            format!(
                                "{} failed · {} restores",
                                kpis.backups_failed, kpis.restores_total
                            ),
                            if kpis.backups_failed > 0 || kpis.restores_failed > 0 {
                                theme.k8s.failed
                            } else {
                                theme.k8s.running
                            },
                            theme,
                        ))
                        .child(kpi_card(
                            "oe-kpi-ext",
                            "Storages & Plugins",
                            format!(
                                "{} / {}",
                                kpis.backup_storages_total,
                                kpis.extensions_total + kpis.monitoring_bindings_total
                            ),
                            format!("{} monitoring bindings", kpis.monitoring_bindings_total),
                            theme.k8s.neutral,
                            theme,
                        )),
                );
                if !r.instances.is_empty() {
                    sections.push(
                        card_shell(theme)
                            .key("oe-dash-instances")
                            .gap(8.0)
                            .child(
                                text("Database Instances")
                                    .font(theme.ty_section)
                                    .color(k.c.text_base),
                            )
                            .children(
                                r.instances
                                    .iter()
                                    .take(12)
                                    .map(|i| render_instance_row(i, theme, dispatch)),
                            ),
                    );
                }
            }
            OpenEverestSubTab::Instances => {
                if r.instances.is_empty() {
                    sections.push(empty_state(
                        "No OpenEverest Instances",
                        "No Instance (v2) or DatabaseCluster (v1) resources found in this scope.",
                        theme,
                    ));
                } else {
                    sections.extend(
                        r.instances
                            .iter()
                            .map(|i| render_instance_row(i, theme, dispatch)),
                    );
                }
            }
            OpenEverestSubTab::Providers => {
                if r.providers.is_empty() {
                    sections.push(empty_state(
                        "No OpenEverest Providers",
                        "No Provider (v2) or DatabaseEngine (v1) resources found.",
                        theme,
                    ));
                } else {
                    sections.extend(
                        r.providers
                            .iter()
                            .map(|p| render_provider_row(p, theme, dispatch)),
                    );
                }
            }
            OpenEverestSubTab::Backups => {
                if r.backups.is_empty() && r.restores.is_empty() && r.storages.is_empty() {
                    sections.push(empty_state(
                        "No OpenEverest Backups",
                        "No Backup, Restore, or BackupStorage resources found in this scope.",
                        theme,
                    ));
                } else {
                    if !r.backups.is_empty() {
                        sections.push(text("Backups").font(theme.ty_section).color(k.c.text_base));
                        sections.extend(
                            r.backups
                                .iter()
                                .map(|b| render_backup_row(b, theme, dispatch)),
                        );
                    }
                    if !r.restores.is_empty() {
                        sections.push(
                            text(tr(lang, "everest.restores_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        );
                        sections.extend(
                            r.restores
                                .iter()
                                .map(|res| render_restore_row(res, theme, dispatch)),
                        );
                    }
                    if !r.storages.is_empty() {
                        sections.push(
                            text(tr(lang, "everest.storages_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        );
                        sections.extend(r.storages.iter().map(|st| render_storage_row(st, theme)));
                    }
                }
            }
            OpenEverestSubTab::Extensions => {
                if r.extensions.is_empty() {
                    sections.push(empty_state(
                        "No Monitoring or Plugins",
                        "No MonitoringBinding, MonitoringDestination, Plugin, or InstalledExtension resources found.",
                        theme,
                    ));
                } else {
                    sections.extend(r.extensions.iter().map(|e| render_extension_row(e, theme)));
                }
            }
        }
        col().w_full().min_w(0.0).gap(10.0).children(sections)
    } else {
        empty_state(
            tr(lang, "everest.not_installed_title"),
            "Install OpenEverest v2 (*.openeverest.io) or v1 (everest.percona.com), or click Refresh to scan.",
            theme,
        )
    };

    col()
        .key("view-openeverest-root")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(14.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "nav.openeverest"),
            subtitle,
            Some(header_row),
            theme,
        ))
        .child(tab_bar)
        .child(h_divider(k.c.border_muted))
        .child(
            col()
                .key("openeverest-scroll")
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .gap(10.0)
                .child(body)
                .scroll_bar(k),
        )
}

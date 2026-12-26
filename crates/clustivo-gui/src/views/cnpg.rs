//! Auto-detected CloudNativePG (`postgresql.cnpg.io/v1`) view.
//!
//! Displays KPI cards, unhealthy-cluster & failed-backup triage with Copy/Ask AI, and dedicated
//! sub-tabs for Clusters, Backups & ScheduledBackups, Poolers, and Databases & ImageCatalogs.

use clustivo_i18n::tr;
use clustivo_types::{
    CnpgBackupRow, CnpgCatalogRow, CnpgClusterRow, CnpgDashboardReport, CnpgDatabaseRow,
    CnpgPoolerRow, CnpgScheduledBackupRow, HealthLevel, NamespaceScope,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::{ActiveView, CnpgSubTab, GuiAction, InspectorTab};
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

fn format_cnpg_summary_md(report: &CnpgDashboardReport) -> String {
    let mut out = format!(
        "## CloudNativePG Diagnostics (`{}`)\n\n- **API:** `{}`\n- **Clusters:** `{}/{}` ready (`{}` degraded)\n- **Instances:** `{}/{}` ready\n- **Backups:** `{}` completed / `{}` failed / `{}` running\n- **Poolers:** `{}/{}` ready\n- **Databases:** `{}/{}` applied\n",
        report.cluster_id,
        report.api_version.as_deref().unwrap_or("v1"),
        report.kpis.clusters_ready,
        report.kpis.clusters_total,
        report.kpis.clusters_degraded,
        report.kpis.instances_ready,
        report.kpis.instances_desired,
        report.kpis.backups_completed,
        report.kpis.backups_failed,
        report.kpis.backups_running,
        report.kpis.poolers_ready,
        report.kpis.poolers_total,
        report.kpis.databases_applied,
        report.kpis.databases_total,
    );
    let bad_clusters: Vec<_> = report
        .clusters
        .iter()
        .filter(|c| matches!(c.health, HealthLevel::Error | HealthLevel::Warning))
        .collect();
    if !bad_clusters.is_empty() {
        out.push_str("\n### Degraded Clusters\n");
        for c in bad_clusters {
            out.push_str(&format!(
                "- `{}/{}` — {} ({}/{} ready){}\n",
                c.namespace,
                c.name,
                c.phase,
                c.ready_instances,
                c.instances,
                c.message
                    .as_deref()
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default()
            ));
        }
    }
    let bad_backups: Vec<_> = report
        .backups
        .iter()
        .filter(|b| b.health == HealthLevel::Error)
        .collect();
    if !bad_backups.is_empty() {
        out.push_str("\n### Failed Backups\n");
        for b in bad_backups {
            out.push_str(&format!(
                "- `{}/{}` (cluster `{}`) — {}{}\n",
                b.namespace,
                b.name,
                b.cluster_name,
                b.phase,
                b.error
                    .as_deref()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default()
            ));
        }
    }
    clustivo_core::redact_diagnostic_text(&out, true).0
}

fn render_cluster_row<S: GuiHost>(
    row_data: &CnpgClusterRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(row_data.health, theme);
    let key_open = row_data.key.clone();
    let key_yaml = row_data.key.clone();
    let ns_pods = row_data.namespace.clone();
    let name_md = clustivo_core::redact_diagnostic_text(
        &format!(
            "### CNPG Cluster `{}/{}`\n- Phase: `{}`\n- Ready: `{}/{}`\n- Primary: `{}`\n- Image: `{}`\n- Last Backup: `{}`\n{}",
            row_data.namespace,
            row_data.name,
            row_data.phase,
            row_data.ready_instances,
            row_data.instances,
            row_data.current_primary.as_deref().unwrap_or("-"),
            row_data.image.as_deref().unwrap_or("-"),
            row_data.last_successful_backup.as_deref().unwrap_or("-"),
            row_data
                .message
                .as_deref()
                .map(|m| format!("- Message: {m}\n"))
                .unwrap_or_default()
        ),
        true,
    )
    .0;
    let row_key = format!(
        "cnpg-cluster-{}-{}",
        sanitize_key(&row_data.namespace),
        sanitize_key(&row_data.name)
    );

    let mut chips = Vec::new();
    if let Some(primary) = row_data.current_primary.as_deref() {
        chips.push(chip_pill(&format!("Primary: {primary}"), theme));
    }
    if let Some(sz) = row_data.storage_size.as_deref() {
        chips.push(chip_pill(&format!("Storage: {sz}"), theme));
    }
    if let Some(sync) = row_data.sync_topology.as_deref() {
        chips.push(chip_pill(&format!("Topology: {sync}"), theme));
    }
    if let Some(img) = row_data.image.as_deref() {
        chips.push(chip_pill(img, theme));
    }
    if let Some(b) = row_data.last_successful_backup.as_deref() {
        chips.push(status_pill(
            &format!("Last Backup: {b}"),
            theme.k8s.running,
            theme,
        ));
    }
    if let Some(fb) = row_data.last_failed_backup.as_deref() {
        chips.push(status_pill(
            &format!("Failed Backup: {fb}"),
            theme.k8s.failed,
            theme,
        ));
    }

    let mut card = col()
        .key(row_key)
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(6.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(status_pill(&row_data.phase, sc, theme))
                .child(
                    text(format!("{}/{}", row_data.namespace, row_data.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    &format!("{}/{} ready", row_data.ready_instances, row_data.instances),
                    sc,
                    theme,
                ))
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
                                GuiAction::SelectResourceKind(
                                    clustivo_types::ResourceKindRef::pod(),
                                ),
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
                                    label: "CNPG Cluster".to_owned(),
                                    text: name_md.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .min_w(0.0)
                .children(chips),
        );
    if let Some(msg) = row_data.message.as_deref() {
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

fn render_backup_row<S: GuiHost>(
    b: &CnpgBackupRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(b.health, theme);
    let key_open = b.key.clone();
    let mut card = col()
        .key(format!(
            "cnpg-backup-{}-{}",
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
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(status_pill(&b.phase, sc, theme))
                .child(
                    text(format!("{}/{}", b.namespace, b.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("cluster: {}", b.cluster_name), theme))
                .child(chip_pill(&b.method, theme))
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
                ),
        );
    if let Some(err) = b.error.as_deref() {
        card = card.child(
            text(err)
                .font(k.ty.small)
                .color(theme.k8s.failed.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    card
}

fn render_scheduled_backup_row<S: GuiHost>(
    sb: &CnpgScheduledBackupRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(sb.health, theme);
    let key_open = sb.key.clone();
    let label = if sb.suspended { "Suspended" } else { "Active" };
    row()
        .key(format!(
            "cnpg-sched-{}-{}",
            sanitize_key(&sb.namespace),
            sanitize_key(&sb.name)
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
        .child(status_pill(label, sc, theme))
        .child(
            text(format!("{}/{}", sb.namespace, sb.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(&format!("cluster: {}", sb.cluster_name), theme))
        .child(chip_pill(&sb.schedule, theme))
        .child(chip_pill(&sb.method, theme))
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

fn render_pooler_row<S: GuiHost>(
    p: &CnpgPoolerRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(p.health, theme);
    let key_open = p.key.clone();
    let mut r = row()
        .key(format!(
            "cnpg-pooler-{}-{}",
            sanitize_key(&p.namespace),
            sanitize_key(&p.name)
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
        .child(status_pill(&p.status, sc, theme))
        .child(
            text(format!("{}/{}", p.namespace, p.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(&format!("cluster: {}", p.cluster_name), theme))
        .child(chip_pill(&format!("type: {}", p.pooler_type), theme));
    if let Some(mode) = p.pool_mode.as_deref() {
        r = r.child(chip_pill(&format!("mode: {mode}"), theme));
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

fn render_database_row<S: GuiHost>(
    d: &CnpgDatabaseRow,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(d.health, theme);
    let key_open = d.key.clone();
    let label = match d.applied {
        Some(true) => "Applied",
        Some(false) => "Error",
        None => "Pending",
    };
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .child(status_pill(label, sc, theme))
        .child(
            text(format!("{}/{} ({})", d.namespace, d.name, d.db_name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(&format!("cluster: {}", d.cluster_name), theme))
        .child(chip_pill(&format!("owner: {}", d.owner), theme));
    if let Some(rp) = d.reclaim_policy.as_deref() {
        header = header.child(chip_pill(&format!("reclaim: {rp}"), theme));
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
            "cnpg-db-{}-{}",
            sanitize_key(&d.namespace),
            sanitize_key(&d.name)
        ))
        .w_full()
        .min_w(0.0)
        .padding(9.0)
        .gap(5.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, sc.border)
        .child(header);
    if let Some(msg) = d.message.as_deref() {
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

fn render_catalog_row(c: &CnpgCatalogRow, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    row()
        .key(format!(
            "cnpg-cat-{}-{}",
            sanitize_key(&c.kind),
            sanitize_key(&c.name)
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
        .border(1.0, k.c.border_muted)
        .child(chip_pill(&c.kind, theme))
        .child(
            text(match c.namespace.as_deref() {
                Some(ns) => format!("{ns}/{}", c.name),
                None => c.name.clone(),
            })
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        )
        .child(chip_pill(&format!("{} images", c.image_count), theme))
}

/// Renders the CloudNativePG (`postgresql.cnpg.io/v1`) management view.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let report = ctx
        .gui
        .active_cluster_state()
        .and_then(|cs| cs.cnpg.as_ref());
    let active_tab = ctx.gui.cnpg_sub_tab;

    let mut header_row = row().gap(6.0).flex_wrap().shrink().min_w(0.0).child(
        Button::new(tr(lang, "common.refresh"))
            .control_size(ControlSize::Small)
            .variant(ButtonVariant::Ghost)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectCnpg);
            })
            .build(k)
            .key("cnpg-refresh-btn"),
    );
    if let Some(r) = report {
        let md_copy = format_cnpg_summary_md(r);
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
                                label: "CNPG Summary".to_owned(),
                                text: md_copy.clone(),
                                sensitive: false,
                            },
                        );
                    })
                    .build(k)
                    .key("cnpg-copy-summary-btn"),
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
                    .key("cnpg-ask-ai-btn"),
            );
    }

    let tabs = [
        (CnpgSubTab::Dashboard, tr(lang, "cnpg.tab_dashboard")),
        (CnpgSubTab::Clusters, tr(lang, "cnpg.tab_clusters")),
        (CnpgSubTab::Backups, tr(lang, "cnpg.tab_backups")),
        (CnpgSubTab::Poolers, tr(lang, "cnpg.tab_poolers")),
        (CnpgSubTab::Databases, tr(lang, "cnpg.tab_databases")),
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
                    dispatch(s, tx, GuiAction::SetCnpgSubTab(tab));
                })
                .build(k)
        }));

    let body = if let Some(r) = report {
        let mut sections: Vec<El> = Vec::new();
        match active_tab {
            CnpgSubTab::Dashboard => {
                let kpis = &r.kpis;
                sections.push(
                    row()
                        .w_full()
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .min_w(0.0)
                        .child(kpi_card(
                            "cnpg-kpi-clusters",
                            tr(lang, "cnpg.tab_clusters"),
                            format!("{}/{}", kpis.clusters_ready, kpis.clusters_total),
                            format!("{} degraded", kpis.clusters_degraded),
                            if kpis.clusters_degraded > 0 {
                                theme.k8s.failed
                            } else {
                                theme.k8s.running
                            },
                            theme,
                        ))
                        .child(kpi_card(
                            "cnpg-kpi-instances",
                            "Instances",
                            format!("{}/{}", kpis.instances_ready, kpis.instances_desired),
                            "PostgreSQL pods ready".to_owned(),
                            if kpis.instances_ready < kpis.instances_desired {
                                theme.k8s.pending
                            } else {
                                theme.k8s.running
                            },
                            theme,
                        ))
                        .child(kpi_card(
                            "cnpg-kpi-backups",
                            tr(lang, "cnpg.tab_backups"),
                            format!("{}/{}", kpis.backups_completed, kpis.backups_total),
                            format!(
                                "{} failed · {} active schedules",
                                kpis.backups_failed, kpis.scheduled_backups_active
                            ),
                            if kpis.backups_failed > 0 {
                                theme.k8s.failed
                            } else {
                                theme.k8s.running
                            },
                            theme,
                        ))
                        .child(kpi_card(
                            "cnpg-kpi-poolers",
                            tr(lang, "cnpg.tab_poolers"),
                            format!("{}/{}", kpis.poolers_ready, kpis.poolers_total),
                            format!(
                                "{} DBs · {} catalogs",
                                kpis.databases_total, kpis.catalogs_total
                            ),
                            theme.k8s.neutral,
                            theme,
                        )),
                );
                if !r.clusters.is_empty() {
                    sections.push(
                        card_shell(theme)
                            .key("cnpg-dash-clusters")
                            .gap(8.0)
                            .child(
                                text("PostgreSQL Clusters")
                                    .font(theme.ty_section)
                                    .color(k.c.text_base),
                            )
                            .children(
                                r.clusters
                                    .iter()
                                    .take(12)
                                    .map(|c| render_cluster_row(c, theme, dispatch)),
                            ),
                    );
                }
                let failed_backups: Vec<_> = r
                    .backups
                    .iter()
                    .filter(|b| b.health == HealthLevel::Error)
                    .collect();
                if !failed_backups.is_empty() {
                    sections.push(
                        card_shell(theme)
                            .key("cnpg-dash-failed-backups")
                            .gap(8.0)
                            .child(
                                text("Failed Backups")
                                    .font(theme.ty_section)
                                    .color(theme.k8s.failed.fg),
                            )
                            .children(
                                failed_backups
                                    .into_iter()
                                    .take(10)
                                    .map(|b| render_backup_row(b, theme, dispatch)),
                            ),
                    );
                }
            }
            CnpgSubTab::Clusters => {
                if r.clusters.is_empty() {
                    sections.push(empty_state(
                        "No CNPG Clusters",
                        "No postgresql.cnpg.io/v1 Cluster resources found in this scope.",
                        theme,
                    ));
                } else {
                    sections.extend(
                        r.clusters
                            .iter()
                            .map(|c| render_cluster_row(c, theme, dispatch)),
                    );
                }
            }
            CnpgSubTab::Backups => {
                if r.backups.is_empty() && r.scheduled_backups.is_empty() {
                    sections.push(empty_state(
                        "No CNPG Backups",
                        "No Backup or ScheduledBackup resources found in this scope.",
                        theme,
                    ));
                } else {
                    if !r.scheduled_backups.is_empty() {
                        sections.push(
                            text(tr(lang, "cnpg.scheduled_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        );
                        sections.extend(
                            r.scheduled_backups
                                .iter()
                                .map(|sb| render_scheduled_backup_row(sb, theme, dispatch)),
                        );
                    }
                    if !r.backups.is_empty() {
                        sections.push(
                            text(tr(lang, "cnpg.tab_backups"))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        );
                        sections.extend(
                            r.backups
                                .iter()
                                .map(|b| render_backup_row(b, theme, dispatch)),
                        );
                    }
                }
            }
            CnpgSubTab::Poolers => {
                if r.poolers.is_empty() {
                    sections.push(empty_state(
                        "No CNPG Poolers",
                        "No PgBouncer Pooler resources found in this scope.",
                        theme,
                    ));
                } else {
                    sections.extend(
                        r.poolers
                            .iter()
                            .map(|p| render_pooler_row(p, theme, dispatch)),
                    );
                }
            }
            CnpgSubTab::Databases => {
                if r.databases.is_empty() && r.catalogs.is_empty() {
                    sections.push(empty_state(
                        "No CNPG Databases or Catalogs",
                        "No Database, ImageCatalog, or ClusterImageCatalog resources found.",
                        theme,
                    ));
                } else {
                    sections.extend(
                        r.databases
                            .iter()
                            .map(|d| render_database_row(d, theme, dispatch)),
                    );
                    if !r.catalogs.is_empty() {
                        sections.push(
                            text(tr(lang, "cnpg.catalogs_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        );
                        sections.extend(r.catalogs.iter().map(|c| render_catalog_row(c, theme)));
                    }
                }
            }
        }
        col().w_full().min_w(0.0).gap(10.0).children(sections)
    } else {
        empty_state(
            tr(lang, "cnpg.not_installed_title"),
            "Install CloudNativePG (postgresql.cnpg.io/v1) or click Refresh to scan the active cluster.",
            theme,
        )
    };

    col()
        .key("view-cnpg-root")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(14.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "nav.cnpg"),
            "postgresql.cnpg.io/v1 — PostgreSQL HA clusters, backups, poolers & databases",
            Some(header_row),
            theme,
        ))
        .child(tab_bar)
        .child(h_divider(k.c.border_muted))
        .child(
            col()
                .key("cnpg-scroll")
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

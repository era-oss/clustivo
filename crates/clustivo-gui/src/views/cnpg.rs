//! Auto-detected CloudNativePG (`postgresql.cnpg.io/v1`) view.
//!
//! Displays KPI cards, unhealthy-cluster & failed-backup triage with Copy/Ask AI, and dedicated
//! sub-tabs for Clusters, Backups & ScheduledBackups, Poolers, and Databases & ImageCatalogs.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    CnpgBackupRow, CnpgCatalogRow, CnpgClusterRow, CnpgDashboardReport, CnpgDatabaseRow,
    CnpgPoolerRow, CnpgScheduledBackupRow, HealthLevel, Language, NamespaceScope,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::components::status::{StatusGlyph, classify_status_glyph, status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_CNPG;
use crate::state::{ActiveView, CnpgSubTab, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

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

fn health_glyph(health: HealthLevel) -> StatusGlyph {
    match health {
        HealthLevel::Healthy => StatusGlyph::CircleFilled,
        HealthLevel::Error => StatusGlyph::Diamond,
        HealthLevel::Warning | HealthLevel::Pending => StatusGlyph::Triangle,
        HealthLevel::Unknown => StatusGlyph::CircleDashed,
    }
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
    lang: Language,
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
        chips.push(chip_pill(
            &tr_fmt(lang, "cnpg.primary_chip", &[("val", primary)]),
            theme,
        ));
    }
    if let Some(sz) = row_data.storage_size.as_deref() {
        chips.push(chip_pill(
            &tr_fmt(lang, "cnpg.storage_chip", &[("val", sz)]),
            theme,
        ));
    }
    if let Some(sync) = row_data.sync_topology.as_deref() {
        chips.push(chip_pill(
            &tr_fmt(lang, "cnpg.topology_chip", &[("val", sync)]),
            theme,
        ));
    }
    if let Some(img) = row_data.image.as_deref() {
        chips.push(chip_pill(img, theme));
    }
    if let Some(b) = row_data.last_successful_backup.as_deref() {
        chips.push(status_pill(
            &tr_fmt(lang, "cnpg.last_backup_chip", &[("val", b)]),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ));
    }
    if let Some(fb) = row_data.last_failed_backup.as_deref() {
        chips.push(status_pill(
            &tr_fmt(lang, "cnpg.failed_backup_chip", &[("val", fb)]),
            StatusGlyph::Diamond,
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
                .child(status_pill(
                    &row_data.phase,
                    classify_status_glyph(&row_data.phase, row_data.health),
                    sc,
                    theme,
                ))
                .child(
                    text(format!("{}/{}", row_data.namespace, row_data.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    &tr_fmt(
                        lang,
                        "federation.ready_ratio",
                        &[
                            ("ready", &row_data.ready_instances.to_string()),
                            ("desired", &row_data.instances.to_string()),
                        ],
                    ),
                    health_glyph(row_data.health),
                    sc,
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "table.inspect"))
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
                    Button::new(tr(lang, "action.copy"))
                        .control_size(ControlSize::Small)
                        .variant(ButtonVariant::Ghost)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: tr(lang, "cnpg.cluster_copy_label").to_owned(),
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
    lang: Language,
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
                .child(status_pill(&b.phase, health_glyph(b.health), sc, theme))
                .child(
                    text(format!("{}/{}", b.namespace, b.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &tr_fmt(lang, "cnpg.cluster_chip", &[("name", &b.cluster_name)]),
                    theme,
                ))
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
    lang: Language,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(sb.health, theme);
    let key_open = sb.key.clone();
    let label = if sb.suspended {
        tr(lang, "kueue.state_suspended")
    } else {
        tr(lang, "pf.state_active")
    };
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
        .child(status_pill(label, health_glyph(sb.health), sc, theme))
        .child(
            text(format!("{}/{}", sb.namespace, sb.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &tr_fmt(lang, "cnpg.cluster_chip", &[("name", &sb.cluster_name)]),
            theme,
        ))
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
    lang: Language,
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
        .child(status_pill(&p.status, health_glyph(p.health), sc, theme))
        .child(
            text(format!("{}/{}", p.namespace, p.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &tr_fmt(lang, "cnpg.cluster_chip", &[("name", &p.cluster_name)]),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(lang, "cnpg.type_chip", &[("val", &p.pooler_type)]),
            theme,
        ));
    if let Some(mode) = p.pool_mode.as_deref() {
        r = r.child(chip_pill(
            &tr_fmt(lang, "cnpg.mode_chip", &[("val", mode)]),
            theme,
        ));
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
    lang: Language,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sc = health_colors(d.health, theme);
    let key_open = d.key.clone();
    let label = match d.applied {
        Some(true) => tr(lang, "cnpg.applied"),
        Some(false) => tr(lang, "pf.state_error"),
        None => tr(lang, "alerts.pending"),
    };
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .child(status_pill(label, health_glyph(d.health), sc, theme))
        .child(
            text(format!("{}/{} ({})", d.namespace, d.name, d.db_name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &tr_fmt(lang, "cnpg.cluster_chip", &[("name", &d.cluster_name)]),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(lang, "cnpg.owner_chip", &[("val", &d.owner)]),
            theme,
        ));
    if let Some(rp) = d.reclaim_policy.as_deref() {
        header = header.child(chip_pill(
            &tr_fmt(lang, "cnpg.reclaim_chip", &[("val", rp)]),
            theme,
        ));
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

fn render_catalog_row(c: &CnpgCatalogRow, lang: Language, theme: &ClustivoTheme) -> El {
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
        .child(chip_pill(
            &tr_fmt(
                lang,
                "cnpg.images_count",
                &[("count", &c.image_count.to_string())],
            ),
            theme,
        ))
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
        Button::new(tr(lang, "shell.refresh"))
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
                Button::new(tr(lang, "cnpg.copy_summary"))
                    .control_size(ControlSize::Small)
                    .variant(ButtonVariant::Ghost)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                label: tr(lang, "cnpg.summary_copy_label").to_owned(),
                                text: md_copy.clone(),
                                sensitive: false,
                            },
                        );
                    })
                    .build(k)
                    .key("cnpg-copy-summary-btn"),
            )
            .child(
                Button::new(tr(lang, "inspector.ask_ai"))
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
                let clusters_val = format!("{}/{}", kpis.clusters_ready, kpis.clusters_total);
                let inst_val = format!("{}/{}", kpis.instances_ready, kpis.instances_desired);
                let bkp_val = format!("{}/{}", kpis.backups_completed, kpis.backups_total);
                let pooler_val = format!("{}/{}", kpis.poolers_ready, kpis.poolers_total);
                let items = [
                    KpiItem {
                        key: "cnpg-kpi-clusters",
                        label: tr(lang, "cnpg.tab_clusters"),
                        value: &clusters_val,
                        value_color: Some(if kpis.clusters_degraded > 0 {
                            theme.k8s.failed.fg
                        } else {
                            theme.k8s.running.fg
                        }),
                        active: false,
                    },
                    KpiItem {
                        key: "cnpg-kpi-instances",
                        label: tr(lang, "cnpg.kpi_instances"),
                        value: &inst_val,
                        value_color: Some(if kpis.instances_ready < kpis.instances_desired {
                            theme.k8s.pending.fg
                        } else {
                            theme.k8s.running.fg
                        }),
                        active: false,
                    },
                    KpiItem {
                        key: "cnpg-kpi-backups",
                        label: tr(lang, "cnpg.tab_backups"),
                        value: &bkp_val,
                        value_color: Some(if kpis.backups_failed > 0 {
                            theme.k8s.failed.fg
                        } else {
                            theme.k8s.running.fg
                        }),
                        active: false,
                    },
                    KpiItem {
                        key: "cnpg-kpi-poolers",
                        label: tr(lang, "cnpg.tab_poolers"),
                        value: &pooler_val,
                        value_color: None,
                        active: false,
                    },
                ];
                sections.push(kpi_strip(&items, theme));
                if !r.clusters.is_empty() {
                    sections.push(
                        card_shell(theme)
                            .key("cnpg-dash-clusters")
                            .gap(8.0)
                            .child(
                                text(tr(lang, "cnpg.dash_clusters"))
                                    .font(theme.ty_section)
                                    .color(k.c.text_base),
                            )
                            .children(
                                r.clusters
                                    .iter()
                                    .take(12)
                                    .map(|c| render_cluster_row(c, lang, theme, dispatch)),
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
                                text(tr(lang, "cnpg.dash_failed_backups"))
                                    .font(theme.ty_section)
                                    .color(theme.k8s.failed.fg),
                            )
                            .children(
                                failed_backups
                                    .into_iter()
                                    .take(10)
                                    .map(|b| render_backup_row(b, lang, theme, dispatch)),
                            ),
                    );
                }
            }
            CnpgSubTab::Clusters => {
                if r.clusters.is_empty() {
                    sections.push(empty_state_with_action(
                        Some(&ICON_CNPG),
                        tr(lang, "cnpg.no_clusters_title"),
                        tr(lang, "cnpg.no_clusters_body"),
                        Some(tr(lang, "shell.refresh")),
                        theme,
                        Some(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::InspectCnpg);
                        }),
                    ));
                } else {
                    sections.extend(
                        r.clusters
                            .iter()
                            .map(|c| render_cluster_row(c, lang, theme, dispatch)),
                    );
                }
            }
            CnpgSubTab::Backups => {
                if r.backups.is_empty() && r.scheduled_backups.is_empty() {
                    sections.push(empty_state_with_action(
                        Some(&ICON_CNPG),
                        tr(lang, "cnpg.no_backups_title"),
                        tr(lang, "cnpg.no_backups_body"),
                        Some(tr(lang, "shell.refresh")),
                        theme,
                        Some(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::InspectCnpg);
                        }),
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
                                .map(|sb| render_scheduled_backup_row(sb, lang, theme, dispatch)),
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
                                .map(|b| render_backup_row(b, lang, theme, dispatch)),
                        );
                    }
                }
            }
            CnpgSubTab::Poolers => {
                if r.poolers.is_empty() {
                    sections.push(empty_state_with_action(
                        Some(&ICON_CNPG),
                        tr(lang, "cnpg.no_poolers_title"),
                        tr(lang, "cnpg.no_poolers_body"),
                        Some(tr(lang, "shell.refresh")),
                        theme,
                        Some(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::InspectCnpg);
                        }),
                    ));
                } else {
                    sections.extend(
                        r.poolers
                            .iter()
                            .map(|p| render_pooler_row(p, lang, theme, dispatch)),
                    );
                }
            }
            CnpgSubTab::Databases => {
                if r.databases.is_empty() && r.catalogs.is_empty() {
                    sections.push(empty_state_with_action(
                        Some(&ICON_CNPG),
                        tr(lang, "cnpg.no_databases_title"),
                        tr(lang, "cnpg.no_databases_body"),
                        Some(tr(lang, "shell.refresh")),
                        theme,
                        Some(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::InspectCnpg);
                        }),
                    ));
                } else {
                    sections.extend(
                        r.databases
                            .iter()
                            .map(|d| render_database_row(d, lang, theme, dispatch)),
                    );
                    if !r.catalogs.is_empty() {
                        sections.push(
                            text(tr(lang, "cnpg.catalogs_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        );
                        sections.extend(
                            r.catalogs
                                .iter()
                                .map(|c| render_catalog_row(c, lang, theme)),
                        );
                    }
                }
            }
        }
        col().w_full().min_w(0.0).gap(10.0).children(sections)
    } else {
        empty_state_with_action(
            Some(&ICON_CNPG),
            tr(lang, "cnpg.not_installed_title"),
            tr(lang, "cnpg.not_installed_body"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectCnpg);
            }),
        )
    };

    col()
        .key("view-cnpg-root")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::MD)
        .child(workbench_header(
            tr(lang, "nav.cnpg"),
            tr(lang, "cnpg.subtitle"),
            Some(&ICON_CNPG),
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

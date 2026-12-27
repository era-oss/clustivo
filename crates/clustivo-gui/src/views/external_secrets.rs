//! Auto-detected External Secrets Operator (ESO) view.
//!
//! Displays KPIs, sync-error & unhealthy-store triage, ExternalSecrets (with `Force Refresh` and
//! redacted `Target Secret` jump via `GuiAction::OpenTargetSecret`), unified SecretStores /
//! ClusterSecretStores, ClusterExternalSecrets, PushSecrets, and redacted Generators.

use std::collections::BTreeMap;

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    EsoClusterExternalSecretRow, EsoDashboardReport, EsoExternalSecretRow, EsoGeneratorSummary,
    EsoPushSecretRow, EsoStoreSummary, HealthLevel,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::components::status::{StatusGlyph, classify_status_glyph, status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_EXTERNAL_SECRETS;
use crate::state::{ActiveView, ConfirmActionKind, ExternalSecretsSubTab, GuiAction, InspectorTab};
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

fn eso_colors(status: &str, health: HealthLevel, theme: &ClustivoTheme) -> StateColors {
    let lower = status.to_ascii_lowercase();
    if lower.contains("invalid")
        || lower.contains("error")
        || lower.contains("fail")
        || lower.contains("missing")
        || health == HealthLevel::Error
    {
        theme.k8s.failed
    } else if lower.contains("valid")
        || lower.contains("sync")
        || lower.contains("ready")
        || lower.contains("true")
        || health == HealthLevel::Healthy
    {
        theme.k8s.running
    } else if lower.contains("pend")
        || lower.contains("progress")
        || lower.contains("warn")
        || health == HealthLevel::Pending
        || health == HealthLevel::Warning
    {
        theme.k8s.pending
    } else {
        theme.k8s.neutral
    }
}

fn eso_glyph(status: &str, health: HealthLevel) -> StatusGlyph {
    let lower = status.to_ascii_lowercase();
    if lower.contains("invalid")
        || lower.contains("error")
        || lower.contains("fail")
        || lower.contains("missing")
        || health == HealthLevel::Error
    {
        StatusGlyph::Diamond
    } else if lower.contains("valid")
        || lower.contains("sync")
        || lower.contains("ready")
        || lower.contains("true")
        || health == HealthLevel::Healthy
    {
        StatusGlyph::CircleFilled
    } else if lower.contains("pend")
        || lower.contains("progress")
        || lower.contains("warn")
        || health == HealthLevel::Pending
        || health == HealthLevel::Warning
    {
        StatusGlyph::Triangle
    } else {
        classify_status_glyph(status, health)
    }
}

fn render_not_installed<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let open_overview = Button::new(tr(lang, "module.open_overview"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
        })
        .build(k)
        .key("eso-open-overview-btn");

    col()
        .key("view-external-secrets")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr(lang, "eso.tab_external_secrets"),
            "ESO",
            Some(&ICON_EXTERNAL_SECRETS),
            None,
            theme,
        ))
        .child(
            card_shell(theme)
                .key("eso-not-installed-card")
                .gap(10.0)
                .child(
                    text(tr(lang, "eso.not_installed_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "eso.not_installed_body"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .flex_wrap()
                        .shrink()
                        .gap(8.0)
                        .child(open_overview),
                ),
        )
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let report_opt = gui
        .active_cluster_state()
        .and_then(|cs| cs.external_secrets.as_ref());

    if !gui.detected_modules().external_secrets && report_opt.is_none() {
        return render_not_installed(ctx);
    }

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectExternalSecrets);
        })
        .build(k)
        .key("eso-refresh-btn");

    let mut root = col()
        .key("view-external-secrets")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr(lang, "eso.tab_external_secrets"),
            "External Secrets Operator",
            Some(&ICON_EXTERNAL_SECRETS),
            Some(refresh_btn),
            theme,
        ));

    let Some(report) = report_opt else {
        return root.child(empty_state_with_action(
            Some(&ICON_EXTERNAL_SECRETS),
            tr(lang, "eso.tab_external_secrets"),
            tr(lang, "eso.empty_snapshot"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectExternalSecrets);
            }),
        ));
    };

    // Redaction banner + API version chip
    let mut banner_chips = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            tr(lang, "eso.redacted"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
            theme,
        ));
    if let Some(ver) = report
        .eso_api_version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        banner_chips = banner_chips.child(chip_pill(
            &tr_fmt(lang, "eso.api_chip", &[("ver", ver)]),
            theme,
        ));
    }
    root = root.child(
        card_shell(theme)
            .key("eso-redaction-banner")
            .gap(4.0)
            .child(banner_chips)
            .child(
                text(tr(lang, "eso.redaction_note"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
    );

    let active_tab = gui.external_secrets_sub_tab;
    let tab_bar = row()
        .key("eso-subtab-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(tab_button(
            "eso-tab-dashboard",
            tr(lang, "eso.tab_dashboard"),
            None,
            active_tab == ExternalSecretsSubTab::Dashboard,
            ExternalSecretsSubTab::Dashboard,
            ctx,
        ))
        .child(tab_button(
            "eso-tab-external-secrets",
            tr(lang, "eso.tab_external_secrets"),
            Some(report.kpis.external_secrets_total),
            active_tab == ExternalSecretsSubTab::ExternalSecrets,
            ExternalSecretsSubTab::ExternalSecrets,
            ctx,
        ))
        .child(tab_button(
            "eso-tab-secret-stores",
            tr(lang, "eso.tab_secret_stores"),
            Some(report.kpis.stores_total),
            active_tab == ExternalSecretsSubTab::SecretStores,
            ExternalSecretsSubTab::SecretStores,
            ctx,
        ))
        .child(tab_button(
            "eso-tab-cluster-external-secrets",
            tr(lang, "eso.tab_cluster_external_secrets"),
            Some(report.kpis.cluster_external_secrets_total),
            active_tab == ExternalSecretsSubTab::ClusterExternalSecrets,
            ExternalSecretsSubTab::ClusterExternalSecrets,
            ctx,
        ))
        .child(tab_button(
            "eso-tab-push-secrets",
            tr(lang, "eso.tab_push_secrets"),
            Some(report.kpis.push_secrets_total),
            active_tab == ExternalSecretsSubTab::PushSecrets,
            ExternalSecretsSubTab::PushSecrets,
            ctx,
        ))
        .child(tab_button(
            "eso-tab-generators",
            tr(lang, "eso.tab_generators"),
            Some(report.kpis.generators_total),
            active_tab == ExternalSecretsSubTab::Generators,
            ExternalSecretsSubTab::Generators,
            ctx,
        ));

    root = root.child(tab_bar);

    let read_only = gui.is_read_only(gui.active_cluster.as_ref());
    let body = match active_tab {
        ExternalSecretsSubTab::Dashboard => render_dashboard(report, read_only, ctx),
        ExternalSecretsSubTab::ExternalSecrets => render_external_secrets(report, read_only, ctx),
        ExternalSecretsSubTab::SecretStores => render_stores(report, ctx),
        ExternalSecretsSubTab::ClusterExternalSecrets => {
            render_cluster_external_secrets(report, ctx)
        }
        ExternalSecretsSubTab::PushSecrets => render_push_secrets(report, ctx),
        ExternalSecretsSubTab::Generators => render_generators(report, ctx),
    };

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(k),
    )
}

fn tab_button<S: GuiHost>(
    key: &str,
    label: &str,
    count: Option<usize>,
    active: bool,
    tab: ExternalSecretsSubTab,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let dispatch = ctx.dispatch;
    let text_label = match count {
        Some(n) => format!("{label} ({n})"),
        None => label.to_owned(),
    };
    Button::new(text_label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetExternalSecretsSubTab(tab));
        })
        .build(&ctx.theme.kit)
        .key(key.to_owned())
}

fn render_dashboard<S: GuiHost>(
    report: &EsoDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let kpis = &report.kpis;

    let es_accent = if kpis.external_secrets_error > 0 {
        theme.k8s.failed
    } else if kpis.external_secrets_pending > 0 {
        theme.k8s.pending
    } else if kpis.external_secrets_total > 0 {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    };
    let store_accent = if kpis.stores_invalid > 0 {
        theme.k8s.failed
    } else if kpis.stores_total > 0 {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    };
    let ces_accent = if kpis.cluster_external_secrets_error > 0 {
        theme.k8s.failed
    } else if kpis.cluster_external_secrets_total > 0 {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    };
    let ps_accent = if kpis.push_secrets_error > 0 {
        theme.k8s.failed
    } else if kpis.push_secrets_total > 0 {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    };

    let es_val = kpis.external_secrets_total.to_string();
    let store_val = kpis.stores_total.to_string();
    let ces_val = kpis.cluster_external_secrets_total.to_string();
    let ps_val = kpis.push_secrets_total.to_string();
    let gen_val = kpis.generators_total.to_string();
    let kpi_items = [
        KpiItem {
            key: "eso-kpi-external-secrets",
            label: tr(lang, "eso.kpi_external_secrets"),
            value: &es_val,
            value_color: Some(es_accent.fg),
            active: kpis.external_secrets_error > 0,
        },
        KpiItem {
            key: "eso-kpi-secret-stores",
            label: tr(lang, "eso.kpi_secret_stores"),
            value: &store_val,
            value_color: Some(store_accent.fg),
            active: kpis.stores_invalid > 0,
        },
        KpiItem {
            key: "eso-kpi-cluster-external-secrets",
            label: tr(lang, "eso.kpi_cluster_es"),
            value: &ces_val,
            value_color: Some(ces_accent.fg),
            active: kpis.cluster_external_secrets_error > 0,
        },
        KpiItem {
            key: "eso-kpi-push-secrets",
            label: tr(lang, "eso.kpi_push_secrets"),
            value: &ps_val,
            value_color: Some(ps_accent.fg),
            active: kpis.push_secrets_error > 0,
        },
        KpiItem {
            key: "eso-kpi-generators",
            label: tr(lang, "eso.kpi_generators"),
            value: &gen_val,
            value_color: None,
            active: false,
        },
    ];
    let strip = kpi_strip(&kpi_items, theme).key("eso-kpi-strip");

    // Sync Errors & Unhealthy Stores triage table
    let failing_es: Vec<&EsoExternalSecretRow> = report
        .external_secrets
        .iter()
        .filter(|es| {
            let s = es.status.to_ascii_lowercase();
            es.health == HealthLevel::Error || s.contains("error") || s.contains("fail")
        })
        .collect();
    let unhealthy_stores: Vec<&EsoStoreSummary> = report
        .stores
        .iter()
        .filter(|st| {
            let s = st.connectivity_status.to_ascii_lowercase();
            st.health == HealthLevel::Error || s.contains("invalid") || s.contains("error")
        })
        .collect();

    let mut triage_card = card_shell(theme).key("eso-triage-card").gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "eso.triage_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(
                &(failing_es.len() + unhealthy_stores.len()).to_string(),
                theme,
            )),
    );

    if failing_es.is_empty() && unhealthy_stores.is_empty() {
        triage_card = triage_card.child(
            text(tr(lang, "eso.triage_all_healthy"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, es) in failing_es.iter().enumerate() {
            if idx > 0 {
                triage_card = triage_card.child(h_divider(k.c.border_weak));
            }
            triage_card =
                triage_card.child(render_es_row("eso-triage-es", idx, es, read_only, ctx));
        }
        for (idx, store) in unhealthy_stores.iter().enumerate() {
            if idx > 0 || !failing_es.is_empty() {
                triage_card = triage_card.child(h_divider(k.c.border_weak));
            }
            triage_card = triage_card.child(render_store_row("eso-triage-store", idx, store, ctx));
        }
    }

    col()
        .key("eso-dashboard-body")
        .w_full()
        .min_w(0.0)
        .gap(spacing::LG)
        .child(strip)
        .child(triage_card)
}

fn render_external_secrets<S: GuiHost>(
    report: &EsoDashboardReport,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.external_secrets.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_EXTERNAL_SECRETS),
            tr(ctx.lang, "eso.no_es_title"),
            tr(ctx.lang, "eso.no_es_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectExternalSecrets);
            }),
        );
    }

    let mut card = card_shell(theme)
        .key("eso-external-secrets-table")
        .gap(8.0)
        .child(
            text(tr(ctx.lang, "eso.tab_external_secrets"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    for (idx, es) in report.external_secrets.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_es_row("eso-es", idx, es, read_only, ctx));
    }
    card
}

fn render_es_row<S: GuiHost>(
    prefix: &str,
    idx: usize,
    es: &EsoExternalSecretRow,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let row_key = format!(
        "{prefix}-{idx}-{}-{}",
        sanitize_key(&es.namespace),
        sanitize_key(&es.name)
    );

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}/{}", es.namespace, es.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &es.status,
            eso_glyph(&es.status, es.health),
            eso_colors(&es.status, es.health, theme),
            theme,
        ))
        .child(chip_pill(
            &format!("{}/{}", es.store_kind, es.store_name),
            theme,
        ));

    if let Some(interval) = es
        .refresh_interval
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        header = header.child(chip_pill(
            &tr_fmt(lang, "eso.interval_chip", &[("val", interval)]),
            theme,
        ));
    }
    if let Some(reason) = es
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        header = header.child(chip_pill(reason, theme));
    }
    if let Some(sync_time) = es
        .last_sync_time
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        header = header.child(chip_pill(
            &tr_fmt(lang, "eso.synced_chip", &[("val", sync_time)]),
            theme,
        ));
    }

    let mut meta = col().w_full().min_w(0.0).gap(4.0).child(header);
    if let Some(msg) = es
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        meta = meta.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    let key_refresh = es.key.clone();
    let key_inspect = es.key.clone();
    let target_cluster = es.key.cluster_id.clone();
    let target_ns = es.namespace.clone();
    let target_name = es.target_secret_name.clone();

    let mut actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "eso.action_force_refresh"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(read_only)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::ExternalSecretForceRefresh {
                            key: key_refresh.clone(),
                        }),
                    );
                })
                .build(k)
                .key(format!("{row_key}-force-refresh")),
        );

    if !target_name.trim().is_empty() {
        actions = actions.child(
            Button::new(format!(
                "{}: {target_name}",
                tr(lang, "eso.action_open_target_secret")
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenTargetSecret {
                        cluster_id: target_cluster.clone(),
                        namespace: target_ns.clone(),
                        name: target_name.clone(),
                    },
                );
            })
            .build(k)
            .key(format!("{row_key}-target-secret")),
        );
    }

    actions = actions.child(
        Button::new(tr(lang, "table.inspect"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: key_inspect.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            })
            .build(k)
            .key(format!("{row_key}-inspect")),
    );

    col()
        .key(row_key)
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(6.0)
        .child(meta)
        .child(actions)
}

fn render_stores<S: GuiHost>(report: &EsoDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.stores.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_EXTERNAL_SECRETS),
            tr(ctx.lang, "eso.no_stores_title"),
            tr(ctx.lang, "eso.no_stores_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectExternalSecrets);
            }),
        );
    }

    let mut card = card_shell(theme).key("eso-stores-table").gap(8.0).child(
        text(tr(ctx.lang, "eso.tab_secret_stores"))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );

    for (idx, store) in report.stores.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_store_row("eso-store", idx, store, ctx));
    }
    card
}

fn render_store_row<S: GuiHost>(
    prefix: &str,
    idx: usize,
    store: &EsoStoreSummary,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = store.key.clone();
    let row_key = format!("{prefix}-{idx}-{}", sanitize_key(&store.name));
    let scope_label = if store.is_cluster_scope {
        tr(ctx.lang, "eso.scope_cluster")
    } else {
        tr(ctx.lang, "runtime_sec.namespaced")
    };
    let display_name = match &store.namespace {
        Some(ns) if !store.is_cluster_scope && !ns.is_empty() => format!("{ns}/{}", store.name),
        _ => store.name.clone(),
    };

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            scope_label,
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
            theme,
        ))
        .child(
            text(display_name)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(&store.provider, theme));

    if let Some(auth) = store
        .auth_method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        header = header.child(chip_pill(
            &tr_fmt(ctx.lang, "eso.auth_chip", &[("val", auth)]),
            theme,
        ));
    }

    header = header
        .child(status_pill(
            &store.connectivity_status,
            eso_glyph(&store.connectivity_status, store.health),
            eso_colors(&store.connectivity_status, store.health, theme),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "eso.consumers_count",
                &[("count", &store.consumer_count.to_string())],
            ),
            theme,
        ))
        .child(spacer())
        .child(
            Button::new(tr(ctx.lang, "table.inspect"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("{row_key}-inspect")),
        );

    let mut item = col()
        .key(row_key)
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(4.0)
        .child(header);
    if let Some(msg) = store
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        item = item.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    item
}

fn render_cluster_external_secrets<S: GuiHost>(
    report: &EsoDashboardReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.cluster_external_secrets.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_EXTERNAL_SECRETS),
            tr(ctx.lang, "eso.no_ces_title"),
            tr(ctx.lang, "eso.no_ces_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectExternalSecrets);
            }),
        );
    }

    let mut card = card_shell(theme).key("eso-ces-table").gap(8.0).child(
        text(tr(ctx.lang, "eso.tab_cluster_external_secrets"))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
    );

    for (idx, ces) in report.cluster_external_secrets.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_ces_row(idx, ces, ctx));
    }
    card
}

fn render_ces_row<S: GuiHost>(
    idx: usize,
    ces: &EsoClusterExternalSecretRow,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = ces.key.clone();
    let row_key = format!("eso-ces-{idx}-{}", sanitize_key(&ces.name));

    let failed_pill = status_pill(
        &tr_fmt(
            ctx.lang,
            "eso.failed_ns_count",
            &[("count", &ces.failed_namespaces.to_string())],
        ),
        if ces.failed_namespaces > 0 {
            StatusGlyph::Diamond
        } else {
            StatusGlyph::CircleFilled
        },
        if ces.failed_namespaces > 0 {
            theme.k8s.failed
        } else {
            theme.k8s.neutral
        },
        theme,
    );

    let mut item = col()
        .key(row_key.clone())
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(4.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(ces.name.clone())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    &ces.status,
                    eso_glyph(&ces.status, ces.health),
                    eso_colors(&ces.status, ces.health, theme),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        ctx.lang,
                        "eso.target_es_chip",
                        &[("name", &ces.external_secret_name)],
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        ctx.lang,
                        "eso.provisioned_ns_count",
                        &[("count", &ces.provisioned_namespaces.to_string())],
                    ),
                    theme,
                ))
                .child(failed_pill)
                .child(spacer())
                .child(
                    Button::new(tr(ctx.lang, "table.inspect"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{row_key}-inspect")),
                ),
        );
    if let Some(msg) = ces
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        item = item.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    item
}

fn render_push_secrets<S: GuiHost>(report: &EsoDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.push_secrets.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_EXTERNAL_SECRETS),
            tr(ctx.lang, "eso.no_ps_title"),
            tr(ctx.lang, "eso.no_ps_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectExternalSecrets);
            }),
        );
    }

    let mut card = card_shell(theme)
        .key("eso-push-secrets-table")
        .gap(8.0)
        .child(
            text(tr(ctx.lang, "eso.tab_push_secrets"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    for (idx, ps) in report.push_secrets.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_push_secret_row(idx, ps, ctx));
    }
    card
}

fn render_push_secret_row<S: GuiHost>(
    idx: usize,
    ps: &EsoPushSecretRow,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = ps.key.clone();
    let row_key = format!(
        "eso-ps-{idx}-{}-{}",
        sanitize_key(&ps.namespace),
        sanitize_key(&ps.name)
    );

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}/{}", ps.namespace, ps.name))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &ps.status,
            eso_glyph(&ps.status, ps.health),
            eso_colors(&ps.status, ps.health, theme),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "eso.source_chip",
                &[("name", &ps.secret_source_name)],
            ),
            theme,
        ));
    for st in &ps.store_names {
        header = header.child(chip_pill(
            &tr_fmt(ctx.lang, "eso.store_chip", &[("name", st)]),
            theme,
        ));
    }
    header = header.child(spacer()).child(
        Button::new(tr(ctx.lang, "table.inspect"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            })
            .build(k)
            .key(format!("{row_key}-inspect")),
    );

    let mut item = col()
        .key(row_key)
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(4.0)
        .child(header);
    if let Some(msg) = ps
        .message
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        item = item.child(
            text(msg)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    item
}

fn render_generators<S: GuiHost>(report: &EsoDashboardReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.generators.is_empty() {
        let dispatch = ctx.dispatch;
        return empty_state_with_action(
            Some(&ICON_EXTERNAL_SECRETS),
            tr(ctx.lang, "eso.no_gen_title"),
            tr(ctx.lang, "eso.no_gen_body"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectExternalSecrets);
            }),
        );
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for generator in &report.generators {
        *counts.entry(generator.kind.as_str()).or_insert(0) += 1;
    }
    let mut kinds_bar = row()
        .key("eso-generator-kinds-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for (kind, count) in counts {
        kinds_bar = kinds_bar.child(chip_pill(&format!("{kind} · {count}"), theme));
    }

    let mut card = card_shell(theme)
        .key("eso-generators-table")
        .gap(8.0)
        .child(
            text(tr(ctx.lang, "eso.tab_generators"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(kinds_bar);

    for (idx, generator) in report.generators.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_generator_row(idx, generator, ctx));
    }
    card
}

fn render_generator_row<S: GuiHost>(
    idx: usize,
    generator: &EsoGeneratorSummary,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = generator.key.clone();
    let row_key = format!(
        "eso-gen-{idx}-{}-{}",
        sanitize_key(&generator.namespace),
        sanitize_key(&generator.name)
    );

    col()
        .key(row_key.clone())
        .w_full()
        .min_w(0.0)
        .py(4.0)
        .gap(4.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&generator.kind, theme))
                .child(chip_pill(&generator.api_version, theme))
                .child(
                    text(format!("{}/{}", generator.namespace, generator.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    match generator.health {
                        HealthLevel::Healthy => tr(ctx.lang, "col.ready"),
                        HealthLevel::Warning => tr(ctx.lang, "overview.ev_reason_warning"),
                        HealthLevel::Pending => tr(ctx.lang, "alerts.pending"),
                        HealthLevel::Error => tr(ctx.lang, "pf.state_error"),
                        HealthLevel::Unknown => tr(ctx.lang, "inspector.conditions.state_unknown"),
                    },
                    eso_glyph("", generator.health),
                    eso_colors("", generator.health, theme),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(ctx.lang, "table.inspect"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("{row_key}-inspect")),
                ),
        )
        .child(
            text(generator.summary.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

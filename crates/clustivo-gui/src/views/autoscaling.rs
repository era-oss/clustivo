//! Free, local-first Auto Scaling Dashboard (`:autoscaling`).
//!
//! Surfaces KEDA (`ScaledObject`/`ScaledJob`), HPA, Karpenter (`NodePool`/`NodeClaim`),
//! VPA, Cluster Autoscaler, and Pending Pods without any in-cluster agent.
//! All KEDA Pause/Resume mutations route through `GuiAction::RequestMutation` (`SafetyGuard`).

use clustivo_i18n::{format_age, tr, tr_fmt};
use clustivo_types::{
    AutoScalingOperatorState, AutoScalingOperatorStatus, AutoScalingOverallStatus,
    AutoScalingReport, ClusterConnectionState, HealthLevel, Language, NodePoolScalingRow,
    NodePoolStatus, ScalingActivityEvent, ScalingAttentionCategory, ScalingAttentionItem,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar, StateColors};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{
    KpiItem, empty_state_with_action, kpi_strip as ds_kpi_strip, workbench_header,
};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_CAPACITY;
use crate::state::{AutoScalingAttentionFilter, ConfirmActionKind, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, chrome};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn overall_status_meta(
    lang: Language,
    status: AutoScalingOverallStatus,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match status {
        AutoScalingOverallStatus::Healthy => (
            tr(lang, "autoscaling.status_healthy"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        AutoScalingOverallStatus::Degraded => (
            tr(lang, "autoscaling.status_degraded"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        AutoScalingOverallStatus::Blocked => (
            tr(lang, "autoscaling.status_blocked"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
    }
}

fn operator_state_meta(
    lang: Language,
    state: AutoScalingOperatorState,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match state {
        AutoScalingOperatorState::Running => (
            tr(lang, "autoscaling.op_running"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        AutoScalingOperatorState::Degraded => (
            tr(lang, "autoscaling.op_degraded"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        AutoScalingOperatorState::CrdsOnly => (
            tr(lang, "autoscaling.op_crds_only"),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
        ),
        AutoScalingOperatorState::NotInstalled => (
            tr(lang, "autoscaling.op_not_installed"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
        ),
    }
}

fn node_pool_status_meta(
    lang: Language,
    status: NodePoolStatus,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match status {
        NodePoolStatus::Ready => (
            tr(lang, "col.ready"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        NodePoolStatus::AtLimit => (
            tr(lang, "common.at_limit"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        NodePoolStatus::Drifted => (
            tr(lang, "drift.drifted"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        NodePoolStatus::Degraded => (
            tr(lang, "autoscaling.status_degraded"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
    }
}

fn attention_meta(
    lang: Language,
    category: ScalingAttentionCategory,
    severity: HealthLevel,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match category {
        ScalingAttentionCategory::Failing => (
            tr(lang, "flux.filter_failing"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        ScalingAttentionCategory::AtLimit => (
            tr(lang, "common.at_limit"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        ScalingAttentionCategory::Pending => (
            tr(lang, "alerts.pending"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        ScalingAttentionCategory::Drifted => (
            tr(lang, "drift.drifted"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        ScalingAttentionCategory::Paused => (
            tr(lang, "argo.status_paused"),
            if severity == HealthLevel::Error {
                StatusGlyph::Diamond
            } else {
                StatusGlyph::Square
            },
            if severity == HealthLevel::Error {
                theme.k8s.failed
            } else {
                theme.k8s.neutral
            },
        ),
    }
}

fn attention_matches_filter(
    item: &ScalingAttentionItem,
    filter: AutoScalingAttentionFilter,
) -> bool {
    match filter {
        AutoScalingAttentionFilter::All => true,
        AutoScalingAttentionFilter::Errors => {
            item.category == ScalingAttentionCategory::Failing
                || item.severity == HealthLevel::Error
        }
        AutoScalingAttentionFilter::AtLimit => item.category == ScalingAttentionCategory::AtLimit,
        AutoScalingAttentionFilter::Pending => item.category == ScalingAttentionCategory::Pending,
        AutoScalingAttentionFilter::Drifted => item.category == ScalingAttentionCategory::Drifted,
    }
}

fn format_cores(val: f64) -> String {
    if (val - val.round()).abs() < 0.05 {
        format!("{val:.0}")
    } else {
        format!("{val:.1}")
    }
}

fn format_gib(val: f64) -> String {
    if (val - val.round()).abs() < 0.05 {
        format!("{val:.0} GiB")
    } else {
        format!("{val:.1} GiB")
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let report_opt = gui
        .active_cluster_state()
        .and_then(|cs| cs.autoscaling.as_ref());

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(gui.active_cluster.is_none())
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectAutoScaling);
        })
        .build(k)
        .key("autoscaling-refresh-btn");

    let mut header_trailing = row().shrink().min_w(0.0).gap(8.0).flex_wrap().center_y();
    if let Some(report) = report_opt {
        let (status_label, status_glyph, status_colors) =
            overall_status_meta(lang, report.overall_status, theme);
        header_trailing = header_trailing.child(ds_status_pill(
            status_label,
            status_glyph,
            status_colors,
            theme,
        ));
    }
    header_trailing = header_trailing.child(refresh_btn);

    let header = workbench_header(
        tr(lang, "autoscaling.title"),
        tr(lang, "autoscaling.subtitle"),
        Some(&ICON_CAPACITY),
        Some(header_trailing),
        theme,
    );

    let root = col()
        .key("view-autoscaling")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(header)
        .child(h_divider(k.c.border_weak));

    if gui.active_cluster.is_none() {
        return root.child(empty_state_with_action(
            Some(&ICON_CAPACITY),
            tr(lang, "autoscaling.title"),
            tr(lang, "autoscaling.connect_hint"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        ));
    }

    let is_connecting = gui.active_cluster_state().is_some_and(|cs| {
        matches!(
            cs.entry.connection_state,
            ClusterConnectionState::Connecting
        )
    });
    let Some(report) = report_opt else {
        if is_connecting {
            return root
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "autoscaling.loading"),
                ))
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "autoscaling.loading"),
                ));
        }
        return root.child(empty_state_with_action(
            Some(&ICON_CAPACITY),
            tr(lang, "autoscaling.title"),
            tr(lang, "autoscaling.empty"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectAutoScaling);
            }),
        ));
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(render_operator_strip(report, ctx))
        .child(render_kpi_strip(report, ctx))
        .child(render_node_pools_section(report, ctx))
        .child(render_needs_attention_section(report, ctx))
        .child(render_recent_activity_section(report, ctx));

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

fn render_operator_strip<S: GuiHost>(report: &AutoScalingReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;

    let mut strip = row()
        .key("autoscaling-operators-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();

    if report.operators.is_empty() {
        strip = strip.child(chip_pill(tr(lang, "autoscaling.no_telemetry"), theme));
    } else {
        for (idx, op) in report.operators.iter().enumerate() {
            strip = strip.child(render_operator_pill(op, idx, lang, theme));
        }
    }

    if report.vpa_count > 0 {
        strip = strip.child(chip_pill(&format!("VPAs: {}", report.vpa_count), theme));
    }
    if let Some(ns) = &report.namespace {
        strip = strip.child(chip_pill(&format!("ns: {ns}"), theme));
    }

    let mut card = card_shell(theme).gap(6.0).child(strip);

    if let Some(summary) = &report.cluster_autoscaler_summary
        && !summary.trim().is_empty()
    {
        card = card.child(
            text(summary.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    card
}

fn render_operator_pill(
    op: &AutoScalingOperatorStatus,
    idx: usize,
    lang: Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let (state_label, state_glyph, colors) = operator_state_meta(lang, op.state, theme);
    let mut card = col()
        .key(format!("autoscaling-op-{idx}"))
        .grow(1.0)
        .shrink()
        .min_w(162.0)
        .px(10.0)
        .py(8.0)
        .gap(4.0)
        .radius(7.0)
        .fill(k.c.bg_deep)
        .border(1.0, colors.border)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(&op.name)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(if op.pod_count > 0 {
                    chip_pill(&format!("{} pod", op.pod_count), theme)
                } else {
                    el().a11y_hidden()
                }),
        )
        .child(ds_status_pill(state_label, state_glyph, colors, theme));
    if let Some(detail) = &op.detail
        && !detail.trim().is_empty()
    {
        card = card.label(format!("{} · {state_label}: {detail}", op.name));
    }
    card
}

fn render_kpi_strip<S: GuiHost>(report: &AutoScalingReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let lang = ctx.lang;
    let kpis = &report.kpis;

    let scaled_primary = if !report.keda_installed && kpis.scaled_objects_total == 0 {
        "—".to_owned()
    } else {
        format!(
            "{} / {}",
            kpis.scaled_objects_active, kpis.scaled_objects_total
        )
    };
    let scaled_accent = if kpis.scaled_objects_failing > 0 {
        theme.k8s.failed.fg
    } else if kpis.scaled_objects_paused > 0 {
        theme.k8s.pending.fg
    } else if report.keda_installed {
        theme.k8s.running.fg
    } else {
        theme.kit.c.text_muted
    };

    let hpa_primary = format!("{} / {}", kpis.hpas_scaling_freely, kpis.hpas_total);
    let hpa_accent = if kpis.hpas_at_max > 0 {
        theme.k8s.pending.fg
    } else {
        theme.kit.c.text_base
    };

    let pending_primary = kpis.pending_pods_total.to_string();
    let pending_accent = if kpis.pending_pods_total > 0 {
        theme.k8s.pending.fg
    } else {
        theme.k8s.running.fg
    };

    let pools_primary = format!("{} / {}", kpis.node_pools_ready, kpis.node_pools_total);
    let pools_accent = if kpis.node_pools_at_limit > 0 {
        theme.k8s.failed.fg
    } else {
        theme.k8s.running.fg
    };

    let claims_primary = if !report.karpenter_installed && kpis.node_claims_total == 0 {
        "—".to_owned()
    } else {
        format!("{} / {}", kpis.node_claims_ready, kpis.node_claims_total)
    };
    let claims_accent = if kpis.node_claims_launching > 0 {
        theme.k8s.pending.fg
    } else if report.karpenter_installed {
        theme.k8s.running.fg
    } else {
        theme.kit.c.text_muted
    };

    ds_kpi_strip(
        &[
            KpiItem {
                key: "autoscaling-kpi-scaled",
                label: tr(lang, "autoscaling.kpi_scaled_objects"),
                value: &scaled_primary,
                value_color: Some(scaled_accent),
                active: false,
            },
            KpiItem {
                key: "autoscaling-kpi-hpa",
                label: tr(lang, "autoscaling.kpi_hpas"),
                value: &hpa_primary,
                value_color: Some(hpa_accent),
                active: false,
            },
            KpiItem {
                key: "autoscaling-kpi-pending",
                label: tr(lang, "autoscaling.kpi_pending_pods"),
                value: &pending_primary,
                value_color: Some(pending_accent),
                active: false,
            },
            KpiItem {
                key: "autoscaling-kpi-pools",
                label: tr(lang, "autoscaling.kpi_node_pools"),
                value: &pools_primary,
                value_color: Some(pools_accent),
                active: false,
            },
            KpiItem {
                key: "autoscaling-kpi-claims",
                label: tr(lang, "autoscaling.kpi_node_claims"),
                value: &claims_primary,
                value_color: Some(claims_accent),
                active: false,
            },
        ],
        theme,
    )
    .key("autoscaling-kpi-strip")
}

fn render_node_pools_section<S: GuiHost>(
    report: &AutoScalingReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;

    let mut card = card_shell(theme)
        .key("autoscaling-node-pools-card")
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
                    text(tr(lang, "autoscaling.node_pools"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&report.node_pools.len().to_string(), theme)),
        );

    if report.node_pools.is_empty() {
        return card.child(
            text(tr(lang, "autoscaling.no_node_pools"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    for (idx, pool) in report.node_pools.iter().enumerate() {
        card = card
            .child(h_divider(k.c.border_weak))
            .child(render_node_pool_row(pool, idx, ctx));
    }

    card
}

fn render_node_pool_row<S: GuiHost>(
    pool: &NodePoolScalingRow,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let (status_label, status_glyph, status_colors) =
        node_pool_status_meta(lang, pool.status, theme);

    let name_el = if let Some(key) = pool.object_key.clone() {
        Button::new(pool.name.clone())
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
            .key(format!("autoscaling-pool-name-{idx}"))
    } else {
        text(pool.name.clone())
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0)
    };

    let nodes_label = match pool.nodes_max {
        Some(max) => tr_fmt(
            lang,
            "autoscaling.nodes_max",
            &[
                ("ready", &pool.nodes_ready.to_string()),
                ("total", &pool.nodes_total.to_string()),
                ("max", &max.to_string()),
            ],
        ),
        None => tr_fmt(
            lang,
            "autoscaling.nodes",
            &[
                ("ready", &pool.nodes_ready.to_string()),
                ("total", &pool.nodes_total.to_string()),
            ],
        ),
    };
    let cpu_label = match pool.cpu_limit_cores {
        Some(limit) => tr_fmt(
            lang,
            "autoscaling.cpu_limit",
            &[
                ("used", &format_cores(pool.cpu_used_cores)),
                ("limit", &format_cores(limit)),
            ],
        ),
        None => tr_fmt(
            lang,
            "autoscaling.cpu",
            &[("used", &format_cores(pool.cpu_used_cores))],
        ),
    };
    let mem_label = match pool.mem_limit_gib {
        Some(limit) => tr_fmt(
            lang,
            "autoscaling.mem_limit",
            &[
                ("used", &format_gib(pool.mem_used_gib)),
                ("limit", &format_gib(limit)),
            ],
        ),
        None => tr_fmt(
            lang,
            "autoscaling.mem",
            &[("used", &format_gib(pool.mem_used_gib))],
        ),
    };

    let req_pct = pool.cpu_requested_pct.clamp(0.0, 100.0);
    let req_ratio = (req_pct / 100.0) as f32;

    let mut top = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(name_el);
    if pool.is_virtual {
        top = top.child(chip_pill(tr(lang, "autoscaling.virtual_pool"), theme));
    }
    top = top
        .child(ds_status_pill(
            status_label,
            status_glyph,
            status_colors,
            theme,
        ))
        .child(spacer())
        .child(chip_pill(&nodes_label, theme))
        .child(chip_pill(&cpu_label, theme))
        .child(chip_pill(&mem_label, theme));

    let mut meta = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            row()
                .shrink()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(tr(lang, "autoscaling.cpu_req"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    rune::el()
                        .w(110.0)
                        .shrink_by(0.0)
                        .child(Progress::new(Some(req_ratio)).label("").build(k)),
                )
                .child(
                    text(format!("{req_pct:.0}%"))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .shrink_by(0.0),
                ),
        );

    if pool.spot_count > 0 {
        meta = meta.child(chip_pill(&format!("{} spot", pool.spot_count), theme));
    }
    if pool.expiring_soon_count > 0 {
        meta = meta.child(ds_status_pill(
            &tr_fmt(
                lang,
                "autoscaling.expiring_soon",
                &[("count", &pool.expiring_soon_count.to_string())],
            ),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    }
    if pool.drifted_count > 0 {
        meta = meta.child(ds_status_pill(
            &tr_fmt(
                lang,
                "autoscaling.drifted_count",
                &[("count", &pool.drifted_count.to_string())],
            ),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    }
    if pool.not_ready_count > 0 {
        meta = meta.child(ds_status_pill(
            &tr_fmt(
                lang,
                "autoscaling.not_ready_count",
                &[("count", &pool.not_ready_count.to_string())],
            ),
            StatusGlyph::Diamond,
            theme.k8s.failed,
            theme,
        ));
    }

    let mut pool_col = col()
        .key(format!("autoscaling-pool-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .py(4.0)
        .child(top)
        .child(meta);

    if !pool.message.trim().is_empty() {
        pool_col = pool_col.child(
            text(pool.message.clone())
                .font(k.ty.small)
                .color(if pool.status == NodePoolStatus::AtLimit {
                    theme.k8s.failed.fg
                } else {
                    k.c.text_muted
                })
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    pool_col
}

fn render_needs_attention_section<S: GuiHost>(
    report: &AutoScalingReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let active_filter = gui.autoscaling_attention_filter;
    let is_ro = gui.is_read_only(gui.active_cluster.as_ref());

    let filtered: Vec<&ScalingAttentionItem> = report
        .needs_attention
        .iter()
        .filter(|item| attention_matches_filter(item, active_filter))
        .collect();

    let filters = [
        (
            AutoScalingAttentionFilter::All,
            tr(lang, "timeline.filter_all"),
            "All",
        ),
        (
            AutoScalingAttentionFilter::Errors,
            tr(lang, "error_logs.filter_errors"),
            "Errors",
        ),
        (
            AutoScalingAttentionFilter::AtLimit,
            tr(lang, "common.at_limit"),
            "At Limit",
        ),
        (
            AutoScalingAttentionFilter::Pending,
            tr(lang, "alerts.pending"),
            "Pending",
        ),
        (
            AutoScalingAttentionFilter::Drifted,
            tr(lang, "drift.drifted"),
            "Drifted",
        ),
    ];

    let mut filter_bar = row()
        .key("autoscaling-attention-filters")
        .shrink()
        .min_w(0.0)
        .gap(2.0)
        .padding(2.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_muted)
        .flex_wrap()
        .center_y();
    for (filter_val, label, key_suffix) in filters {
        let variant = if active_filter == filter_val {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        };
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(variant)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAutoScalingAttentionFilter(filter_val));
                })
                .build(k)
                .key(format!("autoscaling-filter-{key_suffix}")),
        );
    }

    let header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "autoscaling.needs_attention"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &format!("{}/{}", filtered.len(), report.needs_attention.len()),
            theme,
        ))
        .child(spacer())
        .child(filter_bar);

    let mut card = card_shell(theme)
        .key("autoscaling-attention-card")
        .gap(8.0)
        .child(header);

    if filtered.is_empty() {
        return card.child(
            col().w_full().min_w(0.0).py(12.0).child(
                text(tr(lang, "autoscaling.empty_attention"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    }

    for (idx, item) in filtered.iter().enumerate() {
        card = card
            .child(h_divider(k.c.border_weak))
            .child(render_attention_row(item, idx, is_ro, ctx));
    }

    card
}

fn render_attention_row<S: GuiHost>(
    item: &ScalingAttentionItem,
    idx: usize,
    is_ro: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let (cat_label, cat_glyph, cat_colors) =
        attention_meta(lang, item.category, item.severity, theme);
    let row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };
    let obj_display = match &item.namespace {
        Some(ns) if !ns.is_empty() => format!("{ns}/{}", item.name),
        _ => item.name.clone(),
    };

    let mut actions = row().shrink().min_w(0.0).gap(6.0).flex_wrap().center_y();

    if item.can_pause_keda {
        let pause_key = item.key.clone();
        let next_paused = !item.is_paused;
        let pause_label = if item.is_paused {
            tr(lang, "autoscaling.resume_keda")
        } else {
            tr(lang, "autoscaling.pause_keda")
        };
        let btn = Button::new(pause_label)
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(is_ro)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestMutation(ConfirmActionKind::PauseKedaScaledObject {
                        key: pause_key.clone(),
                        paused: next_paused,
                    }),
                );
            })
            .build(k)
            .key(format!("autoscaling-keda-pause-{idx}"));
        let btn = if is_ro {
            btn.label(tr(lang, "safety.read_only_blocked"))
        } else {
            btn
        };
        actions = actions.child(btn);
    }

    let inspect_key = item.key.clone();
    let inspect_label = if item.category == ScalingAttentionCategory::Pending {
        tr(lang, "autoscaling.triage")
    } else {
        tr(lang, "table.inspect")
    };
    actions = actions.child(
        Button::new(inspect_label)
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
            .build(k)
            .key(format!("autoscaling-inspect-{idx}")),
    );

    row()
        .key(format!("autoscaling-attention-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .min_h(row_h)
        .gap(8.0)
        .py(4.0)
        .child(
            el().w(3.0)
                .radius(1.5)
                .fill(cat_colors.fg)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(ds_status_pill(cat_label, cat_glyph, cat_colors, theme))
                        .child(chip_pill(&item.kind, theme))
                        .child(
                            text(obj_display)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(chip_pill(&item.reason, theme))
                        .child(spacer())
                        .child(actions),
                )
                .child(
                    text(item.message.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
}

fn render_recent_activity_section<S: GuiHost>(
    report: &AutoScalingReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let warnings_only = gui.autoscaling_warnings_only;

    let events: Vec<&ScalingActivityEvent> = report
        .recent_activity
        .iter()
        .filter(|ev| !warnings_only || ev.event_type.eq_ignore_ascii_case("warning"))
        .collect();

    let toggle_btn = Button::new(if warnings_only {
        tr(lang, "autoscaling.warnings_only_on")
    } else {
        tr(lang, "autoscaling.warnings_only_off")
    })
    .variant(if warnings_only {
        ButtonVariant::Submit
    } else {
        ButtonVariant::Outline
    })
    .control_size(ControlSize::Small)
    .on_press(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleAutoScalingWarningsOnly);
    })
    .build(k)
    .key("autoscaling-warnings-only-btn");

    let mut card = card_shell(theme)
        .key("autoscaling-activity-card")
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
                    text(tr(lang, "autoscaling.recent_activity"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{}/{}", events.len(), report.recent_activity.len()),
                    theme,
                ))
                .child(spacer())
                .child(toggle_btn),
        );

    if events.is_empty() {
        return card.child(
            text(tr(lang, "autoscaling.no_events"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    for (idx, ev) in events.iter().enumerate() {
        card = card
            .child(h_divider(k.c.border_weak))
            .child(render_activity_row(ev, idx, ctx));
    }

    card
}

fn render_activity_row<S: GuiHost>(
    ev: &ScalingActivityEvent,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let is_warn = ev.event_type.eq_ignore_ascii_case("warning");
    let type_colors = if is_warn {
        theme.k8s.pending
    } else {
        theme.k8s.neutral
    };
    let age = if ev.timestamp_epoch_ms > 0 {
        format_age(
            lang,
            ev.timestamp_epoch_ms,
            ctx.now_ms.max(ev.timestamp_epoch_ms),
        )
    } else {
        "—".to_owned()
    };

    let involved_label = match &ev.involved_namespace {
        Some(ns) if !ns.is_empty() => format!("{ns}/{}", ev.involved_name),
        _ => ev.involved_name.clone(),
    };
    let involved_el = if let Some(key) = ev.involved_key.clone() {
        Button::new(involved_label)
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
            .key(format!("autoscaling-event-obj-{idx}"))
    } else {
        text(involved_label)
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0)
    };

    row()
        .key(format!("autoscaling-event-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .py(3.0)
        .child(
            el().w(2.5)
                .radius(1.25)
                .fill(if is_warn {
                    theme.k8s.pending.fg
                } else {
                    k.c.border_weak
                })
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(age)
                                .w(44.0)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .shrink_by(0.0),
                        )
                        .child(ds_status_pill(
                            &ev.event_type,
                            if is_warn {
                                StatusGlyph::Triangle
                            } else {
                                StatusGlyph::CircleFilled
                            },
                            type_colors,
                            theme,
                        ))
                        .child(chip_pill(&ev.reason, theme))
                        .child(chip_pill(&ev.involved_kind, theme))
                        .child(involved_el)
                        .child(spacer())
                        .child(chip_pill(&format!("×{}", ev.count.max(1)), theme)),
                )
                .child(
                    text(ev.message.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
}

//! Multi-Cluster Fleet & Federation Hub (`F-23.9`, `:federation`).
//!
//! Displays Karmada, Open Cluster Management (OCM), and Rancher Fleet member clusters table and
//! PropagationPolicy / Placement / GitRepo binding status rows.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    FederatedMemberCluster, FederationBindingRow, FederationControllerKind, HealthLevel,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar, StateColors};

use crate::components::status::{StatusGlyph, status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::correlation::resolve_federation_member_cluster_id;
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_GLOBE;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider, resource_jump_chip};

fn controller_label(
    lang: clustivo_types::Language,
    kind: FederationControllerKind,
) -> &'static str {
    match kind {
        FederationControllerKind::Karmada => tr(lang, "federation.karmada"),
        FederationControllerKind::OpenClusterManagement => tr(lang, "federation.ocm"),
        FederationControllerKind::RancherFleet => tr(lang, "federation.rancher_fleet"),
    }
}

fn health_colors(health: HealthLevel, theme: &ClustivoTheme) -> StateColors {
    match health {
        HealthLevel::Healthy => theme.k8s.running,
        HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending,
        HealthLevel::Error => theme.k8s.failed,
        HealthLevel::Unknown => theme.k8s.neutral,
    }
}

fn health_glyph(health: HealthLevel) -> StatusGlyph {
    match health {
        HealthLevel::Healthy => StatusGlyph::CircleFilled,
        HealthLevel::Warning | HealthLevel::Pending => StatusGlyph::Triangle,
        HealthLevel::Error => StatusGlyph::Diamond,
        HealthLevel::Unknown => StatusGlyph::CircleDashed,
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new(tr(lang, "federation.fleet_hub"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Fleet));
                })
                .build(k)
                .key("federation-open-fleet-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectFederation);
                })
                .build(k)
                .key("federation-refresh-btn"),
        );

    let mut root = col()
        .key("view-federation")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr(lang, "federation.title"),
            tr(lang, "federation.nav"),
            Some(&ICON_GLOBE),
            Some(trailing),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.federation.as_ref())
    else {
        return root.child(empty_state_with_action(
            Some(&ICON_GLOBE),
            tr(lang, "federation.title"),
            tr(lang, "federation.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectFederation);
            }),
        ));
    };

    let ready_members = report.member_clusters.iter().filter(|m| m.ready).count();
    let total_members = report.member_clusters.len();
    let ready_ratio = format!("{ready_members}/{total_members}");
    let bindings_str = report.bindings.len().to_string();
    let controllers_str = report.detected_controllers.len().to_string();
    let all_ready = ready_members == total_members && total_members > 0;
    let kpis = [
        KpiItem {
            key: "federation-kpi-ready",
            label: tr(lang, "federation.ready_clusters"),
            value: &ready_ratio,
            value_color: Some(if all_ready {
                theme.k8s.running.fg
            } else {
                theme.k8s.pending.fg
            }),
            active: false,
        },
        KpiItem {
            key: "federation-kpi-bindings",
            label: tr(lang, "federation.bindings"),
            value: &bindings_str,
            value_color: None,
            active: false,
        },
        KpiItem {
            key: "federation-kpi-controllers",
            label: tr(lang, "federation.kpi_controllers"),
            value: &controllers_str,
            value_color: None,
            active: false,
        },
    ];
    let mut summary_strip = row()
        .key("federation-summary-strip")
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            &format!("{}: {ready_ratio}", tr(lang, "federation.ready_clusters")),
            if all_ready {
                StatusGlyph::CircleFilled
            } else {
                StatusGlyph::Triangle
            },
            if all_ready {
                theme.k8s.running
            } else {
                theme.k8s.pending
            },
            theme,
        ))
        .child(chip_pill(
            &format!("{}: {bindings_str}", tr(lang, "federation.bindings")),
            theme,
        ));

    for ctrl in &report.detected_controllers {
        summary_strip = summary_strip.child(chip_pill(controller_label(lang, *ctrl), theme));
    }
    root = root
        .child(kpi_strip(&kpis, theme))
        .child(card_shell(theme).radius(radius::LG).child(summary_strip));

    let mut body = col().w_full().min_w(0.0).gap(12.0);

    // Member Clusters section
    let mut members_card = card_shell(theme)
        .key("federation-members-card")
        .gap(8.0)
        .child(
            text(tr(lang, "federation.member_clusters"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    if report.member_clusters.is_empty() {
        members_card = members_card.child(
            text(tr(lang, "federation.no_members"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, m) in report.member_clusters.iter().enumerate() {
            members_card = members_card.child(render_member_row(m, idx, ctx));
        }
    }
    body = body.child(members_card);

    // Propagation / Placement / GitRepo bindings section
    let mut bindings_card = card_shell(theme)
        .key("federation-bindings-card")
        .gap(8.0)
        .child(
            text(tr(lang, "federation.bindings"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    if report.bindings.is_empty() {
        bindings_card = bindings_card.child(
            text(tr(lang, "federation.no_bindings"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, b) in report.bindings.iter().enumerate() {
            bindings_card = bindings_card.child(render_binding_row(b, idx, ctx));
        }
    }
    body = body.child(bindings_card);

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

fn render_member_row<S: GuiHost>(
    m: &FederatedMemberCluster,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;

    let mut meta = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            if m.ready {
                tr(lang, "col.ready")
            } else {
                tr(lang, "federation.not_ready")
            },
            health_glyph(m.health),
            health_colors(m.health, theme),
            theme,
        ))
        .child(
            text(m.member_name.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(controller_label(lang, m.controller), theme));

    if let Some(mode) = &m.sync_mode {
        meta = meta.child(chip_pill(mode, theme));
    }
    if let Some(ver) = &m.k8s_version {
        meta = meta.child(chip_pill(ver, theme));
    }

    let dispatch = ctx.dispatch;
    meta = meta.child(spacer()).child(resource_jump_chip(
        tr(lang, "table.inspect"),
        m.key.clone(),
        InspectorTab::Overview,
        format!("federation-member-inspect-{idx}"),
        ctx,
    ));
    if let Some(target_cid) = resolve_federation_member_cluster_id(ctx.gui, &m.member_name) {
        meta = meta.child(
            Button::new(tr(lang, "federation.switch_cluster"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectCluster(target_cid.clone()));
                })
                .build(k)
                .key(format!("federation-member-switch-{idx}")),
        );
    }

    col()
        .key(format!("federation-member-{idx}"))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(meta)
        .child(
            text(m.summary.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

fn render_binding_row<S: GuiHost>(
    b: &FederationBindingRow,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let ratio = if b.desired_clusters == 0 {
        0.0
    } else {
        (b.ready_clusters as f32 / b.desired_clusters as f32).clamp(0.0, 1.0)
    };

    let dispatch = ctx.dispatch;
    let meta = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            &tr_fmt(
                lang,
                "federation.ready_ratio",
                &[
                    ("ready", &b.ready_clusters.to_string()),
                    ("desired", &b.desired_clusters.to_string()),
                ],
            ),
            health_glyph(b.health),
            health_colors(b.health, theme),
            theme,
        ))
        .child(
            text(b.policy_or_repo_name.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(controller_label(lang, b.controller), theme))
        .child(chip_pill(&b.target_resource, theme))
        .child(spacer())
        .child(resource_jump_chip(
            tr(lang, "table.inspect"),
            b.key.clone(),
            InspectorTab::Overview,
            format!("federation-binding-inspect-{idx}"),
            ctx,
        ))
        .child(resource_jump_chip(
            "YAML",
            b.key.clone(),
            InspectorTab::Yaml,
            format!("federation-binding-yaml-{idx}"),
            ctx,
        ));

    let mut placed_row = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
    for (p_idx, c) in b.placed_clusters.iter().enumerate() {
        if let Some(target_cid) = resolve_federation_member_cluster_id(ctx.gui, c) {
            placed_row = placed_row.child(
                Button::new(c.clone())
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectCluster(target_cid.clone()));
                    })
                    .build(k)
                    .key(format!("federation-placed-{idx}-{p_idx}")),
            );
        } else {
            placed_row = placed_row.child(chip_pill(c, theme));
        }
    }

    col()
        .key(format!("federation-binding-{idx}"))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(meta)
        .child(Progress::new(Some(ratio)).label("").build(k))
        .child(placed_row)
        .child(h_divider(k.c.border_weak))
        .child(
            text(b.status_summary.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

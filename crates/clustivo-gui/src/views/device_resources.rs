//! Device Resources Dashboard: Kubernetes DRA (`resource.k8s.io/*`) & multi-vendor GPUs (`:dra`).
//!
//! Provides a unified pane of glass across extended-resource GPUs (NVIDIA, AMD, Intel, Gaudi,
//! Neuron, TPU, MIG) and Dynamic Resource Allocation claims, templates, classes, and slices.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ClusterConnectionState, DeviceResourcesReport, DraClaimState, DraClaimSummary,
    DraClaimTemplateSummary, DraClassSummary, DraDeviceEntry, DraDeviceHealth,
    DraMigPartitionSummary, DraSliceSummary, HealthLevel, Language, NodeAcceleratorRow,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_DRA;
use crate::state::{ActiveView, DeviceResourcesSubTab, GuiAction, InspectorTab};
use crate::theme::{ClustivoTheme, chrome};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn is_report_empty(report: &DeviceResourcesReport) -> bool {
    report.nodes.is_empty()
        && report.claims.is_empty()
        && report.templates.is_empty()
        && report.classes.is_empty()
        && report.slices.is_empty()
}

fn health_meta(
    lang: Language,
    health: HealthLevel,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match health {
        HealthLevel::Healthy => (
            tr(lang, "autoscaling.status_healthy"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        HealthLevel::Warning => (
            tr(lang, "overview.ev_reason_warning"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        HealthLevel::Pending => (
            tr(lang, "alerts.pending"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        HealthLevel::Error => (
            tr(lang, "pf.state_error"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        HealthLevel::Unknown => (
            tr(lang, "inspector.conditions.state_unknown"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
        ),
    }
}

fn claim_state_meta(
    lang: Language,
    state: DraClaimState,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match state {
        DraClaimState::Pending => (
            tr(lang, "alerts.pending"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        DraClaimState::Allocated => (
            tr(lang, "dra.state_allocated"),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
        ),
        DraClaimState::AllocatedInUse => (
            tr(lang, "dra.state_in_use"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        DraClaimState::Orphaned => (
            tr(lang, "dra.state_orphaned"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
    }
}

fn device_health_meta(
    health: DraDeviceHealth,
    lang: Language,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match health {
        DraDeviceHealth::Healthy => (
            tr(lang, "dra.health_healthy"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        DraDeviceHealth::Unhealthy => (
            tr(lang, "dra.health_unhealthy"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        DraDeviceHealth::Unknown => (
            tr(lang, "dra.health_unknown"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
        ),
    }
}

fn device_has_p0_details(dev: &DraDeviceEntry) -> bool {
    dev.health != DraDeviceHealth::Unknown
        || dev
            .health_message
            .as_deref()
            .is_some_and(|m| !m.trim().is_empty())
        || !dev.taints.is_empty()
        || dev
            .mig_profile
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
}

fn render_alloc_progress_bar(
    ratio: f32,
    a11y_label: String,
    track_w: f32,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let clamped = ratio.clamp(0.0, 1.0);
    let fill_w = if clamped <= 0.0 {
        0.0
    } else {
        (track_w * clamped).max(3.0)
    };
    let fill_color = if clamped >= 1.0 {
        theme.k8s.failed.fg
    } else if clamped >= 0.75 {
        theme.k8s.pending.fg
    } else {
        k.c.info.fg
    };
    let mut track = row()
        .role("progressbar")
        .label(a11y_label)
        .w(track_w)
        .h(6.0)
        .shrink_by(0.0)
        .radius(3.0)
        .fill(k.c.layer_03)
        .border(0.5, k.c.border_weak);
    if fill_w > 0.0 {
        track = track.child(
            el().w(fill_w)
                .h_full()
                .shrink_by(0.0)
                .radius(3.0)
                .fill(fill_color)
                .a11y_hidden(),
        );
    }
    track
}

fn render_mig_partition_row(
    mig: &DraMigPartitionSummary,
    idx: usize,
    lang: Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let ratio = if mig.total_count > 0 {
        (mig.allocated_count as f32 / mig.total_count as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let alloc_label = tr_fmt(
        lang,
        "dra.mig_allocated_of_total",
        &[
            ("allocated", &mig.allocated_count.to_string()),
            ("total", &mig.total_count.to_string()),
        ],
    );
    let mut r = row()
        .key(format!("dra-mig-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(
            &mig.profile,
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
            theme,
        ))
        .child(chip_pill(&mig.counter_set_name, theme));
    if let Some(node) = &mig.node_name {
        r = r.child(chip_pill(node, theme));
    }
    r.child(spacer()).child(
        row()
            .shrink()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .child(render_alloc_progress_bar(
                ratio,
                format!("{} {alloc_label}", mig.profile),
                72.0,
                theme,
            ))
            .child(
                text(alloc_label)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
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
        .and_then(|cs| cs.device_resources.as_ref());

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(gui.active_cluster.is_none())
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectDeviceResources);
        })
        .build(k)
        .key("dra-refresh-btn");

    let header = workbench_header(
        tr(lang, "dra.title"),
        tr(lang, "dra.subtitle"),
        Some(&ICON_DRA),
        Some(refresh_btn),
        theme,
    );

    let root = col()
        .key("view-device-resources")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(header);

    if gui.active_cluster.is_none() {
        return root.child(empty_state_with_action(
            Some(&ICON_DRA),
            tr(lang, "dra.title"),
            tr(lang, "dra.connect_hint"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        ));
    }

    let dra_or_gpu = gui.detected_modules().dra_or_gpu;
    let empty_or_missing = report_opt.is_none_or(is_report_empty);

    if !dra_or_gpu && empty_or_missing {
        let open_overview = Button::new(tr(lang, "module.open_overview"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
            })
            .build(k)
            .key("dra-open-overview-btn");

        return root.child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .center()
                .child(
                    card_shell(theme)
                        .key("dra-not-installed-card")
                        .max_w(520.0)
                        .gap(10.0)
                        .child(
                            text(tr(lang, "dra.not_installed_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        )
                        .child(
                            text(tr(lang, "dra.not_installed_detail"))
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
                                .gap(8.0)
                                .flex_wrap()
                                .shrink()
                                .child(open_overview),
                        ),
                ),
        );
    }

    let active_tab = gui.device_resources_sub_tab;
    let tabs_bar = render_sub_tab_bar(active_tab, report_opt, ctx);
    let root = root.child(tabs_bar);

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
                    tr(lang, "dra.loading"),
                ))
                .child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    tr(lang, "dra.loading"),
                ));
        }
        return root.child(empty_state_with_action(
            Some(&ICON_DRA),
            tr(lang, "dra.title"),
            tr(lang, "dra.empty"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectDeviceResources);
            }),
        ));
    };

    let body = match active_tab {
        DeviceResourcesSubTab::Overview => render_overview(report, ctx),
        DeviceResourcesSubTab::Claims => render_claims(report, ctx),
        DeviceResourcesSubTab::Templates => render_templates(report, ctx),
        DeviceResourcesSubTab::Classes => render_classes(report, ctx),
        DeviceResourcesSubTab::Slices => render_slices(report, ctx),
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

fn render_sub_tab_bar<S: GuiHost>(
    active_tab: DeviceResourcesSubTab,
    report: Option<&DeviceResourcesReport>,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let k = &ctx.theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let tab_label = |base: &str, count: Option<usize>| match count {
        Some(n) => format!("{base} ({n})"),
        None => base.to_owned(),
    };

    let tabs = [
        (
            DeviceResourcesSubTab::Overview,
            tab_label(tr(lang, "dra.tab_overview"), None),
            "overview",
        ),
        (
            DeviceResourcesSubTab::Claims,
            tab_label(tr(lang, "dra.tab_claims"), report.map(|r| r.claims.len())),
            "claims",
        ),
        (
            DeviceResourcesSubTab::Templates,
            tab_label(
                tr(lang, "dra.tab_templates"),
                report.map(|r| r.templates.len()),
            ),
            "templates",
        ),
        (
            DeviceResourcesSubTab::Classes,
            tab_label(tr(lang, "dra.tab_classes"), report.map(|r| r.classes.len())),
            "classes",
        ),
        (
            DeviceResourcesSubTab::Slices,
            tab_label(tr(lang, "dra.tab_slices"), report.map(|r| r.slices.len())),
            "slices",
        ),
    ];

    let mut bar = row()
        .key("dra-subtab-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();

    for (tab, label, key_suffix) in tabs {
        let variant = if active_tab == tab {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        };
        bar = bar.child(
            Button::new(label)
                .variant(variant)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDeviceResourcesSubTab(tab));
                })
                .build(k)
                .key(format!("dra-tab-{key_suffix}")),
        );
    }

    bar
}

fn render_overview<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut col_root = col().w_full().min_w(0.0).gap(12.0);

    // API version / scope strip
    let mut meta_strip = row()
        .key("dra-meta-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    if let Some(ver) = &report.dra_api_version {
        meta_strip = meta_strip.child(ds_status_pill(
            &tr_fmt(lang, "dra.api_ver", &[("ver", ver)]),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
            theme,
        ));
    } else {
        meta_strip = meta_strip.child(chip_pill(tr(lang, "dra.api_not_detected"), theme));
    }
    meta_strip = meta_strip
        .child(chip_pill(
            &tr_fmt(
                lang,
                "dra.nodes_chip",
                &[("count", &report.nodes.len().to_string())],
            ),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "dra.slices_chip",
                &[("count", &report.slices.len().to_string())],
            ),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "dra.classes_chip",
                &[("count", &report.classes.len().to_string())],
            ),
            theme,
        ));
    if let Some(ns) = &report.namespace {
        meta_strip = meta_strip.child(chip_pill(&format!("ns: {ns}"), theme));
    }
    col_root = col_root.child(card_shell(theme).child(meta_strip));

    let gpu_s = format!(
        "{} / {}",
        report.total_gpu_requested, report.total_gpu_allocatable
    );
    let dra_s = format!(
        "{} / {}",
        report.total_dra_allocated, report.total_dra_devices
    );
    let pending_s = report.pending_claims_count.to_string();
    let orphaned_s = report.orphaned_claims_count.to_string();
    let unhealthy_s = report.unhealthy_devices_count.to_string();
    let tainted_s = report.tainted_devices_count.to_string();
    let mig_s = report.mig_partition_count.to_string();
    let kpis = kpi_strip(
        &[
            KpiItem {
                key: "dra-kpi-gpus",
                label: tr(lang, "dra.kpi_gpus"),
                value: &gpu_s,
                value_color: Some(if report.total_gpu_allocatable > 0 {
                    theme.k8s.running.fg
                } else {
                    k.c.text_muted
                }),
                active: false,
            },
            KpiItem {
                key: "dra-kpi-devices",
                label: tr(lang, "dra.kpi_devices"),
                value: &dra_s,
                value_color: Some(if report.total_dra_devices > 0 {
                    theme.kit.c.info.fg
                } else {
                    k.c.text_muted
                }),
                active: false,
            },
            KpiItem {
                key: "dra-kpi-pending",
                label: tr(lang, "dra.kpi_pending_claims"),
                value: &pending_s,
                value_color: Some(if report.pending_claims_count > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "dra-kpi-orphaned",
                label: tr(lang, "dra.kpi_orphaned_claims"),
                value: &orphaned_s,
                value_color: Some(if report.orphaned_claims_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "dra-kpi-unhealthy",
                label: tr(lang, "dra.unhealthy_devices"),
                value: &unhealthy_s,
                value_color: Some(if report.unhealthy_devices_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: report.unhealthy_devices_count > 0,
            },
            KpiItem {
                key: "dra-kpi-tainted",
                label: tr(lang, "dra.tainted_devices"),
                value: &tainted_s,
                value_color: Some(if report.tainted_devices_count > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: report.tainted_devices_count > 0,
            },
            KpiItem {
                key: "dra-kpi-mig",
                label: tr(lang, "dra.mig_partitions"),
                value: &mig_s,
                value_color: Some(if report.mig_partition_count > 0 {
                    theme.kit.c.info.fg
                } else {
                    k.c.text_muted
                }),
                active: false,
            },
        ],
        theme,
    )
    .key("dra-kpi-strip");
    col_root = col_root.child(kpis);

    // Unified Node Accelerator & DRA Matrix
    let mut matrix = card_shell(theme)
        .key("dra-node-matrix-card")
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
                    text(tr(lang, "dra.matrix_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&report.nodes.len().to_string(), theme)),
        );

    if report.nodes.is_empty() {
        matrix = matrix.child(
            text(tr(lang, "dra.no_accel_nodes"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, node) in report.nodes.iter().enumerate() {
            matrix = matrix
                .child(h_divider(k.c.border_weak))
                .child(render_node_row(node, idx, lang, theme, dispatch));
        }
    }

    col_root.child(matrix)
}

fn render_node_row<S: GuiHost>(
    node: &NodeAcceleratorRow,
    idx: usize,
    lang: Language,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let (h_label, h_glyph, h_colors) = health_meta(lang, node.health, theme);

    let name_el = if let Some(key) = node.node_key.clone() {
        Button::new(node.node_name.clone())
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
            .key(format!("dra-node-btn-{idx}"))
    } else {
        text(node.node_name.clone())
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0)
    };

    let mut chips = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();

    for acc in &node.accelerators {
        chips = chips.child(chip_pill(
            &tr_fmt(
                lang,
                "dra.accel_chip",
                &[
                    ("name", &acc.resource_name),
                    ("req", &acc.requested.to_string()),
                    ("alloc", &acc.allocatable.to_string()),
                    ("cap", &acc.capacity.to_string()),
                ],
            ),
            theme,
        ));
    }

    if node.dra_devices_total > 0 || node.dra_slice_count > 0 {
        chips = chips.child(ds_status_pill(
            &tr_fmt(
                lang,
                "dra.slice_count_chip",
                &[
                    ("alloc", &node.dra_devices_allocated.to_string()),
                    ("total", &node.dra_devices_total.to_string()),
                    ("slices", &node.dra_slice_count.to_string()),
                ],
            ),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
            theme,
        ));
    }

    if node.accelerators.is_empty() && node.dra_devices_total == 0 && node.dra_slice_count == 0 {
        chips = chips.child(chip_pill(tr(lang, "dra.no_accelerators"), theme));
    }

    col()
        .key(format!("dra-node-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .py(4.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(name_el)
                .child(ds_status_pill(h_label, h_glyph, h_colors, theme)),
        )
        .child(chips)
}

fn render_claims<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.claims.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr(ctx.lang, "dra.tab_claims"),
            tr(ctx.lang, "dra.no_claims"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut card = card_shell(theme).key("dra-claims-card").gap(8.0);
    for (idx, claim) in report.claims.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_claim_row(claim, idx, ctx));
    }
    card
}

fn render_claim_row<S: GuiHost>(
    claim: &DraClaimSummary,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let (st_label, st_glyph, st_colors) = claim_state_meta(lang, claim.state, theme);
    let claim_key = claim.key.clone();
    let row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };

    let mut meta = row()
        .w_full()
        .min_w(0.0)
        .min_h(row_h)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(ds_status_pill(st_label, st_glyph, st_colors, theme))
        .child(
            Button::new(claim.name.clone())
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: claim_key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("dra-claim-btn-{idx}")),
        )
        .child(chip_pill(&format!("ns: {}", claim.namespace), theme))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "dra.dev_count",
                &[("count", &claim.device_count.to_string())],
            ),
            theme,
        ));

    if let Some(driver) = &claim.driver {
        meta = meta.child(chip_pill(
            &tr_fmt(lang, "dra.driver_chip", &[("val", driver)]),
            theme,
        ));
    }
    if let Some(pool) = &claim.pool {
        meta = meta.child(chip_pill(
            &tr_fmt(lang, "dra.pool_chip", &[("val", pool)]),
            theme,
        ));
    }
    if let Some(class) = &claim.device_class {
        meta = meta.child(chip_pill(
            &tr_fmt(lang, "dra.class_chip", &[("val", class)]),
            theme,
        ));
    }

    let mut row_col = col()
        .key(format!("dra-claim-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .py(4.0)
        .child(meta);

    if !claim.consumers.is_empty() {
        let mut consumers = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text("reservedFor:")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .shrink_by(0.0),
            );
        for (c_idx, consumer) in claim.consumers.iter().enumerate() {
            let label = format!("{}/{}", consumer.resource, consumer.name);
            if let Some(pod_key) = consumer.pod_key.clone() {
                consumers = consumers.child(
                    Button::new(label)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: pod_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("dra-claim-{idx}-consumer-{c_idx}")),
                );
            } else {
                consumers = consumers.child(chip_pill(&label, theme));
            }
        }
        row_col = row_col.child(consumers);
    }

    row_col
}

fn render_templates<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.templates.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr(ctx.lang, "dra.tab_templates"),
            tr(ctx.lang, "dra.no_templates"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut card = card_shell(theme).key("dra-templates-card").gap(8.0);
    for (idx, tpl) in report.templates.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_template_row(tpl, idx, ctx));
    }
    card
}

fn render_template_row<S: GuiHost>(
    tpl: &DraClaimTemplateSummary,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = tpl.key.clone();

    let mut r = row()
        .key(format!("dra-template-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .py(4.0)
        .child(
            Button::new(tpl.name.clone())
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
                .key(format!("dra-template-btn-{idx}")),
        )
        .child(chip_pill(&format!("ns: {}", tpl.namespace), theme))
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "dra.requests_chip",
                &[("count", &tpl.request_count.to_string())],
            ),
            theme,
        ));

    if let Some(mode) = &tpl.allocation_mode {
        r = r.child(chip_pill(
            &tr_fmt(ctx.lang, "dra.mode_chip", &[("val", mode)]),
            theme,
        ));
    }
    for cls in &tpl.device_classes {
        r = r.child(ds_status_pill(
            cls,
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
            theme,
        ));
    }
    r
}

fn render_classes<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.classes.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr(ctx.lang, "dra.tab_classes"),
            tr(ctx.lang, "dra.no_classes"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut card = card_shell(theme).key("dra-classes-card").gap(8.0);
    for (idx, cls) in report.classes.iter().enumerate() {
        if idx > 0 {
            card = card.child(h_divider(k.c.border_weak));
        }
        card = card.child(render_class_row(cls, idx, ctx));
    }
    card
}

fn render_class_row<S: GuiHost>(
    cls: &DraClassSummary,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let key = cls.key.clone();

    let mut r = row()
        .key(format!("dra-class-row-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .py(4.0)
        .child(
            Button::new(cls.name.clone())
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
                .key(format!("dra-class-btn-{idx}")),
        )
        .child(chip_pill(
            &tr_fmt(
                ctx.lang,
                "dra.selectors_chip",
                &[("count", &cls.selector_count.to_string())],
            ),
            theme,
        ));

    if cls.drivers.is_empty() {
        r = r.child(chip_pill(tr(ctx.lang, "dra.drivers_empty"), theme));
    } else {
        for drv in &cls.drivers {
            r = r.child(ds_status_pill(
                drv,
                StatusGlyph::CirclePartial,
                theme.kit.c.info,
                theme,
            ));
        }
    }
    r
}

fn render_slices<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;

    if report.slices.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr(ctx.lang, "dra.tab_slices"),
            tr(ctx.lang, "dra.no_slices"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut list = col().key("dra-slices-list").w_full().min_w(0.0).gap(8.0);
    for (idx, slice) in report.slices.iter().enumerate() {
        list = list.child(render_slice_card(slice, idx, ctx));
    }
    list
}

fn render_slice_card<S: GuiHost>(
    slice: &DraSliceSummary,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let slice_key = slice.key.clone();

    let node_label = if slice.all_nodes {
        tr(ctx.lang, "dra.all_nodes").to_owned()
    } else {
        slice
            .node_name
            .as_deref()
            .unwrap_or(tr(ctx.lang, "dra.unspecified_node"))
            .to_owned()
    };

    let ratio = if slice.devices_total > 0 {
        (slice.devices_allocated as f32 / slice.devices_total as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(slice.name.clone())
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: slice_key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k)
                .key(format!("dra-slice-btn-{idx}")),
        )
        .child(chip_pill(
            &tr_fmt(ctx.lang, "dra.driver_chip", &[("val", &slice.driver)]),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(ctx.lang, "dra.pool_chip", &[("val", &slice.pool_name)]),
            theme,
        ))
        .child(chip_pill(&node_label, theme))
        .child(spacer())
        .child(
            row()
                .shrink()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(render_alloc_progress_bar(
                    ratio,
                    format!(
                        "{} {}/{}",
                        slice.name, slice.devices_allocated, slice.devices_total
                    ),
                    84.0,
                    theme,
                ))
                .child(
                    text(format!(
                        "{}/{}",
                        slice.devices_allocated, slice.devices_total
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .shrink_by(0.0),
                ),
        );

    let mut card = card_shell(theme)
        .key(format!("dra-slice-card-{idx}"))
        .gap(8.0)
        .child(header);

    let lang = ctx.lang;
    if slice.unhealthy_devices_count > 0
        || slice.tainted_devices_count > 0
        || slice.shared_counter_sets > 0
    {
        let mut p0_strip = row()
            .key(format!("dra-slice-p0-strip-{idx}"))
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        if slice.unhealthy_devices_count > 0 {
            p0_strip = p0_strip.child(ds_status_pill(
                &format!(
                    "{}: {}",
                    tr(lang, "dra.unhealthy_devices"),
                    slice.unhealthy_devices_count
                ),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        }
        if slice.tainted_devices_count > 0 {
            p0_strip = p0_strip.child(ds_status_pill(
                &format!(
                    "{}: {}",
                    tr(lang, "dra.tainted_devices"),
                    slice.tainted_devices_count
                ),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }
        if slice.shared_counter_sets > 0 {
            let label = if lang == Language::En && slice.shared_counter_sets == 1 {
                "1 counter set".to_owned()
            } else {
                tr_fmt(
                    lang,
                    "dra.shared_counter_sets",
                    &[("count", &slice.shared_counter_sets.to_string())],
                )
            };
            p0_strip = p0_strip.child(chip_pill(&label, theme));
        }
        card = card.child(p0_strip);
    }

    if !slice.mig_partitions.is_empty() {
        let mut mig_col = col()
            .key(format!("dra-slice-mig-{idx}"))
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .child(
                text(tr(lang, "dra.mig_partitions"))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        for (m_idx, mig) in slice.mig_partitions.iter().enumerate() {
            mig_col = mig_col.child(render_mig_partition_row(mig, m_idx, lang, theme));
        }
        card = card.child(h_divider(k.c.border_weak)).child(mig_col);
    }

    if !slice.devices.is_empty() {
        let mut dev_wrap = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        let mut detail_rows = col().w_full().min_w(0.0).gap(5.0);
        let mut has_simple = false;
        let mut has_details = false;

        for (d_idx, dev) in slice.devices.iter().enumerate() {
            let base_el = if let Some(claim_key) = dev.allocated_claim_key.clone() {
                let claim_ref = match (&dev.allocated_by_namespace, &dev.allocated_by_claim) {
                    (Some(ns), Some(c)) if !ns.is_empty() => format!("{ns}/{c}"),
                    (_, Some(c)) => c.clone(),
                    _ => tr(lang, "dra.claim_fallback").to_owned(),
                };
                Button::new(format!("{} → {claim_ref}", dev.name))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: claim_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("dra-slice-{idx}-dev-{d_idx}"))
            } else if let Some(c) = &dev.allocated_by_claim {
                ds_status_pill(
                    &format!("{} → {c}", dev.name),
                    StatusGlyph::CircleFilled,
                    theme.k8s.running,
                    theme,
                )
            } else {
                chip_pill(&tr_fmt(lang, "dra.dev_free", &[("name", &dev.name)]), theme)
            };

            if device_has_p0_details(dev) {
                has_details = true;
                let mut dev_row = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(base_el);

                let (h_label, h_glyph, h_colors) = device_health_meta(dev.health, lang, theme);
                dev_row = dev_row.child(ds_status_pill(
                    &format!("{}: {h_label}", tr(lang, "dra.device_health")),
                    h_glyph,
                    h_colors,
                    theme,
                ));

                if let Some(profile) = dev.mig_profile.as_deref().filter(|p| !p.trim().is_empty()) {
                    dev_row = dev_row.child(chip_pill(&format!("MIG: {profile}"), theme));
                }

                if !dev.taints.is_empty() {
                    let mut taints_group = row()
                        .min_w(0.0)
                        .gap(5.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(lang, "dra.device_taints"))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        );
                    for taint in &dev.taints {
                        let label = match taint.value.as_deref().filter(|v| !v.is_empty()) {
                            Some(val) => format!("{}={val}:{}", taint.key, taint.effect),
                            None => format!("{}:{}", taint.key, taint.effect),
                        };
                        let (t_glyph, t_colors) = if taint.effect.eq_ignore_ascii_case("NoExecute")
                        {
                            (StatusGlyph::Diamond, theme.k8s.failed)
                        } else {
                            (StatusGlyph::Triangle, theme.k8s.pending)
                        };
                        taints_group =
                            taints_group.child(ds_status_pill(&label, t_glyph, t_colors, theme));
                    }
                    dev_row = dev_row.child(taints_group);
                }

                let mut dev_col = col()
                    .key(format!("dra-slice-{idx}-dev-detail-{d_idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(3.0)
                    .child(dev_row);

                if let Some(msg) = dev
                    .health_message
                    .as_deref()
                    .filter(|m| !m.trim().is_empty())
                {
                    let msg_color = if dev.health == DraDeviceHealth::Unhealthy {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_muted
                    };
                    dev_col = dev_col.child(
                        text(msg.to_owned())
                            .font(k.ty.small)
                            .color(msg_color)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    );
                }

                detail_rows = detail_rows.child(dev_col);
            } else {
                has_simple = true;
                dev_wrap = dev_wrap.child(base_el);
            }
        }

        card = card.child(h_divider(k.c.border_weak));
        if has_details {
            card = card.child(detail_rows);
        }
        if has_simple {
            card = card.child(dev_wrap);
        }
    }

    card
}

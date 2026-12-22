//! Device Resources Dashboard: Kubernetes DRA (`resource.k8s.io/*`) & multi-vendor GPUs (`:dra`).
//!
//! Provides a unified pane of glass across extended-resource GPUs (NVIDIA, AMD, Intel, Gaudi,
//! Neuron, TPU, MIG) and Dynamic Resource Allocation claims, templates, classes, and slices.

use clustivo_i18n::tr;
use clustivo_types::{
    DeviceResourcesReport, DraClaimState, DraClaimSummary, DraClaimTemplateSummary,
    DraClassSummary, DraSliceSummary, HealthLevel, NodeAcceleratorRow,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::{ActiveView, DeviceResourcesSubTab, GuiAction, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill};

fn is_report_empty(report: &DeviceResourcesReport) -> bool {
    report.nodes.is_empty()
        && report.claims.is_empty()
        && report.templates.is_empty()
        && report.classes.is_empty()
        && report.slices.is_empty()
}

fn health_meta(health: HealthLevel, theme: &ClustivoTheme) -> (&'static str, StateColors) {
    match health {
        HealthLevel::Healthy => ("Healthy", theme.k8s.running),
        HealthLevel::Warning => ("Warning", theme.k8s.pending),
        HealthLevel::Pending => ("Pending", theme.k8s.pending),
        HealthLevel::Error => ("Error", theme.k8s.failed),
        HealthLevel::Unknown => ("Unknown", theme.k8s.neutral),
    }
}

fn claim_state_meta(state: DraClaimState, theme: &ClustivoTheme) -> (&'static str, StateColors) {
    match state {
        DraClaimState::Pending => ("Pending", theme.k8s.pending),
        DraClaimState::Allocated => ("Allocated", theme.kit.c.info),
        DraClaimState::AllocatedInUse => ("In Use", theme.k8s.running),
        DraClaimState::Orphaned => ("Orphaned", theme.k8s.failed),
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
        .and_then(|cs| cs.device_resources.as_ref());

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(gui.active_cluster.is_none())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectDeviceResources);
        })
        .build(k)
        .key("dra-refresh-btn");

    let header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            col()
                .grow(1.0)
                .min_w(180.0)
                .gap(2.0)
                .child(
                    text(tr(lang, "dra.title"))
                        .font(theme.ty_page_title)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text("resource.k8s.io · NVIDIA / AMD / Intel / Gaudi / Neuron / TPU")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        )
        .child(refresh_btn);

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
        return root.child(empty_state(
            tr(lang, "dra.title"),
            "Select a cluster to inspect extended GPUs and Kubernetes DRA resources.",
            theme,
        ));
    }

    let dra_or_gpu = gui.detected_modules().dra_or_gpu;
    let empty_or_missing = report_opt.is_none_or(is_report_empty);

    if !dra_or_gpu && empty_or_missing {
        let open_overview = Button::new(tr(lang, "module.open_overview"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    let Some(report) = report_opt else {
        let empty_cta = Button::new(tr(lang, "shell.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectDeviceResources);
            })
            .build(k)
            .key("dra-empty-refresh-btn");
        return root.child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .center()
                .gap(12.0)
                .child(empty_state(
                    tr(lang, "dra.title"),
                    "No Device Resources snapshot collected yet. Click Refresh to scan accelerators and DRA objects.",
                    theme,
                ))
                .child(empty_cta),
        );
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        meta_strip = meta_strip.child(status_pill(
            &format!("DRA API: {ver}"),
            theme.kit.c.info,
            theme,
        ));
    } else {
        meta_strip = meta_strip.child(chip_pill("DRA API: not detected", theme));
    }
    meta_strip = meta_strip
        .child(chip_pill(&format!("Nodes: {}", report.nodes.len()), theme))
        .child(chip_pill(
            &format!("Slices: {}", report.slices.len()),
            theme,
        ))
        .child(chip_pill(
            &format!("Classes: {}", report.classes.len()),
            theme,
        ));
    if let Some(ns) = &report.namespace {
        meta_strip = meta_strip.child(chip_pill(&format!("ns: {ns}"), theme));
    }
    col_root = col_root.child(card_shell(theme).child(meta_strip));

    // 4 KPI cards
    let gpu_pct = if report.total_gpu_allocatable > 0 {
        format!(
            "{:.0}% requested",
            (report.total_gpu_requested as f64 / report.total_gpu_allocatable as f64) * 100.0
        )
    } else {
        "No extended GPUs".to_owned()
    };
    let dra_pct = if report.total_dra_devices > 0 {
        format!(
            "{:.0}% allocated",
            (report.total_dra_allocated as f64 / report.total_dra_devices as f64) * 100.0
        )
    } else {
        "No DRA devices".to_owned()
    };

    let kpis = row()
        .key("dra-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(render_kpi_card(
            "dra-kpi-gpus",
            tr(lang, "dra.kpi_gpus"),
            &format!(
                "{} / {}",
                report.total_gpu_requested, report.total_gpu_allocatable
            ),
            &gpu_pct,
            if report.total_gpu_allocatable > 0 {
                theme.k8s.running.fg
            } else {
                k.c.text_muted
            },
            theme,
        ))
        .child(render_kpi_card(
            "dra-kpi-devices",
            tr(lang, "dra.kpi_devices"),
            &format!(
                "{} / {}",
                report.total_dra_allocated, report.total_dra_devices
            ),
            &dra_pct,
            if report.total_dra_devices > 0 {
                theme.kit.c.info.fg
            } else {
                k.c.text_muted
            },
            theme,
        ))
        .child(render_kpi_card(
            "dra-kpi-pending",
            tr(lang, "dra.kpi_pending_claims"),
            &report.pending_claims_count.to_string(),
            "awaiting allocation",
            if report.pending_claims_count > 0 {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            },
            theme,
        ))
        .child(render_kpi_card(
            "dra-kpi-orphaned",
            tr(lang, "dra.kpi_orphaned_claims"),
            &report.orphaned_claims_count.to_string(),
            "allocated, no reservedFor",
            if report.orphaned_claims_count > 0 {
                theme.k8s.failed.fg
            } else {
                theme.k8s.running.fg
            },
            theme,
        ));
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
                    text("Node Accelerator & DRA Matrix")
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
            text("No nodes with extended accelerators or DRA slices detected.")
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
                .child(render_node_row(node, idx, theme, dispatch));
        }
    }

    col_root.child(matrix)
}

fn render_node_row<S: GuiHost>(
    node: &NodeAcceleratorRow,
    idx: usize,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let (h_label, h_colors) = health_meta(node.health, theme);

    let name_el = if let Some(key) = node.node_key.clone() {
        Button::new(node.node_name.clone())
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            &format!(
                "{}: {}/{} (cap {})",
                acc.resource_name, acc.requested, acc.allocatable, acc.capacity
            ),
            theme,
        ));
    }

    if node.dra_devices_total > 0 || node.dra_slice_count > 0 {
        chips = chips.child(status_pill(
            &format!(
                "DRA {}/{} · {} slice(s)",
                node.dra_devices_allocated, node.dra_devices_total, node.dra_slice_count
            ),
            theme.kit.c.info,
            theme,
        ));
    }

    if node.accelerators.is_empty() && node.dra_devices_total == 0 && node.dra_slice_count == 0 {
        chips = chips.child(chip_pill("No accelerators", theme));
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
                .child(status_pill(h_label, h_colors, theme)),
        )
        .child(chips)
}

fn render_claims<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.claims.is_empty() {
        return empty_state(
            tr(ctx.lang, "dra.tab_claims"),
            "No resource.k8s.io ResourceClaim objects found in the selected scope.",
            theme,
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
    let dispatch = ctx.dispatch;

    let (st_label, st_colors) = claim_state_meta(claim.state, theme);
    let claim_key = claim.key.clone();

    let mut meta = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(st_label, st_colors, theme))
        .child(
            Button::new(claim.name.clone())
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(chip_pill(&format!("{} dev", claim.device_count), theme));

    if let Some(driver) = &claim.driver {
        meta = meta.child(chip_pill(&format!("driver: {driver}"), theme));
    }
    if let Some(pool) = &claim.pool {
        meta = meta.child(chip_pill(&format!("pool: {pool}"), theme));
    }
    if let Some(class) = &claim.device_class {
        meta = meta.child(chip_pill(&format!("class: {class}"), theme));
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        return empty_state(
            tr(ctx.lang, "dra.tab_templates"),
            "No resource.k8s.io ResourceClaimTemplate objects found.",
            theme,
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            &format!("requests: {}", tpl.request_count),
            theme,
        ));

    if let Some(mode) = &tpl.allocation_mode {
        r = r.child(chip_pill(&format!("mode: {mode}"), theme));
    }
    for cls in &tpl.device_classes {
        r = r.child(status_pill(cls, theme.kit.c.info, theme));
    }
    r
}

fn render_classes<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    if report.classes.is_empty() {
        return empty_state(
            tr(ctx.lang, "dra.tab_classes"),
            "No resource.k8s.io DeviceClass objects found.",
            theme,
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            &format!("selectors: {}", cls.selector_count),
            theme,
        ));

    if cls.drivers.is_empty() {
        r = r.child(chip_pill("drivers: —", theme));
    } else {
        for drv in &cls.drivers {
            r = r.child(status_pill(drv, theme.kit.c.info, theme));
        }
    }
    r
}

fn render_slices<S: GuiHost>(report: &DeviceResourcesReport, ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;

    if report.slices.is_empty() {
        return empty_state(
            tr(ctx.lang, "dra.tab_slices"),
            "No resource.k8s.io ResourceSlice objects found.",
            theme,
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
        "All Nodes".to_owned()
    } else {
        slice
            .node_name
            .as_deref()
            .unwrap_or("Unspecified Node")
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(chip_pill(&format!("driver: {}", slice.driver), theme))
        .child(chip_pill(&format!("pool: {}", slice.pool_name), theme))
        .child(chip_pill(&node_label, theme))
        .child(spacer())
        .child(
            row()
                .shrink()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    el().w(84.0)
                        .shrink_by(0.0)
                        .child(Progress::new(Some(ratio)).label("").build(k)),
                )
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

    if !slice.devices.is_empty() {
        let mut dev_wrap = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        for (d_idx, dev) in slice.devices.iter().enumerate() {
            if let Some(claim_key) = dev.allocated_claim_key.clone() {
                let claim_ref = match (&dev.allocated_by_namespace, &dev.allocated_by_claim) {
                    (Some(ns), Some(c)) if !ns.is_empty() => format!("{ns}/{c}"),
                    (_, Some(c)) => c.clone(),
                    _ => "Claim".to_owned(),
                };
                dev_wrap = dev_wrap.child(
                    Button::new(format!("{} → {claim_ref}", dev.name))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .key(format!("dra-slice-{idx}-dev-{d_idx}")),
                );
            } else if let Some(c) = &dev.allocated_by_claim {
                dev_wrap = dev_wrap.child(status_pill(
                    &format!("{} → {c}", dev.name),
                    theme.k8s.running,
                    theme,
                ));
            } else {
                dev_wrap = dev_wrap.child(chip_pill(&format!("{} (free)", dev.name), theme));
            }
        }
        card = card.child(h_divider(k.c.border_weak)).child(dev_wrap);
    }

    card
}

fn render_kpi_card(
    key: &'static str,
    title: &str,
    primary: &str,
    secondary: &str,
    accent: rune::Color,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    card_shell(theme)
        .key(key)
        .grow(1.0)
        .shrink()
        .min_w(150.0)
        .gap(4.0)
        .child(
            text(title.to_ascii_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(primary)
                .font(theme.ty_mono_num)
                .color(accent)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(secondary)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

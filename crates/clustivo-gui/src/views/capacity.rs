//! Capacity & FinOps Rightsizing Workbench (`F-10.3`, `F-14.1`, `F-14.2`, `F-14.3`):
//! - **Matrix**: collapsible Cluster → NodePool → Node → Pod → Container tree + CSV/JSON export.
//! - **Rightsizing**: VPA & FinOps recommendations with PR-ready YAML Strategic-Merge Patch
//!   preview + Copy, plus PDB & Single-Replica reliability guardrail badges.
//! - **OpenCost**: optional OpenCost `/allocation` breakdown by Namespace/Workload.

use std::cell::Cell;

use clustivo_i18n::{MsgKey, format_bytes, format_millicores, tr, tr_fmt, tr_key};
use clustivo_types::{
    BillingCapacityType, BillingCsvImportRequest, BillingProviderKind, CapacityRow,
    CapacityRowLevel, ClusterConnectionState, CostAttributionSource, Language, LocalPricingConfig,
    RightsizingKind,
};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::components::icon_btn::IconChromeButton;
use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{
    StatusGlyph, rbac_not_visible_badge, status_pill as ds_status_pill,
};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_CAPACITY, ICON_COLLAPSE, ICON_EXPAND};
use crate::state::{CapacitySubTab, GuiAction};
use crate::theme::chrome;
use crate::views::{ViewRenderCtx, card_shell, chip_pill};

thread_local! {
    static CAPACITY_TABLE_VIEW: Cell<bool> = const { Cell::new(false) };
}

fn format_usd_amount(value: f64, decimals: usize) -> String {
    let clamped = if !value.is_finite() || value.abs() < 0.005 {
        0.0
    } else {
        value
    };
    let sign = if clamped < 0.0 { "-" } else { "" };
    let abs = clamped.abs();
    let formatted = format!("{abs:.decimals$}");
    let (int_part, frac_part) = match formatted.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (formatted.as_str(), None),
    };
    let mut with_commas = String::with_capacity(int_part.len() + int_part.len() / 3);
    for (idx, ch) in int_part.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            with_commas.push(',');
        }
        with_commas.push(ch);
    }
    let int_commas: String = with_commas.chars().rev().collect();
    match frac_part {
        Some(f) => format!("{sign}${int_commas}.{f}"),
        None => format!("{sign}${int_commas}"),
    }
}

fn capacity_level_label(level: CapacityRowLevel, lang: Language) -> &'static str {
    match level {
        CapacityRowLevel::Cluster => tr(lang, "enum.capacity.cluster"),
        CapacityRowLevel::NodePool => tr(lang, "enum.capacity.node_pool"),
        CapacityRowLevel::Node => tr(lang, "enum.capacity.node"),
        CapacityRowLevel::Pod => tr(lang, "enum.capacity.pod"),
        CapacityRowLevel::Container => tr(lang, "enum.capacity.container"),
    }
}

fn rightsizing_kind_label(kind: RightsizingKind, lang: Language) -> &'static str {
    match kind {
        RightsizingKind::Idle => tr(lang, "enum.rightsizing.idle"),
        RightsizingKind::Overprovisioned => tr(lang, "enum.rightsizing.overprovisioned"),
        RightsizingKind::OomRisk => tr(lang, "enum.rightsizing.oom_risk"),
        RightsizingKind::MissingRequests => tr(lang, "enum.rightsizing.missing_requests"),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let trailing = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(sub_tab_btn(
            tr(lang, "nav.capacity"),
            CapacitySubTab::Matrix,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "nav.rightsizing"),
            CapacitySubTab::Rightsizing,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "opencost.title"),
            CapacitySubTab::OpenCost,
            ctx,
        ))
        .child(sub_tab_btn(
            tr_key(lang, MsgKey::BillingTabTitle),
            CapacitySubTab::Billing,
            ctx,
        ))
        .child(
            Button::new("CSV")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportCapacity { json: false });
                })
                .build(k),
        )
        .child(
            Button::new("JSON")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportCapacity { json: true });
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshCapacity);
                })
                .build(k),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "nav.capacity"),
            tr(lang, "capacity.subtitle"),
            Some(&ICON_CAPACITY),
            Some(trailing),
            theme,
        ));

    match gui.capacity_sub_tab {
        CapacitySubTab::Matrix => {
            content = render_matrix(content, ctx);
        }
        CapacitySubTab::Rightsizing => {
            content = render_rightsizing(content, ctx);
        }
        CapacitySubTab::OpenCost => {
            content = render_opencost(content, ctx);
        }
        CapacitySubTab::Billing => {
            content = render_billing(content, ctx);
        }
    }

    // F-21.3: Stranded Capacity & Scheduling Blockers card
    content = render_stranded_capacity_card(content, ctx);
    // F-22.1: AI / LLM Workloads & Idle GPUs card
    content = render_ai_workloads_card(content, ctx);

    col()
        .key("capacity-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

fn sub_tab_btn<S: GuiHost>(label: &str, tab: CapacitySubTab, ctx: &ViewRenderCtx<'_, S>) -> El {
    let active = ctx.gui.capacity_sub_tab == tab;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetCapacitySubTab(tab));
        })
        .build(&ctx.theme.kit)
}

fn render_matrix<S: GuiHost>(mut content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let is_connecting = gui
        .active_cluster_state()
        .is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    if gui.capacity_rows.is_empty() {
        if is_connecting {
            return content.child(skeleton_table_rows(
                6,
                ctx.reduced_motion,
                theme,
                tr(lang, "capacity.computing"),
            ));
        }
        return content.child(empty_state_with_action(
            Some(&ICON_CAPACITY),
            tr(lang, "capacity.empty_title"),
            tr(lang, "capacity.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshCapacity);
            }),
        ));
    }

    let overprov = select_overprovisioned_savings_rows(&gui.capacity_rows);
    let oom_risks: Vec<&CapacityRow> = gui
        .capacity_rows
        .iter()
        .filter(|r| r.level == CapacityRowLevel::Pod && r.oom_risk_warning)
        .collect();
    let oom_risk_count = if oom_risks.is_empty()
        && !gui
            .capacity_rows
            .iter()
            .any(|r| r.level == CapacityRowLevel::Pod)
    {
        gui.capacity_rows
            .iter()
            .filter(|r| r.oom_risk_warning)
            .count()
    } else {
        oom_risks.len()
    };
    let est_monthly_savings = estimate_matrix_monthly_savings_usd(&overprov, &gui.config.pricing);
    let savings_label = if est_monthly_savings >= 100.0 {
        format!("~{}/mo", format_usd_amount(est_monthly_savings, 0))
    } else {
        format!("~{}/mo", format_usd_amount(est_monthly_savings, 2))
    };

    let tracked_s = gui.capacity_rows.len().to_string();
    let overprov_s = overprov.len().to_string();
    let oom_s = oom_risk_count.to_string();
    content = content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "capacity-kpi-tracked",
                    label: tr(lang, "capacity.kpi_tracked"),
                    value: &tracked_s,
                    value_color: Some(k.c.info.fg),
                    active: false,
                },
                KpiItem {
                    key: "capacity-kpi-overprov",
                    label: tr(lang, "capacity.kpi_overprov"),
                    value: &overprov_s,
                    value_color: Some(theme.k8s.pending.fg),
                    active: false,
                },
                KpiItem {
                    key: "capacity-kpi-oom",
                    label: tr(lang, "capacity.kpi_oom_risk"),
                    value: &oom_s,
                    value_color: Some(theme.k8s.failed.fg),
                    active: false,
                },
                KpiItem {
                    key: "capacity-kpi-savings",
                    label: tr(lang, "capacity.kpi_savings"),
                    value: &savings_label,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
            ],
            theme,
        )
        .key("capacity-kpi-strip"),
    );

    let levels = [
        (None, tr(lang, "timeline.filter_all")),
        (
            Some(CapacityRowLevel::Cluster),
            tr(lang, "enum.capacity.cluster"),
        ),
        (
            Some(CapacityRowLevel::NodePool),
            tr(lang, "enum.capacity.node_pool"),
        ),
        (Some(CapacityRowLevel::Node), tr(lang, "enum.capacity.node")),
        (Some(CapacityRowLevel::Pod), tr(lang, "enum.capacity.pod")),
        (
            Some(CapacityRowLevel::Container),
            tr(lang, "enum.capacity.container"),
        ),
    ];
    let mut filter_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for (lvl, label) in levels {
        let active = gui.capacity_level_filter == lvl;
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCapacityLevelFilter(lvl));
                })
                .build(k),
        );
    }
    let collapsible_parent_ids: Vec<String> = gui
        .capacity_rows
        .iter()
        .filter(|row| {
            gui.capacity_rows
                .iter()
                .any(|other| other.parent_id.as_deref() == Some(row.id.as_str()))
        })
        .map(|row| row.id.clone())
        .collect();
    let collapse_ids_click = collapsible_parent_ids.clone();

    let table_view = CAPACITY_TABLE_VIEW.with(Cell::get);
    filter_bar = filter_bar
        .child(
            Button::new(tr(lang, "common.expand_all"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().capacity_collapsed_ids.clear();
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("capacity-expand-all-btn"),
        )
        .child(
            Button::new(tr(lang, "common.collapse_all"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(collapsible_parent_ids.is_empty())
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    let set = &mut s.gui_mut().capacity_collapsed_ids;
                    set.clear();
                    for id in &collapse_ids_click {
                        set.insert(id.clone());
                    }
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("capacity-collapse-all-btn"),
        )
        .child(spacer())
        .child(
            row()
                .key("capacity-view-mode-toggle")
                .shrink_by(0.0)
                .gap(2.0)
                .padding(2.0)
                .radius(6.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_muted)
                .center_y()
                .child(
                    Button::new(tr(lang, "common.bars_view"))
                        .variant(if !table_view {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            CAPACITY_TABLE_VIEW.with(|c| c.set(false));
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key("capacity-mode-bars-btn"),
                )
                .child(
                    Button::new(tr(lang, "catalog.view_table"))
                        .variant(if table_view {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            CAPACITY_TABLE_VIEW.with(|c| c.set(true));
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key("capacity-mode-table-btn"),
                ),
        )
        .child(legend_swatch(
            tr(lang, "capacity.legend_actual"),
            theme.k8s.running.fg,
            theme,
        ))
        .child(legend_swatch(
            tr(lang, "capacity.legend_requests"),
            k.c.text_accent,
            theme,
        ))
        .child(legend_swatch(
            tr(lang, "capacity.legend_limits"),
            theme.k8s.pending.fg,
            theme,
        ));
    content = content.child(filter_bar);

    // Filter out rows whose ancestor ID is collapsed
    let hidden_ids = &gui.capacity_collapsed_ids;
    let by_id: std::collections::HashMap<&str, Option<&str>> = gui
        .capacity_rows
        .iter()
        .map(|r| (r.id.as_str(), r.parent_id.as_deref()))
        .collect();
    let is_ancestor_collapsed = |row: &CapacityRow| -> bool {
        let mut cur = row.parent_id.as_deref();
        let mut guard = 0usize;
        while let Some(pid) = cur {
            if hidden_ids.contains(pid) {
                return true;
            }
            cur = by_id.get(pid).copied().flatten();
            guard += 1;
            if guard > 16 {
                break;
            }
        }
        false
    };

    let visible_rows: Vec<&CapacityRow> = gui
        .capacity_rows
        .iter()
        .filter(|r| {
            gui.capacity_level_filter.is_none_or(|l| r.level == l) && !is_ancestor_collapsed(r)
        })
        .collect();

    if table_view {
        let hdr_h = if theme.dense {
            chrome::TABLE_HEADER_H_DENSE
        } else {
            chrome::TABLE_HEADER_H
        };
        let row_h = if theme.dense {
            chrome::TABLE_ROW_H_DENSE
        } else {
            chrome::TABLE_ROW_H
        };
        let mut table_card = card_shell(theme)
            .key("capacity-accessible-table")
            .gap(4.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .min_h(hdr_h)
                    .px(8.0)
                    .gap(8.0)
                    .center_y()
                    .fill(k.c.layer_02)
                    .radius(4.0)
                    .child(
                        text(tr(lang, "capacity.col_entity"))
                            .grow(2.0)
                            .min_w(120.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    )
                    .child(
                        text(tr(lang, "capacity.col_level"))
                            .w(88.0)
                            .shrink_by(0.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    )
                    .child(
                        text(tr(lang, "capacity.col_cpu_triplet"))
                            .grow(1.4)
                            .min_w(120.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    )
                    .child(
                        text(tr(lang, "capacity.col_mem_triplet"))
                            .grow(1.4)
                            .min_w(120.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    )
                    .child(
                        text(tr(lang, "common.kpi_status"))
                            .w(116.0)
                            .shrink_by(0.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    ),
            );
        for cap in visible_rows {
            let cpu_actual = cap.cpu_usage_m.unwrap_or(0);
            let mem_actual = cap.mem_usage_bytes.unwrap_or(0);
            let status_el = if cap.oom_risk_warning {
                ds_status_pill(
                    tr(lang, "capacity.status_oom_risk"),
                    StatusGlyph::Diamond,
                    theme.k8s.failed,
                    theme,
                )
            } else if cap.overprovisioned_warning {
                ds_status_pill(
                    tr(lang, "capacity.status_overprov"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                )
            } else {
                ds_status_pill(
                    tr(lang, "autoscaling.status_healthy"),
                    StatusGlyph::CircleFilled,
                    theme.k8s.running,
                    theme,
                )
            };
            table_card = table_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .min_h(row_h)
                    .px(8.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .radius(4.0)
                    .fill(k.c.bg_base)
                    .border(1.0, k.c.border_muted)
                    .child(
                        text(cap.name.clone())
                            .grow(2.0)
                            .min_w(120.0)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink(),
                    )
                    .child(
                        el().w(88.0)
                            .shrink_by(0.0)
                            .child(chip_pill(capacity_level_label(cap.level, lang), theme)),
                    )
                    .child(
                        text(format!(
                            "{} / {} / {}",
                            format_millicores(lang, cpu_actual),
                            format_millicores(lang, cap.cpu_request_m),
                            format_millicores(lang, cap.cpu_limit_m),
                        ))
                        .grow(1.4)
                        .min_w(120.0)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                    )
                    .child(
                        text(format!(
                            "{} / {} / {}",
                            format_bytes(lang, mem_actual),
                            format_bytes(lang, cap.mem_request_bytes),
                            format_bytes(lang, cap.mem_limit_bytes),
                        ))
                        .grow(1.4)
                        .min_w(120.0)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink(),
                    )
                    .child(el().w(116.0).shrink_by(0.0).child(status_el)),
            );
        }
        return content.child(table_card);
    }

    for cap in visible_rows {
        let indent = (cap.depth as f32 * 16.0).min(64.0);
        let has_children = gui
            .capacity_rows
            .iter()
            .any(|other| other.parent_id.as_deref() == Some(cap.id.as_str()));
        let collapsed = hidden_ids.contains(&cap.id);
        let toggle_id = cap.id.clone();

        let cpu_base = cap
            .cpu_allocatable_m
            .unwrap_or(cap.cpu_limit_m.max(cap.cpu_request_m).max(1000))
            .max(1);
        let cpu_actual = cap.cpu_usage_m.unwrap_or(0);
        let mem_base = cap
            .mem_allocatable_bytes
            .unwrap_or(
                cap.mem_limit_bytes
                    .max(cap.mem_request_bytes)
                    .max(1_073_741_824),
            )
            .max(1);
        let mem_actual = cap.mem_usage_bytes.unwrap_or(0);

        let mut header = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        if has_children {
            let toggle_icon = if collapsed {
                &ICON_COLLAPSE
            } else {
                &ICON_EXPAND
            };
            header = header.child(
                IconChromeButton::new(
                    format!("capacity-toggle-{}", cap.id),
                    toggle_icon,
                    if collapsed {
                        tr_fmt(lang, "capacity.expand_node", &[("name", &cap.name)])
                    } else {
                        tr_fmt(lang, "capacity.collapse_node", &[("name", &cap.name)])
                    },
                    theme,
                )
                .box_size(24.0)
                .icon_size(14.0)
                .build(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleCapacityCollapsed(toggle_id.clone()));
                }),
            );
        }
        header = header
            .child(chip_pill(capacity_level_label(cap.level, lang), theme))
            .child(
                text(cap.name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(120.0),
            );
        if cap.pod_count > 0 {
            header = header.child(chip_pill(
                &match cap.pod_capacity {
                    Some(max) => tr_fmt(
                        lang,
                        "capacity.pods_ratio",
                        &[
                            ("count", &cap.pod_count.to_string()),
                            ("max", &max.to_string()),
                        ],
                    ),
                    None => tr_fmt(
                        lang,
                        "capacity.pods_count",
                        &[("count", &cap.pod_count.to_string())],
                    ),
                },
                theme,
            ));
        }
        if let Some(gpus) = cap.gpu_count
            && gpus > 0
        {
            header = header.child(chip_pill(
                &tr_fmt(lang, "capacity.gpus_count", &[("count", &gpus.to_string())]),
                theme,
            ));
        }
        if let Some(cpu_alloc) = cap.cpu_allocatable_m.filter(|&v| v > 0) {
            let pct_alloc = (cap.cpu_request_m as f64 / cpu_alloc as f64) * 100.0;
            let headroom = cpu_alloc.saturating_sub(cap.cpu_request_m);
            header = header
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "capacity.cpu_pct_alloc",
                        &[("pct", &format!("{pct_alloc:.0}"))],
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "capacity.cpu_headroom",
                        &[("val", &format_millicores(lang, headroom))],
                    ),
                    theme,
                ));
        }
        if let Some(mem_alloc) = cap.mem_allocatable_bytes.filter(|&v| v > 0) {
            let pct_alloc = (cap.mem_request_bytes as f64 / mem_alloc as f64) * 100.0;
            let headroom = mem_alloc.saturating_sub(cap.mem_request_bytes);
            header = header
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "capacity.mem_pct_alloc",
                        &[("pct", &format!("{pct_alloc:.0}"))],
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "capacity.mem_headroom",
                        &[("val", &format_bytes(lang, headroom))],
                    ),
                    theme,
                ));
        }
        if cap.oom_risk_warning {
            header = header.child(ds_status_pill(
                tr(lang, "capacity.status_oom_risk"),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        } else if cap.overprovisioned_warning {
            header = header.child(ds_status_pill(
                tr(lang, "capacity.status_overprov"),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }

        let bars = row()
            .w_full()
            .min_w(0.0)
            .gap(14.0)
            .flex_wrap()
            .shrink()
            .child(stacked_metric_bar(
                "CPU",
                cpu_actual as f32 / cpu_base as f32,
                cap.cpu_request_m as f32 / cpu_base as f32,
                cap.cpu_limit_m as f32 / cpu_base as f32,
                &tr_fmt(
                    lang,
                    "capacity.bar_detail",
                    &[
                        ("act", &format_millicores(lang, cpu_actual)),
                        ("req", &format_millicores(lang, cap.cpu_request_m)),
                        ("lim", &format_millicores(lang, cap.cpu_limit_m)),
                    ],
                ),
                theme,
            ))
            .child(stacked_metric_bar(
                "MEM",
                mem_actual as f32 / mem_base as f32,
                cap.mem_request_bytes as f32 / mem_base as f32,
                cap.mem_limit_bytes as f32 / mem_base as f32,
                &tr_fmt(
                    lang,
                    "capacity.bar_detail",
                    &[
                        ("act", &format_bytes(lang, mem_actual)),
                        ("req", &format_bytes(lang, cap.mem_request_bytes)),
                        ("lim", &format_bytes(lang, cap.mem_limit_bytes)),
                    ],
                ),
                theme,
            ));

        content = content.child(
            card_shell(theme)
                .pl(indent + 12.0)
                .gap(6.0)
                .child(header)
                .child(bars),
        );
    }

    content
}

fn render_rightsizing<S: GuiHost>(mut content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let recs = gui
        .active_cluster_state()
        .map(|c| c.rightsizing.as_slice())
        .unwrap_or(&[]);

    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(ctx.lang, "rightsizing.title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new(tr(ctx.lang, "capacity.compute_rightsizing"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ComputeRightsizing);
                    })
                    .build(k),
            ),
    );

    if recs.is_empty() {
        return content.child(empty_state_with_action(
            Some(&ICON_CAPACITY),
            tr(ctx.lang, "capacity.no_rightsizing_title"),
            tr(ctx.lang, "capacity.no_rightsizing_detail"),
            Some(tr(ctx.lang, "capacity.compute_rightsizing")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ComputeRightsizing);
            }),
        ));
    }

    for rec in recs {
        let patch_yaml = rec
            .patch_yaml
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let (badge_glyph, badge_colors) = match rec.kind {
            RightsizingKind::OomRisk => (StatusGlyph::Diamond, theme.k8s.failed),
            RightsizingKind::Overprovisioned | RightsizingKind::Idle => {
                (StatusGlyph::Triangle, theme.k8s.pending)
            }
            RightsizingKind::MissingRequests => (StatusGlyph::CircleDashed, theme.k8s.neutral),
        };
        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(ds_status_pill(
                rightsizing_kind_label(rec.kind, ctx.lang),
                badge_glyph,
                badge_colors,
                theme,
            ))
            .child(
                text(format!("{}/{}", rec.namespace, rec.pod_name))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .min_w(120.0),
            )
            .child(chip_pill(
                &format!("~${:.2}/mo", rec.estimated_monthly_savings_usd),
                theme,
            ));
        if rec.single_replica_risk {
            hdr = hdr.child(ds_status_pill(
                tr(ctx.lang, "capacity.single_replica_risk"),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        }
        if rec.pdb_protected {
            hdr = hdr.child(ds_status_pill(
                tr(ctx.lang, "capacity.pdb_protected"),
                StatusGlyph::CircleFilled,
                theme.k8s.running,
                theme,
            ));
        } else {
            hdr = hdr.child(chip_pill(tr(ctx.lang, "capacity.no_pdb"), theme));
        }
        if rec.estimated {
            hdr = hdr.child(chip_pill(tr(ctx.lang, "finops.estimated_badge"), theme));
        }

        let patch_footer = if let Some(yaml) = patch_yaml {
            let patch_preview = yaml.clone();
            let patch_copy = yaml;
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(
                    Button::new(tr(ctx.lang, "capacity.preview_patch"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SelectRightsizingPatch(Some(patch_preview.clone())),
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(ctx.lang, "rightsizing.copy_patch"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: tr(
                                        s.gui().config.language,
                                        "capacity.rightsizing_patch_label",
                                    )
                                    .to_owned(),
                                    text: patch_copy.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k),
                )
        } else {
            // Explicit immutability note when workload has no mutable controller patch (`T4-31`).
            row()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(5.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(theme.k8s.neutral.bg)
                .border(1.0, theme.k8s.neutral.border)
                .child(ds_status_pill(
                    tr(ctx.lang, "capacity.immutable_workload"),
                    StatusGlyph::CircleDashed,
                    theme.k8s.neutral,
                    theme,
                ))
                .child(
                    text(tr(ctx.lang, "capacity.immutable_detail"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(160.0),
                )
        };

        content = content.child(
            card_shell(theme)
                .gap(6.0)
                .child(hdr)
                .child(
                    text(rec.summary.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(patch_footer),
        );
    }

    if let Some(yaml) = &gui.selected_rightsizing_patch {
        content = content.child(
            card_shell(theme)
                .gap(6.0)
                .child(
                    text(tr(ctx.lang, "capacity.patch_yaml_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(
                    CodeView::new(yaml)
                        .language("yaml")
                        .line_numbers(true)
                        .build(k),
                ),
        );
    }

    content
}

fn render_opencost<S: GuiHost>(mut content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let allocs = gui
        .active_cluster_state()
        .map(|c| c.opencost_allocations.as_slice())
        .unwrap_or(&[]);

    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(ctx.lang, "opencost.title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new(tr(ctx.lang, "capacity.fetch_opencost"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::FetchOpenCostAllocation);
                    })
                    .build(k),
            ),
    );

    if allocs.is_empty() {
        return content.child(empty_state_with_action(
            Some(&ICON_CAPACITY),
            tr(ctx.lang, "capacity.no_opencost_title"),
            tr(ctx.lang, "capacity.no_opencost_detail"),
            Some(tr(ctx.lang, "capacity.fetch_opencost")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::FetchOpenCostAllocation);
            }),
        ));
    }

    for a in allocs {
        // BUG-16 (Part 3): Surface OpenCost/Kubecost GPU, Network, and Efficiency % chips
        // whenever present in the allocation breakdown so Total is fully explained.
        let mut alloc_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(a.name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .grow(1.0)
                    .min_w(120.0),
            )
            .child(chip_pill(&format!("CPU ${:.2}", a.cpu_cost_usd), theme))
            .child(chip_pill(&format!("RAM ${:.2}", a.ram_cost_usd), theme))
            .child(chip_pill(&format!("PV ${:.2}", a.pv_cost_usd), theme));

        if a.gpu_cost_usd > 0.0 {
            alloc_row = alloc_row.child(ds_status_pill(
                &format!("GPU ${:.2}", a.gpu_cost_usd),
                StatusGlyph::CirclePartial,
                theme.kit.c.info,
                theme,
            ));
        }
        if a.network_cost_usd > 0.0 {
            alloc_row =
                alloc_row.child(chip_pill(&format!("Net ${:.2}", a.network_cost_usd), theme));
        }
        if let Some(eff) = a.efficiency.filter(|v| v.is_finite() && *v >= 0.0) {
            let eff_pct = if eff <= 1.0 { eff * 100.0 } else { eff };
            let (eff_glyph, eff_colors) = if eff_pct >= 60.0 {
                (StatusGlyph::CircleFilled, theme.k8s.running)
            } else if eff_pct >= 30.0 {
                (StatusGlyph::Triangle, theme.k8s.pending)
            } else {
                (StatusGlyph::Diamond, theme.k8s.failed)
            };
            alloc_row = alloc_row.child(ds_status_pill(
                &tr_fmt(
                    ctx.lang,
                    "capacity.eff_pct",
                    &[("pct", &format!("{eff_pct:.0}"))],
                ),
                eff_glyph,
                eff_colors,
                theme,
            ));
        }

        alloc_row = alloc_row
            .child(ds_status_pill(
                &format!("Total ${:.2}", a.total_cost_usd),
                StatusGlyph::CircleFilled,
                theme.k8s.running,
                theme,
            ))
            .child(if a.estimated {
                chip_pill(tr(ctx.lang, "finops.estimated_badge"), theme)
            } else {
                chip_pill("OpenCost", theme)
            });

        content = content.child(card_shell(theme).child(alloc_row));
    }

    content
}

fn billing_provider_label(provider: BillingProviderKind, lang: Language) -> &'static str {
    match provider {
        BillingProviderKind::AutoDetect => tr_key(lang, MsgKey::BillingProviderAuto),
        BillingProviderKind::AwsCur => tr_key(lang, MsgKey::BillingProviderAws),
        BillingProviderKind::GcpBilling => tr_key(lang, MsgKey::BillingProviderGcp),
        BillingProviderKind::AzureCost => tr_key(lang, MsgKey::BillingProviderAzure),
        BillingProviderKind::Generic => tr_key(lang, MsgKey::BillingProviderGeneric),
    }
}

fn billing_capacity_tier_label(tier: BillingCapacityType) -> &'static str {
    match tier {
        BillingCapacityType::OnDemand => "On-Demand",
        BillingCapacityType::Spot => "Spot",
        BillingCapacityType::ReservedOrSavingsPlan => "Reserved / SP",
        BillingCapacityType::Unknown => "Unknown",
    }
}

fn render_billing<S: GuiHost>(mut content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Header row with 100% Offline badge
    content = content.child(
        col()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr_key(lang, MsgKey::BillingTabTitle))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(ds_status_pill(
                        tr_key(lang, MsgKey::BillingOfflineBadge),
                        StatusGlyph::CircleFilled,
                        theme.k8s.running,
                        theme,
                    )),
            )
            .child(
                text(tr_key(lang, MsgKey::BillingSubtitle))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
    );

    // Provider selector row
    let mut provider_row = row()
        .key("capacity-billing-provider-row")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for prov in [
        BillingProviderKind::AutoDetect,
        BillingProviderKind::AwsCur,
        BillingProviderKind::GcpBilling,
        BillingProviderKind::AzureCost,
        BillingProviderKind::Generic,
    ] {
        let active = gui.billing_provider_hint == prov;
        provider_row = provider_row.child(
            Button::new(billing_provider_label(prov, lang))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetBillingProviderHint(prov));
                })
                .build(k)
                .key(format!("capacity-billing-provider-{prov:?}")),
        );
    }

    // Import CSV Card
    let mut import_card = card_shell(theme)
        .key("capacity-billing-import-card")
        .gap(8.0)
        .child(
            text(tr_key(lang, MsgKey::BillingImportCardTitle))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(provider_row)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.billing_csv_path_edit)
                        .placeholder(tr_key(lang, MsgKey::BillingCsvPathPlaceholder))
                        .label(tr_key(lang, MsgKey::BillingCsvPathPlaceholder))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.billing_csv_path_edit)
                        .build(k)
                        .grow(1.8)
                        .min_w(200.0),
                )
                .child(
                    TextInput::new(&gui.widgets.billing_csv_label_edit)
                        .placeholder(tr_key(lang, MsgKey::BillingLabelPlaceholder))
                        .label(tr_key(lang, MsgKey::BillingLabelPlaceholder))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.billing_csv_label_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(160.0),
                )
                .child({
                    let import_path_empty =
                        gui.widgets.billing_csv_path_edit.text.trim().is_empty()
                            && gui.billing_csv_path.trim().is_empty();
                    Button::new(tr_key(lang, MsgKey::BillingImportBtn))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(gui.billing_loading || import_path_empty)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let path_edit =
                                s.gui().widgets.billing_csv_path_edit.text.trim().to_owned();
                            let file_path = if path_edit.is_empty() {
                                s.gui().billing_csv_path.trim().to_owned()
                            } else {
                                path_edit
                            };
                            if file_path.is_empty() {
                                s.gui_mut().billing_error =
                                    Some(tr_key(lang, MsgKey::BillingEmptyPathError).to_owned());
                                s.gui_mut().bump_revision();
                            } else {
                                let label_raw = s
                                    .gui()
                                    .widgets
                                    .billing_csv_label_edit
                                    .text
                                    .trim()
                                    .to_owned();
                                let label = (!label_raw.is_empty()).then_some(label_raw);
                                let provider_hint = s.gui().billing_provider_hint;
                                let cluster_id = s.gui().active_cluster.clone();
                                dispatch(s, tx, GuiAction::SetBillingCsvPath(file_path.clone()));
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ImportCloudBillingCsv(BillingCsvImportRequest {
                                        file_path,
                                        provider_hint,
                                        label,
                                        cluster_id,
                                    }),
                                );
                            }
                        })
                        .build(k)
                        .key("capacity-billing-import-btn")
                })
                .child(
                    Button::new(tr(lang, "shell.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(gui.billing_loading)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ListBillingImports);
                        })
                        .build(k)
                        .key("capacity-billing-list-btn"),
                ),
        );

    if let Some(err) = gui.billing_error.as_deref() {
        import_card = import_card.child(
            row()
                .key("capacity-billing-error")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .radius(6.0)
                .fill(theme.k8s.failed.bg)
                .border(1.0, theme.k8s.failed.border)
                .child(
                    text(err)
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }
    content = content.child(import_card);

    // Saved Imports History
    if !gui.billing_imports.is_empty() {
        let mut history_card = card_shell(theme)
            .key("capacity-billing-history-card")
            .gap(6.0)
            .child(
                text(format!(
                    "{} ({})",
                    tr_key(lang, MsgKey::BillingImportHistory),
                    gui.billing_imports.len()
                ))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
            );
        for (idx, imp) in gui.billing_imports.iter().enumerate() {
            let rec_id = imp.import_id.clone();
            let del_id = imp.import_id.clone();
            let active = gui
                .billing_report
                .as_ref()
                .is_some_and(|r| r.summary.import_id == imp.import_id);
            history_card = history_card.child(
                row()
                    .key(format!("capacity-billing-history-row-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .radius(6.0)
                    .fill(if active { k.c.layer_02 } else { k.c.bg_base })
                    .border(1.0, k.c.border_weak)
                    .child(chip_pill(billing_provider_label(imp.provider, lang), theme))
                    .child(
                        text(imp.label.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(imp.source_filename.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(100.0),
                    )
                    .child(chip_pill(
                        &format_usd_amount(imp.total_billed_usd, 2),
                        theme,
                    ))
                    .child(
                        Button::new(tr_key(lang, MsgKey::BillingActionReconcile))
                            .variant(if active {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ReconcileBillingImport {
                                        import_id: rec_id.clone(),
                                        cluster_id: s.gui().active_cluster.clone(),
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("capacity-billing-reconcile-{idx}")),
                    )
                    .child(
                        Button::new(tr_key(lang, MsgKey::BillingDeleteImportBtn))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::DeleteBillingImport {
                                        import_id: del_id.clone(),
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("capacity-billing-delete-{idx}")),
                    ),
            );
        }
        content = content.child(history_card);
    }

    let Some(report) = gui.billing_report.as_ref() else {
        return content.child(
            card_shell(theme).key("capacity-billing-empty-card").child(
                text(tr_key(lang, MsgKey::BillingEmptyState))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    };

    // Export / Calibrate actions bar
    let has_calibrated = report.calibrated_pricing.is_some();
    let export_path_empty = gui.widgets.billing_export_path_edit.text.trim().is_empty();
    content = content.child(
        card_shell(theme)
            .key("capacity-billing-actions-card")
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(ds_status_pill(
                        tr_key(lang, MsgKey::BillingReconciledBadge),
                        StatusGlyph::CircleFilled,
                        theme.k8s.running,
                        theme,
                    ))
                    .child(chip_pill(
                        billing_provider_label(report.summary.provider, lang),
                        theme,
                    ))
                    .child(
                        TextInput::new(&gui.widgets.billing_export_path_edit)
                            .placeholder("/path/to/reconciled-billing.csv")
                            .label(tr_key(lang, MsgKey::BillingExportCsvBtn))
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.billing_export_path_edit)
                            .build(k)
                            .grow(1.4)
                            .min_w(180.0),
                    )
                    .child(
                        Button::new(tr_key(lang, MsgKey::BillingExportCsvBtn))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(export_path_empty)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                let out = s
                                    .gui()
                                    .widgets
                                    .billing_export_path_edit
                                    .text
                                    .trim()
                                    .to_owned();
                                if out.is_empty() {
                                    s.gui_mut().billing_error = Some(
                                        tr_key(lang, MsgKey::BillingEmptyPathError).to_owned(),
                                    );
                                    s.gui_mut().bump_revision();
                                } else {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::ExportBillingReconciliationCsv {
                                            output_path: out,
                                        },
                                    );
                                }
                            })
                            .build(k)
                            .key("capacity-billing-export-btn"),
                    )
                    .child(
                        Button::new(tr_key(lang, MsgKey::BillingApplyCalibratedBtn))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .disabled(!has_calibrated)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ApplyCalibratedBillingPricing);
                            })
                            .build(k)
                            .key("capacity-billing-apply-calibrated-btn"),
                    ),
            ),
    );

    // KPI strip: Billed vs Tagged vs Orphan vs Variance
    let total_est: f64 = report.namespace_rows.iter().map(|r| r.estimated_usd).sum();
    let total_billed_ns: f64 = report.namespace_rows.iter().map(|r| r.billed_usd).sum();
    let delta = total_billed_ns - total_est;
    let delta_str = if delta.abs() < 0.005 {
        format_usd_amount(0.0, 2)
    } else if delta > 0.0 {
        format!("+{}", format_usd_amount(delta, 2))
    } else {
        format_usd_amount(delta, 2)
    };
    let total_billed_s = format_usd_amount(report.summary.total_billed_usd, 2);
    let tagged_s = format_usd_amount(report.summary.tagged_billed_usd, 2);
    let orphan_s = format_usd_amount(report.summary.untagged_or_orphan_usd, 2);
    content = content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "billing-kpi-total",
                    label: tr_key(lang, MsgKey::BillingKpiTotalBilled),
                    value: &total_billed_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "billing-kpi-tagged",
                    label: tr_key(lang, MsgKey::BillingKpiTaggedSpend),
                    value: &tagged_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
                KpiItem {
                    key: "billing-kpi-orphan",
                    label: tr_key(lang, MsgKey::BillingKpiOrphanSpend),
                    value: &orphan_s,
                    value_color: Some(if report.summary.untagged_or_orphan_usd > 0.0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: report.summary.untagged_or_orphan_usd > 0.0,
                },
                KpiItem {
                    key: "billing-kpi-variance",
                    label: tr_key(lang, MsgKey::BillingKpiVariance),
                    value: &delta_str,
                    value_color: Some(if delta > 0.0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
            ],
            theme,
        )
        .key("capacity-billing-kpi-strip"),
    );

    if !report.warnings.is_empty() {
        let mut warn_card = card_shell(theme)
            .key("capacity-billing-warnings-card")
            .gap(4.0);
        for w in report.warnings.iter().take(6) {
            warn_card = warn_card.child(
                text(w.clone())
                    .font(k.ty.small)
                    .color(theme.k8s.pending.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        content = content.child(warn_card);
    }

    // Namespace Reconciliation Table
    let mut ns_card = card_shell(theme)
        .key("capacity-billing-namespaces-card")
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr_key(lang, MsgKey::BillingSectionNamespaceReconciliation))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&report.namespace_rows.len().to_string(), theme)),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(5.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .radius(4.0)
                .fill(k.c.layer_02)
                .child(
                    text(tr_key(lang, MsgKey::BillingColNamespace))
                        .grow(1.6)
                        .min_w(110.0)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    text(tr_key(lang, MsgKey::BillingColBilled))
                        .w(96.0)
                        .shrink_by(0.0)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    text(tr_key(lang, MsgKey::BillingColEstimated))
                        .w(104.0)
                        .shrink_by(0.0)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    text(tr_key(lang, MsgKey::BillingColVariance))
                        .w(120.0)
                        .shrink_by(0.0)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    text(tr_key(lang, MsgKey::BillingColSource))
                        .w(150.0)
                        .shrink_by(0.0)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate(),
                ),
        );
    for (idx, r) in report.namespace_rows.iter().take(100).enumerate() {
        let var_text = match r.variance_pct {
            Some(pct) => format!("{:+.2} ({pct:+.1}%)", r.variance_usd),
            None => format!("{:+.2}", r.variance_usd),
        };
        let source_pill = match r.attribution_source {
            CostAttributionSource::ReconciledLocalCsv => ds_status_pill(
                tr_key(lang, MsgKey::BillingReconciledBadge),
                StatusGlyph::CircleFilled,
                theme.k8s.running,
                theme,
            ),
            CostAttributionSource::OpenCostLive => {
                ds_status_pill("OpenCost", StatusGlyph::CirclePartial, k.c.info, theme)
            }
            CostAttributionSource::EstimatedStaticPricing => ds_status_pill(
                tr_key(lang, MsgKey::BillingEstimatedBadge),
                StatusGlyph::CircleDashed,
                theme.k8s.neutral,
                theme,
            ),
        };
        ns_card = ns_card.child(
            row()
                .key(format!("capacity-billing-ns-row-{idx}"))
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(6.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(4.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_muted)
                .child(
                    text(r.namespace.clone())
                        .grow(1.6)
                        .min_w(110.0)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink(),
                )
                .child(
                    text(format_usd_amount(r.billed_usd, 2))
                        .w(96.0)
                        .shrink_by(0.0)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate(),
                )
                .child(
                    text(format_usd_amount(r.estimated_usd, 2))
                        .w(104.0)
                        .shrink_by(0.0)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    text(var_text)
                        .w(120.0)
                        .shrink_by(0.0)
                        .font(theme.ty_mono_num)
                        .color(if r.variance_usd > 0.0 {
                            theme.k8s.pending.fg
                        } else {
                            theme.k8s.running.fg
                        })
                        .truncate(),
                )
                .child(el().w(150.0).shrink_by(0.0).child(source_pill)),
        );
    }
    content = content.child(ns_card);

    // Effective Unit Rates Card
    let mut rates_card = card_shell(theme)
        .key("capacity-billing-rates-card")
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr_key(lang, MsgKey::BillingSectionEffectiveRates))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&report.effective_rates.len().to_string(), theme)),
        );
    for (idx, rate) in report.effective_rates.iter().take(60).enumerate() {
        let mut r_row = row()
            .key(format!("capacity-billing-rate-row-{idx}"))
            .w_full()
            .min_w(0.0)
            .px(8.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .radius(4.0)
            .fill(k.c.bg_base)
            .border(1.0, k.c.border_muted)
            .child(
                text(rate.instance_type.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .shrink()
                    .min_w(100.0),
            )
            .child(chip_pill(&rate.region, theme))
            .child(ds_status_pill(
                billing_capacity_tier_label(rate.capacity_type),
                match rate.capacity_type {
                    BillingCapacityType::Spot => StatusGlyph::Triangle,
                    BillingCapacityType::ReservedOrSavingsPlan => StatusGlyph::CircleFilled,
                    BillingCapacityType::OnDemand => StatusGlyph::CirclePartial,
                    BillingCapacityType::Unknown => StatusGlyph::CircleDashed,
                },
                match rate.capacity_type {
                    BillingCapacityType::Spot => theme.k8s.pending,
                    BillingCapacityType::ReservedOrSavingsPlan => theme.k8s.running,
                    BillingCapacityType::OnDemand => k.c.info,
                    BillingCapacityType::Unknown => theme.k8s.neutral,
                },
                theme,
            ))
            .child(chip_pill(
                &format!(
                    "{}: ${:.4}/hr",
                    tr_key(lang, MsgKey::BillingColEffectiveRate),
                    rate.effective_hourly_usd
                ),
                theme,
            ));
        if let Some(disc) = rate.effective_discount_pct {
            r_row = r_row.child(chip_pill(&format!("-{disc:.1}%"), theme));
        }
        r_row = r_row
            .child(chip_pill(&format!("{:.1}h", rate.total_usage_hours), theme))
            .child(chip_pill(
                &format_usd_amount(rate.total_billed_usd, 2),
                theme,
            ));
        rates_card = rates_card.child(r_row);
    }
    content = content.child(rates_card);

    // Untagged & Orphaned Spend Card
    if !report.orphan_spend.is_empty() {
        let mut orphan_card = card_shell(theme)
            .key("capacity-billing-orphans-card")
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr_key(lang, MsgKey::BillingSectionOrphanSpend))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(chip_pill(&report.orphan_spend.len().to_string(), theme)),
            );
        for (idx, orphan) in report.orphan_spend.iter().take(60).enumerate() {
            let mut o_row = row()
                .key(format!("capacity-billing-orphan-row-{idx}"))
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(6.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(4.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_muted)
                .child(ds_status_pill(
                    &orphan.reason,
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ))
                .child(
                    text(orphan.service_or_sku.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(120.0),
                )
                .child(chip_pill(&orphan.region, theme));
            if let Some(inst) = orphan.instance_type.as_deref() {
                o_row = o_row.child(chip_pill(inst, theme));
            }
            o_row = o_row.child(chip_pill(
                &format!(
                    "{} ({:.1}%)",
                    format_usd_amount(orphan.billed_usd, 2),
                    orphan.pct_of_total
                ),
                theme,
            ));
            orphan_card = orphan_card.child(o_row);
        }
        content = content.child(orphan_card);
    }

    content
}

fn stacked_metric_bar(
    title: &str,
    actual_frac: f32,
    req_frac: f32,
    lim_frac: f32,
    detail: &str,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let a = actual_frac.clamp(0.0, 1.0);
    let r = req_frac.clamp(0.0, 1.0);
    let l = lim_frac.clamp(0.0, 1.0);

    col()
        .grow(1.0)
        .min_w(200.0)
        .gap(3.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(text(title).font(theme.ty_overline).color(k.c.text_muted))
                .child(spacer())
                .child(
                    text(detail)
                        .font(theme.ty_overline)
                        .color(k.c.text_faint)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        )
        .child(
            el().w_full()
                .h(10.0)
                .radius(5.0)
                .fill(k.c.layer_02)
                .clip_soft(0.0)
                .child(
                    el().absolute(0.0, 0.0)
                        .h(10.0)
                        .w_frac(l)
                        .fill(theme.k8s.pending.fg.alpha(0.30)),
                )
                .child(
                    el().absolute(0.0, 0.0)
                        .h(10.0)
                        .w_frac(r)
                        .fill(k.c.text_accent.alpha(0.55)),
                )
                .child(
                    el().absolute(0.0, 2.5)
                        .h(5.0)
                        .w_frac(a)
                        .radius(2.5)
                        .fill(theme.k8s.running.fg),
                ),
        )
}

fn finops_kpi(label: &str, value: &str, accent: Color, theme: &crate::theme::ClustivoTheme) -> El {
    let k = &theme.kit;
    col()
        .w(160.0)
        .grow(1.0)
        .min_w(130.0)
        .padding(10.0)
        .gap(3.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            text(label)
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(value)
                .font(theme.ty_kpi)
                .color(accent)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

fn legend_swatch(label: &str, color: Color, theme: &crate::theme::ClustivoTheme) -> El {
    row()
        .shrink_by(0.0)
        .gap(4.0)
        .center_y()
        .child(el().size(8.0, 8.0).radius(2.0).fill(color).a11y_hidden())
        .child(
            text(label)
                .font(theme.ty_overline)
                .color(theme.kit.c.text_muted),
        )
}

fn render_stranded_capacity_card<S: GuiHost>(content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut card = card_shell(theme)
        .key("capacity-stranded-card")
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
                    text(tr(lang, "capacity.stranded_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "common.analyze"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::AnalyzeStrandedCapacity);
                        })
                        .build(k)
                        .key("capacity-stranded-analyze-btn"),
                ),
        );

    let Some(rep) = gui
        .active_cluster_state()
        .and_then(|c| c.stranded_capacity.as_ref())
    else {
        return content.child(
            card.child(
                text(tr(lang, "capacity.stranded_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    };

    card = card.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .child(finops_kpi(
                tr(lang, "capacity.kpi_blocked_nodes"),
                &rep.blocked_node_count.to_string(),
                if rep.blocked_node_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                },
                theme,
            ))
            .child(finops_kpi(
                tr(lang, "capacity.kpi_pending_pods"),
                &rep.pending_pod_count.to_string(),
                if rep.pending_pod_count > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                },
                theme,
            ))
            .child(finops_kpi(
                tr(lang, "capacity.kpi_stranded_cpu"),
                &format_millicores(lang, rep.total_stranded_cpu_m),
                theme.k8s.pending.fg,
                theme,
            ))
            .child(finops_kpi(
                tr(lang, "capacity.kpi_stranded_mem"),
                &format_bytes(lang, rep.total_stranded_mem_bytes),
                theme.k8s.pending.fg,
                theme,
            )),
    );

    for f in &rep.findings {
        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(ds_status_pill(
                &format!("{:?}", f.kind),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ))
            .child(
                text(f.target.display_qualified())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        if let Some(node) = &f.node_name {
            hdr = hdr.child(chip_pill(
                &tr_fmt(lang, "common.node_chip", &[("node", node)]),
                theme,
            ));
        }
        card = card.child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(hdr)
                .child(
                    text(f.reason.clone())
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr_fmt(
                        lang,
                        "common.remediation_line",
                        &[("text", &f.remediation)],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                ),
        );
    }

    for fit in &rep.pending_fits {
        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(ds_status_pill(
                tr(lang, "capacity.pending_fit"),
                StatusGlyph::CirclePartial,
                k.c.info,
                theme,
            ))
            .child(
                text(fit.pod_key.display_qualified())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(
                &tr_fmt(
                    lang,
                    "capacity.pending_fit_detail",
                    &[
                        ("nodes", &fit.nodes_checked.to_string()),
                        ("taints", &fit.nodes_matching_taints.to_string()),
                        ("fit", &fit.nodes_with_cpu_mem.to_string()),
                    ],
                ),
                theme,
            ));
        if let Some(nom) = &fit.nominated_node {
            hdr = hdr.child(chip_pill(
                &tr_fmt(lang, "capacity.nominated_node", &[("node", nom)]),
                theme,
            ));
        }
        card = card.child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(hdr)
                .child(
                    text(fit.detail.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    content.child(card)
}

fn render_ai_workloads_card<S: GuiHost>(content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut card = card_shell(theme)
        .key("capacity-ai-workloads-card")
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
                    text(tr(lang, "ai_workloads.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "capacity.inspect_ai_workloads"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::InspectAiWorkloads);
                        })
                        .build(k)
                        .key("capacity-ai-inspect-btn"),
                ),
        );

    let Some(rep) = gui
        .active_cluster_state()
        .and_then(|c| c.ai_workloads.as_ref())
    else {
        return content.child(
            card.child(
                text(tr(lang, "capacity.ai_workloads_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    };

    card = card.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .child(finops_kpi(
                tr(lang, "capacity.kpi_total_gpus"),
                &rep.total_allocated_gpus.to_string(),
                k.c.info.fg,
                theme,
            ))
            .child(finops_kpi(
                tr(lang, "capacity.kpi_idle_gpus"),
                &rep.idle_gpu_count.to_string(),
                if rep.idle_gpu_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                },
                theme,
            ))
            .child(finops_kpi(
                tr(lang, "capacity.kpi_monthly_waste"),
                &format!("${:.2}/mo", rep.est_monthly_waste_usd),
                if rep.est_monthly_waste_usd > 0.0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                },
                theme,
            )),
    );

    if !rep.has_dcgm_metrics {
        card = card.child(rbac_not_visible_badge(
            tr(lang, "capacity.dcgm_unavailable"),
            tr(lang, "capacity.dcgm_hint"),
            theme,
        ));
    }

    for wl in &rep.workloads {
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(chip_pill(&wl.workload_kind, theme))
                .child(
                    text(wl.key.display_qualified())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(ds_status_pill(
                    &wl.status,
                    crate::components::status::classify_status_glyph(&wl.status, wl.health),
                    theme.status_colors(&wl.status, wl.health),
                    theme,
                ))
                .child(chip_pill(&wl.replicas_summary, theme))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "capacity.gpus_count",
                        &[("count", &wl.gpu_count.to_string())],
                    ),
                    theme,
                )),
        );
    }

    for idle in &rep.idle_waste_rows {
        let mut r = row()
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .radius(6.0)
            .fill(k.c.bg_base)
            .border(1.0, k.c.border_weak)
            .child(ds_status_pill(
                if idle.is_idle {
                    tr(lang, "capacity.idle_gpu")
                } else {
                    tr(lang, "capacity.active_gpu")
                },
                if idle.is_idle {
                    StatusGlyph::Triangle
                } else {
                    StatusGlyph::CircleFilled
                },
                if idle.is_idle {
                    theme.k8s.pending
                } else {
                    theme.k8s.running
                },
                theme,
            ))
            .child(
                text(idle.node_or_pod.display_qualified())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(
                &tr_fmt(
                    lang,
                    "capacity.gpus_count",
                    &[("count", &idle.allocated_gpus.to_string())],
                ),
                theme,
            ));
        if let Some(pct) = idle.gpu_utilization_pct {
            r = r.child(chip_pill(
                &tr_fmt(lang, "capacity.util_pct", &[("pct", &format!("{pct:.0}"))]),
                theme,
            ));
        }
        r = r.child(chip_pill(
            &format!("~${:.2}/mo", idle.est_monthly_waste_usd),
            theme,
        ));
        card = card.child(
            col().w_full().min_w(0.0).gap(3.0).child(r).child(
                text(idle.note.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    }

    content.child(card)
}

/// Selects a single non-overlapping hierarchy level for overprovisioned monthly savings
/// calculations (`BUG-P2-16`) so child `Pod` rows and their aggregated parent `Node`/`NodePool`
/// rollups are never double-counted.
#[must_use]
fn select_overprovisioned_savings_rows(rows: &[CapacityRow]) -> Vec<&CapacityRow> {
    let has_pod_rows = rows.iter().any(|r| r.level == CapacityRowLevel::Pod);
    if has_pod_rows {
        rows.iter()
            .filter(|r| r.level == CapacityRowLevel::Pod && r.overprovisioned_warning)
            .collect()
    } else {
        let has_node_rows = rows.iter().any(|r| r.level == CapacityRowLevel::Node);
        if has_node_rows {
            rows.iter()
                .filter(|r| r.level == CapacityRowLevel::Node && r.overprovisioned_warning)
                .collect()
        } else {
            rows.iter().filter(|r| r.overprovisioned_warning).collect()
        }
    }
}

/// Computes estimated monthly savings from overprovisioned Capacity Matrix rows using the
/// configured [`LocalPricingConfig`] sheet (`T4-31`).
#[must_use]
fn estimate_matrix_monthly_savings_usd(
    overprov: &[&CapacityRow],
    pricing: &LocalPricingConfig,
) -> f64 {
    let cpu_rate = pricing.cpu_per_core_hour_usd.max(0.0);
    let mem_rate = pricing.memory_per_gib_hour_usd.max(0.0);
    let hours = pricing.hours_per_month.max(0.0);
    overprov
        .iter()
        .map(|r| {
            let waste_cpu_cores = r
                .cpu_request_m
                .saturating_sub(r.cpu_usage_m.unwrap_or(r.cpu_request_m / 2))
                as f64
                / 1_000.0;
            let waste_mem_gib = r
                .mem_request_bytes
                .saturating_sub(r.mem_usage_bytes.unwrap_or(r.mem_request_bytes / 2))
                as f64
                / 1_073_741_824.0;
            (waste_cpu_cores * cpu_rate + waste_mem_gib * mem_rate) * hours
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::ClusterId;

    #[test]
    fn matrix_savings_uses_configured_pricing_sheet() {
        let row = CapacityRow {
            id: "r1".to_owned(),
            parent_id: None,
            cluster_id: ClusterId::new("c1"),
            level: CapacityRowLevel::Pod,
            depth: 1,
            name: "api-0".to_owned(),
            namespace: Some("default".to_owned()),
            cpu_allocatable_m: None,
            cpu_request_m: 2_000,
            cpu_limit_m: 4_000,
            cpu_usage_m: Some(1_000),
            mem_allocatable_bytes: None,
            mem_request_bytes: 2 * 1_073_741_824,
            mem_limit_bytes: 4 * 1_073_741_824,
            mem_usage_bytes: Some(1_073_741_824),
            pod_count: 1,
            pod_capacity: None,
            gpu_count: None,
            overprovisioned_warning: true,
            oom_risk_warning: false,
        };
        let pricing = LocalPricingConfig {
            cpu_per_core_hour_usd: 0.10,
            memory_per_gib_hour_usd: 0.02,
            gpu_per_hour_usd: 1.0,
            hours_per_month: 730.0,
        };
        let savings = estimate_matrix_monthly_savings_usd(&[&row], &pricing);
        // 1.0 vCPU * 0.10 + 1.0 GiB * 0.02 = 0.12 * 730 = 87.60
        assert!((savings - 87.60).abs() < 1e-6);
    }

    #[test]
    fn matrix_savings_does_not_double_count_node_and_child_pod_rollups() {
        let pod_row = CapacityRow {
            id: "pod-1".to_owned(),
            parent_id: Some("node-1".to_owned()),
            cluster_id: ClusterId::new("c1"),
            level: CapacityRowLevel::Pod,
            depth: 2,
            name: "api-0".to_owned(),
            namespace: Some("default".to_owned()),
            cpu_allocatable_m: None,
            cpu_request_m: 2_000,
            cpu_limit_m: 4_000,
            cpu_usage_m: Some(1_000),
            mem_allocatable_bytes: None,
            mem_request_bytes: 2 * 1_073_741_824,
            mem_limit_bytes: 4 * 1_073_741_824,
            mem_usage_bytes: Some(1_073_741_824),
            pod_count: 1,
            pod_capacity: None,
            gpu_count: None,
            overprovisioned_warning: true,
            oom_risk_warning: false,
        };
        let node_row = CapacityRow {
            id: "node-1".to_owned(),
            parent_id: None,
            level: CapacityRowLevel::Node,
            depth: 1,
            name: "worker-1".to_owned(),
            namespace: None,
            ..pod_row.clone()
        };
        let pricing = LocalPricingConfig {
            cpu_per_core_hour_usd: 0.10,
            memory_per_gib_hour_usd: 0.02,
            gpu_per_hour_usd: 1.0,
            hours_per_month: 730.0,
        };
        let rows = vec![node_row, pod_row];
        let selected = select_overprovisioned_savings_rows(&rows);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].level, CapacityRowLevel::Pod);
        let savings = estimate_matrix_monthly_savings_usd(&selected, &pricing);
        assert!((savings - 87.60).abs() < 1e-6);
    }
}

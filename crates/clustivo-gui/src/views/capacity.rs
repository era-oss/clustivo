//! Capacity & FinOps Rightsizing Workbench (`F-10.3`, `F-14.1`, `F-14.2`, `F-14.3`):
//! - **Matrix**: collapsible Cluster → NodePool → Node → Pod → Container tree + CSV/JSON export.
//! - **Rightsizing**: VPA & FinOps recommendations with PR-ready YAML Strategic-Merge Patch
//!   preview + Copy, plus PDB & Single-Replica reliability guardrail badges.
//! - **OpenCost**: optional OpenCost `/allocation` breakdown by Namespace/Workload.

use clustivo_i18n::{format_bytes, format_millicores, tr};
use clustivo_types::{
    CapacityRow, CapacityRowLevel, Language, LocalPricingConfig, RightsizingKind,
};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{CapacitySubTab, GuiAction};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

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
        .child(
            Button::new("CSV")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportCapacity { json: false });
                })
                .build(k),
        )
        .child(
            Button::new("JSON")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportCapacity { json: true });
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshCapacity);
                })
                .build(k),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.capacity"),
            "Collapsible Capacity tree, VPA/FinOps rightsizing patches, PDB guardrails & OpenCost allocation",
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    if gui.capacity_rows.is_empty() {
        return content.child(empty_state(
            "Capacity Matrix Not Computed",
            "Click Refresh to compute cluster resource headroom and rightsizing estimates.",
            theme,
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
        format!("~${est_monthly_savings:.0}/mo")
    } else {
        format!("~${est_monthly_savings:.2}/mo")
    };

    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .flex_wrap()
            .shrink()
            .child(finops_kpi(
                "TRACKED ENTITIES",
                &gui.capacity_rows.len().to_string(),
                k.c.info.fg,
                theme,
            ))
            .child(finops_kpi(
                "OVERPROVISIONED",
                &overprov.len().to_string(),
                theme.k8s.pending.fg,
                theme,
            ))
            .child(finops_kpi(
                "OOM RISK",
                &oom_risk_count.to_string(),
                theme.k8s.failed.fg,
                theme,
            ))
            .child(finops_kpi(
                "EST. MONTHLY SAVINGS",
                &savings_label,
                theme.k8s.running.fg,
                theme,
            )),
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    filter_bar = filter_bar
        .child(
            Button::new("Expand All")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().capacity_collapsed_ids.clear();
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("capacity-expand-all-btn"),
        )
        .child(
            Button::new("Collapse All")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(collapsible_parent_ids.is_empty())
                .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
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
        .child(legend_swatch("Actual", theme.k8s.running.fg, theme))
        .child(legend_swatch("Requests", k.c.text_accent, theme))
        .child(legend_swatch("Limits", theme.k8s.pending.fg, theme));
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

    for cap in gui.capacity_rows.iter().filter(|r| {
        gui.capacity_level_filter.is_none_or(|l| r.level == l) && !is_ancestor_collapsed(r)
    }) {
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
            header = header.child(
                Button::new(if collapsed { "▸" } else { "▾" })
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleCapacityCollapsed(toggle_id.clone()));
                    })
                    .build(k)
                    .label(cap.name.clone()),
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
                    Some(max) => format!("{}/{max} pods", cap.pod_count),
                    None => format!("{} pods", cap.pod_count),
                },
                theme,
            ));
        }
        if let Some(gpus) = cap.gpu_count
            && gpus > 0
        {
            header = header.child(chip_pill(&format!("{gpus} GPUs"), theme));
        }
        if let Some(cpu_alloc) = cap.cpu_allocatable_m.filter(|&v| v > 0) {
            let pct_alloc = (cap.cpu_request_m as f64 / cpu_alloc as f64) * 100.0;
            let headroom = cpu_alloc.saturating_sub(cap.cpu_request_m);
            header = header
                .child(chip_pill(&format!("CPU {pct_alloc:.0}% of Alloc"), theme))
                .child(chip_pill(
                    &format!("CPU Headroom {}", format_millicores(lang, headroom)),
                    theme,
                ));
        }
        if let Some(mem_alloc) = cap.mem_allocatable_bytes.filter(|&v| v > 0) {
            let pct_alloc = (cap.mem_request_bytes as f64 / mem_alloc as f64) * 100.0;
            let headroom = mem_alloc.saturating_sub(cap.mem_request_bytes);
            header = header
                .child(chip_pill(&format!("Mem {pct_alloc:.0}% of Alloc"), theme))
                .child(chip_pill(
                    &format!("Mem Headroom {}", format_bytes(lang, headroom)),
                    theme,
                ));
        }
        if cap.oom_risk_warning {
            header = header.child(status_pill("OOM Risk", theme.k8s.failed, theme));
        } else if cap.overprovisioned_warning {
            header = header.child(status_pill("Overprovisioned", theme.k8s.pending, theme));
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
                &format!(
                    "act {} · req {} · lim {}",
                    format_millicores(lang, cpu_actual),
                    format_millicores(lang, cap.cpu_request_m),
                    format_millicores(lang, cap.cpu_limit_m),
                ),
                theme,
            ))
            .child(stacked_metric_bar(
                "MEM",
                mem_actual as f32 / mem_base as f32,
                cap.mem_request_bytes as f32 / mem_base as f32,
                cap.mem_limit_bytes as f32 / mem_base as f32,
                &format!(
                    "act {} · req {} · lim {}",
                    format_bytes(lang, mem_actual),
                    format_bytes(lang, cap.mem_request_bytes),
                    format_bytes(lang, cap.mem_limit_bytes),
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
                Button::new("Compute Rightsizing")
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ComputeRightsizing);
                    })
                    .build(k),
            ),
    );

    if recs.is_empty() {
        return content.child(empty_state(
            "No Rightsizing Recommendations Yet",
            "Click Compute Rightsizing to analyze requests, VPA targets, PDB protection & single-replica risk.",
            theme,
        ));
    }

    for rec in recs {
        let patch_yaml = rec
            .patch_yaml
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let badge_colors = match rec.kind {
            RightsizingKind::OomRisk => theme.k8s.failed,
            RightsizingKind::Overprovisioned | RightsizingKind::Idle => theme.k8s.pending,
            RightsizingKind::MissingRequests => theme.k8s.neutral,
        };
        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(
                rightsizing_kind_label(rec.kind, ctx.lang),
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
            hdr = hdr.child(status_pill("Single-Replica Risk", theme.k8s.failed, theme));
        }
        if rec.pdb_protected {
            hdr = hdr.child(status_pill("PDB Protected", theme.k8s.running, theme));
        } else {
            hdr = hdr.child(chip_pill("No PDB", theme));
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
                    Button::new("Preview Patch")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "Rightsizing Patch".to_owned(),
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
                .child(status_pill("Immutable Workload", theme.k8s.neutral, theme))
                .child(
                    text("No strategic-merge patch generated: Pod is standalone or owned by an immutable controller (e.g. Job). Update the source template instead.")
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
                    text("PR-Ready Strategic-Merge Patch YAML")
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
                Button::new("Fetch OpenCost")
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::FetchOpenCostAllocation);
                    })
                    .build(k),
            ),
    );

    if allocs.is_empty() {
        return content.child(empty_state(
            "No OpenCost Allocation Data",
            "Click Fetch OpenCost to query the in-cluster OpenCost /allocation proxy or fallback estimates.",
            theme,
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
            alloc_row = alloc_row.child(status_pill(
                &format!("GPU ${:.2}", a.gpu_cost_usd),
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
            let eff_colors = if eff_pct >= 60.0 {
                theme.k8s.running
            } else if eff_pct >= 30.0 {
                theme.k8s.pending
            } else {
                theme.k8s.failed
            };
            alloc_row = alloc_row.child(status_pill(
                &format!("Eff {eff_pct:.0}%"),
                eff_colors,
                theme,
            ));
        }

        alloc_row = alloc_row
            .child(status_pill(
                &format!("Total ${:.2}", a.total_cost_usd),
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
                        .fill(theme.k8s.pending.fg.alpha(0.35)),
                )
                .child(
                    el().absolute(0.0, 0.0)
                        .h(10.0)
                        .w_frac(r)
                        .fill(k.c.text_accent.alpha(0.55)),
                )
                .child(
                    el().absolute(0.0, 0.0)
                        .h(10.0)
                        .w_frac(a)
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
                    Button::new("Analyze")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                text("Click Analyze to detect eviction blockers, taint mismatches, and unschedulable Pending pods.")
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
                "BLOCKED NODES",
                &rep.blocked_node_count.to_string(),
                if rep.blocked_node_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                },
                theme,
            ))
            .child(finops_kpi(
                "PENDING PODS",
                &rep.pending_pod_count.to_string(),
                if rep.pending_pod_count > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                },
                theme,
            ))
            .child(finops_kpi(
                "STRANDED CPU",
                &format_millicores(lang, rep.total_stranded_cpu_m),
                theme.k8s.pending.fg,
                theme,
            ))
            .child(finops_kpi(
                "STRANDED MEM",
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
            .child(status_pill(
                &format!("{:?}", f.kind),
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
            hdr = hdr.child(chip_pill(&format!("node: {node}"), theme));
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
                    text(format!("Remediation: {}", f.remediation))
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
            .child(status_pill("Pending Fit", k.c.info, theme))
            .child(
                text(fit.pod_key.display_qualified())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(
                &format!(
                    "{} nodes / {} taints ok / {} fit",
                    fit.nodes_checked, fit.nodes_matching_taints, fit.nodes_with_cpu_mem
                ),
                theme,
            ));
        if let Some(nom) = &fit.nominated_node {
            hdr = hdr.child(chip_pill(&format!("nominated: {nom}"), theme));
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
                    Button::new("Inspect AI Workloads")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                text("Click Inspect AI Workloads to discover InferencePool/LeaderWorkerSet/KubeRay CRDs and idle GPU waste.")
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
                "TOTAL GPUS",
                &rep.total_allocated_gpus.to_string(),
                k.c.info.fg,
                theme,
            ))
            .child(finops_kpi(
                "IDLE GPUS",
                &rep.idle_gpu_count.to_string(),
                if rep.idle_gpu_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                },
                theme,
            ))
            .child(finops_kpi(
                "EST. MONTHLY WASTE",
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
        card = card.child(chip_pill(
            "DCGM metrics unavailable (heuristic mode)",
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
                .child(status_pill(
                    &wl.status,
                    theme.status_colors(&wl.status, wl.health),
                    theme,
                ))
                .child(chip_pill(&wl.replicas_summary, theme))
                .child(chip_pill(&format!("{} GPUs", wl.gpu_count), theme)),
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
            .child(status_pill(
                if idle.is_idle {
                    "Idle GPU"
                } else {
                    "Active GPU"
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
            .child(chip_pill(&format!("{} GPUs", idle.allocated_gpus), theme));
        if let Some(pct) = idle.gpu_utilization_pct {
            r = r.child(chip_pill(&format!("util {pct:.0}%"), theme));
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

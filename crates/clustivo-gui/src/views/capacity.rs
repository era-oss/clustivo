//! Capacity & FinOps Rightsizing Matrix (`:cap` / `kube-capacity`):
//! Requests vs Limits vs Actual CPU/Memory stacked bars per Node/NodePool/Pod +
//! Overprovisioned / Idle rightsizing recommendation cards & estimated monthly savings.

use clustivo_i18n::{format_bytes, format_millicores, tr};
use clustivo_types::{CapacityRow, CapacityRowLevel};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshCapacity);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.capacity"),
            "Requests vs Limits vs Actual CPU/Memory stacked bars & FinOps rightsizing estimates",
            Some(refresh_btn),
            theme,
        ));

    if gui.capacity_rows.is_empty() {
        return content.child(empty_state(
            "Capacity Matrix Not Computed",
            "Click Refresh or press `:cap` to compute cluster resource headroom and rightsizing estimates.",
            theme,
        ));
    }

    // FinOps Summary & Overprovisioning / OOM Risk calculations
    let overprov: Vec<&CapacityRow> = gui
        .capacity_rows
        .iter()
        .filter(|r| r.overprovisioned_warning)
        .collect();
    let oom_risks: Vec<&CapacityRow> = gui
        .capacity_rows
        .iter()
        .filter(|r| r.oom_risk_warning)
        .collect();
    let est_monthly_savings: u64 = overprov
        .iter()
        .map(|r| {
            let waste_cpu_m = r
                .cpu_request_m
                .saturating_sub(r.cpu_usage_m.unwrap_or(r.cpu_request_m / 2));
            let waste_mem_gb = r
                .mem_request_bytes
                .saturating_sub(r.mem_usage_bytes.unwrap_or(r.mem_request_bytes / 2))
                / 1_073_741_824;
            (waste_cpu_m / 100) * 3 + waste_mem_gb * 4
        })
        .sum();

    let summary_row = row()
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
            &oom_risks.len().to_string(),
            theme.k8s.failed.fg,
            theme,
        ))
        .child(finops_kpi(
            "EST. MONTHLY SAVINGS",
            &format!("~${est_monthly_savings}/mo"),
            theme.k8s.running.fg,
            theme,
        ));
    content = content.child(summary_row);

    // Level Filter Pills
    let levels = [
        (None, "All Levels"),
        (Some(CapacityRowLevel::Cluster), "Cluster"),
        (Some(CapacityRowLevel::NodePool), "Node Pool"),
        (Some(CapacityRowLevel::Node), "Node"),
        (Some(CapacityRowLevel::Pod), "Pod"),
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
    filter_bar = filter_bar
        .child(spacer())
        .child(legend_swatch("Actual", theme.k8s.running.fg, theme))
        .child(legend_swatch("Requests", k.c.text_accent, theme))
        .child(legend_swatch("Limits", theme.k8s.pending.fg, theme));
    content = content.child(filter_bar);

    // Stacked Requests / Limits / Actual Rows
    for cap in gui
        .capacity_rows
        .iter()
        .filter(|r| gui.capacity_level_filter.is_none_or(|l| r.level == l))
    {
        let indent = (cap.depth as f32 * 16.0).min(64.0);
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
            .center_y()
            .child(chip_pill(&format!("{:?}", cap.level), theme))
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

    // Rightsizing Recommendations Section
    if !overprov.is_empty() || !oom_risks.is_empty() {
        let mut recs = card_shell(theme).gap(8.0).child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text("Rightsizing Recommendations (Estimated)")
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(chip_pill("Local FinOps", theme)),
        );
        for item in overprov.iter().take(4) {
            recs = recs.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(status_pill("Reduce Request", theme.k8s.pending, theme))
                    .child(
                        text(format!(
                            "{}: requested CPU/Mem exceeds observed usage — lower requests to reclaim node headroom.",
                            item.name
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(160.0),
                    ),
            );
        }
        for item in oom_risks.iter().take(4) {
            recs = recs.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(status_pill("Raise Memory Limit", theme.k8s.failed, theme))
                    .child(
                        text(format!(
                            "{}: usage approaches configured memory limit — raise limits to avoid exit 137 OOMKills.",
                            item.name
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(160.0),
                    ),
            );
        }
        content = content.child(recs);
    }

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
        .min_w(220.0)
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

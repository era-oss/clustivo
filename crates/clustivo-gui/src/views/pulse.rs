//! Cluster Pulse & Control Plane Health Strip view (Track F desktop IDE quality).

use std::collections::BTreeMap;

use clustivo_i18n::{format_bytes, format_millicores, tr, tr_fmt};
use clustivo_types::{
    ControlPlaneComponentStatus, HealthLevel, MetricUnit, MetricsSourceKind, NamespaceScope,
};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{BarChart, Button, ButtonVariant, ControlSize, LineChart, Progress, ScrollBar};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, InspectorTab, effective_status_label};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, format_record_age, h_divider, score_ring,
    status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let Some(cs) = gui.active_cluster_state() else {
        return empty_state(
            tr(lang, "nav.pulse"),
            "Select or connect a cluster from the Hotbar to inspect Control Plane health and Pulse metrics.",
            theme,
        );
    };

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshActiveView);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.pulse"),
            &format!(
                "{}  •  {}  •  {}",
                gui.cluster_display_name(&cs.entry.cluster_id),
                cs.entry.server_version.as_deref().unwrap_or("K8s"),
                cs.control_plane
                    .as_ref()
                    .map_or("control plane pending", |cp| cp.api_server_url.as_str())
            ),
            Some(refresh_btn),
            theme,
        ));

    // 1. Control Plane Health Strip
    if let Some(cp) = &cs.control_plane {
        let mut comp_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        comp_row = comp_row.child(status_pill(
            if cp.livez_ok {
                "/livez OK"
            } else {
                "/livez FAIL"
            },
            if cp.livez_ok {
                theme.k8s.running
            } else {
                theme.k8s.failed
            },
            theme,
        ));
        comp_row = comp_row.child(status_pill(
            if cp.readyz_ok {
                "/readyz OK"
            } else {
                "/readyz FAIL"
            },
            if cp.readyz_ok {
                theme.k8s.running
            } else {
                theme.k8s.failed
            },
            theme,
        ));
        for comp in &cp.components {
            let (label, colors) = match comp.status {
                ControlPlaneComponentStatus::Healthy => {
                    (format!("{}: Healthy", comp.name), theme.k8s.running)
                }
                ControlPlaneComponentStatus::Degraded => {
                    (format!("{}: Degraded", comp.name), theme.k8s.pending)
                }
                ControlPlaneComponentStatus::Unhealthy => {
                    (format!("{}: Unhealthy", comp.name), theme.k8s.failed)
                }
                ControlPlaneComponentStatus::NotVisible => {
                    (format!("{}: Not visible", comp.name), theme.k8s.neutral)
                }
            };
            comp_row = comp_row.child(status_pill(&label, colors, theme));
        }

        let any_not_visible = cp
            .components
            .iter()
            .any(|c| c.status == ControlPlaneComponentStatus::NotVisible);

        let mut header_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "cluster.control_plane"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(&cp.version, theme))
            .child(spacer());
        if any_not_visible {
            header_row = header_row.child(
                text(tr(lang, "cluster.not_visible"))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        }

        let mut strip = card_shell(theme)
            .key("control-plane-health-strip")
            .child(header_row)
            .child(comp_row);

        if !cp.failing_checks.is_empty() {
            strip = strip.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(5.0)
                    .radius(6.0)
                    .fill(theme.k8s.failed.bg)
                    .border(1.0, theme.k8s.failed.border)
                    .child(
                        text(format!("Failing probes: {}", cp.failing_checks.join(", ")))
                            .font(k.ty.small)
                            .color(theme.k8s.failed.fg)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
        content = content.child(strip);
    }

    // 2. KPI Metric Cards (Nodes Ready/Total, Pods Healthy/Degraded/Failed, CPU/Mem %, GPU/DRA)
    let pods = cs
        .resources_by_kind
        .get("/v1/Pod")
        .map_or(&[][..], Vec::as_slice);
    let nodes = cs
        .resources_by_kind
        .get("/v1/Node")
        .map_or(&[][..], Vec::as_slice);

    let nodes_ready = nodes
        .iter()
        .filter(|n| n.health == HealthLevel::Healthy)
        .count();
    let pods_healthy = pods
        .iter()
        .filter(|p| p.health == HealthLevel::Healthy)
        .count();
    let pods_degraded = pods
        .iter()
        .filter(|p| matches!(p.health, HealthLevel::Warning | HealthLevel::Pending))
        .count();
    let pods_failed = pods
        .iter()
        .filter(|p| p.health == HealthLevel::Error)
        .count();
    let failing_pods: Vec<_> = pods
        .iter()
        .filter(|p| {
            matches!(
                p.health,
                HealthLevel::Error | HealthLevel::Warning | HealthLevel::Pending
            )
        })
        .collect();

    // Aggregate CPU/Memory & GPU/DRA hints from cached records and capacity matrix
    let cluster_cap = gui
        .capacity_rows
        .iter()
        .find(|r| r.cluster_id == cs.entry.cluster_id && r.depth == 0);
    let (cpu_pct, cpu_sub) = if let Some(cap) = cluster_cap {
        let alloc = cap.cpu_allocatable_m.unwrap_or(cap.cpu_limit_m.max(1));
        let used = cap.cpu_usage_m.unwrap_or(cap.cpu_request_m);
        let pct = (used as f32 / alloc.max(1) as f32).clamp(0.0, 1.0);
        (
            pct,
            format!(
                "{} / {} alloc",
                format_millicores(lang, used),
                format_millicores(lang, alloc)
            ),
        )
    } else {
        let used: u64 = pods.iter().filter_map(|p| p.cpu_usage_m).sum();
        let req: u64 = pods.iter().filter_map(|p| p.cpu_request_m).sum();
        let base = req.max(1000);
        (
            (used as f32 / base as f32).clamp(0.0, 1.0),
            format!(
                "{} used / {} req",
                format_millicores(lang, used),
                format_millicores(lang, req)
            ),
        )
    };
    let (mem_pct, mem_sub) = if let Some(cap) = cluster_cap {
        let alloc = cap
            .mem_allocatable_bytes
            .unwrap_or(cap.mem_limit_bytes.max(1));
        let used = cap.mem_usage_bytes.unwrap_or(cap.mem_request_bytes);
        let pct = (used as f32 / alloc.max(1) as f32).clamp(0.0, 1.0);
        (
            pct,
            format!(
                "{} / {} alloc",
                format_bytes(lang, used),
                format_bytes(lang, alloc)
            ),
        )
    } else {
        let used: u64 = pods.iter().filter_map(|p| p.mem_usage_bytes).sum();
        let req: u64 = pods.iter().filter_map(|p| p.mem_request_bytes).sum();
        let base = req.max(1_073_741_824);
        (
            (used as f32 / base as f32).clamp(0.0, 1.0),
            format!(
                "{} used / {} req",
                format_bytes(lang, used),
                format_bytes(lang, req)
            ),
        )
    };
    let gpu_total: u32 = cluster_cap.and_then(|c| c.gpu_count).unwrap_or_else(|| {
        nodes
            .iter()
            .filter_map(|n| {
                n.labels
                    .get("nvidia.com/gpu.count")
                    .or_else(|| n.extra_columns.get("gpus"))
                    .and_then(|v| v.parse::<u32>().ok())
            })
            .sum()
    });
    let dra_slices = count_dra_resource_slices(&cs.resources_by_kind);

    let kpi_row = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .shrink()
        .child(kpi_tile(
            "NODES READY",
            &format!("{nodes_ready} / {}", nodes.len()),
            if nodes_ready == nodes.len() && !nodes.is_empty() {
                theme.k8s.running.fg
            } else {
                theme.k8s.pending.fg
            },
            &format!("{} total scheduled", nodes.len()),
            None,
            theme,
        ))
        .child(kpi_tile(
            "PODS HEALTH",
            &format!("{pods_healthy} / {}", pods.len()),
            if pods_failed > 0 {
                theme.k8s.failed.fg
            } else if pods_degraded > 0 {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            },
            &format!("{pods_degraded} warn  •  {pods_failed} failed"),
            None,
            theme,
        ))
        .child(kpi_tile(
            "CPU UTILIZATION",
            &format!("{:.0}%", cpu_pct * 100.0),
            utilization_color(cpu_pct, theme),
            &cpu_sub,
            Some(cpu_pct),
            theme,
        ))
        .child(kpi_tile(
            "MEMORY UTILIZATION",
            &format!("{:.0}%", mem_pct * 100.0),
            utilization_color(mem_pct, theme),
            &mem_sub,
            Some(mem_pct),
            theme,
        ))
        .child(kpi_tile(
            "GPU / DRA",
            &if gpu_total == 1 {
                "1 GPU".to_owned()
            } else if gpu_total > 1 {
                format!("{gpu_total} GPUs")
            } else {
                "CPU Pool".to_owned()
            },
            k.c.info.fg,
            &format!("{dra_slices} DRA ResourceSlices"),
            None,
            theme,
        ));
    content = content.child(kpi_row);

    // 3. Time-Series Charts (`rune-kit::LineChart` + `BarChart`)
    let cpu_series = cs
        .metrics
        .iter()
        .find(|s| s.unit == MetricUnit::Millicores || s.id.to_ascii_lowercase().contains("cpu"));
    let mem_series = cs
        .metrics
        .iter()
        .find(|s| s.unit == MetricUnit::Bytes || s.id.to_ascii_lowercase().contains("mem"));

    let mut charts_row = row().w_full().min_w(0.0).gap(12.0).flex_wrap().shrink();

    let cpu_alloc_m = cluster_cap
        .and_then(|c| c.cpu_allocatable_m)
        .filter(|&v| v > 0);
    let mem_alloc_bytes = cluster_cap
        .and_then(|c| c.mem_allocatable_bytes)
        .filter(|&v| v > 0);

    let cpu_mem_card = if cpu_series.is_some() || mem_series.is_some() {
        let max_len = cpu_series
            .map_or(0, |s| s.points.len())
            .max(mem_series.map_or(0, |s| s.points.len()));
        let labels: Vec<String> = (0..max_len)
            .map(|i| {
                let mins_ago = (max_len.saturating_sub(1).saturating_sub(i)) * 5;
                if mins_ago == 0 {
                    "now".to_owned()
                } else {
                    format!("-{mins_ago}m")
                }
            })
            .collect();

        let source_badge = cpu_series
            .or(mem_series)
            .map_or("MetricsServer", |s| source_label(s.source))
            .to_owned();

        let cpu_can_pct =
            cpu_series.is_none_or(|s| s.unit == MetricUnit::Percent || cpu_alloc_m.is_some());
        let mem_can_pct =
            mem_series.is_none_or(|s| s.unit == MetricUnit::Percent || mem_alloc_bytes.is_some());
        let use_normalized_pct = cpu_can_pct && mem_can_pct;

        let chart_el = if use_normalized_pct {
            let mut chart = LineChart::new("pulse-cpu-mem-chart")
                .label("Cluster CPU and Memory utilization (% of allocatable)")
                .labels(labels)
                .height(168.0)
                .max_x_labels(6)
                .format(|v| format!("{v:.0}%"));
            if let Some(s) = cpu_series {
                let vals = normalize_series_against_allocatable(s, cpu_alloc_m);
                chart = chart.series_colored("CPU %", vals, k.c.text_accent);
            }
            if let Some(s) = mem_series {
                let vals = normalize_series_against_allocatable(s, mem_alloc_bytes);
                chart = chart.series_colored("Memory %", vals, theme.k8s.running.fg);
            }
            chart.build(k)
        } else {
            // Allocatable capacity unavailable: render honest absolute units instead of synthetic scaling.
            let mut abs_col = col().w_full().min_w(0.0).gap(8.0);
            if let Some(s) = cpu_series {
                let vals: Vec<f32> = s.points.iter().map(|p| p.value as f32).collect();
                let is_pct = s.unit == MetricUnit::Percent;
                let cpu_chart = LineChart::new("pulse-cpu-abs-chart")
                    .label("Cluster CPU usage (absolute)")
                    .labels(labels.clone())
                    .height(if mem_series.is_some() { 112.0 } else { 168.0 })
                    .max_x_labels(6)
                    .format(move |v| {
                        if is_pct {
                            format!("{v:.0}%")
                        } else if v >= 1000.0 {
                            format!("{:.1}c", v / 1000.0)
                        } else {
                            format!("{v:.0}m")
                        }
                    })
                    .series_colored(
                        if is_pct { "CPU %" } else { "CPU (m)" },
                        vals,
                        k.c.text_accent,
                    )
                    .build(k);
                abs_col = abs_col.child(cpu_chart);
            }
            if let Some(s) = mem_series {
                let is_pct = s.unit == MetricUnit::Percent;
                let vals: Vec<f32> = s
                    .points
                    .iter()
                    .map(|p| {
                        if is_pct {
                            p.value as f32
                        } else {
                            (p.value / (1024.0 * 1024.0)) as f32
                        }
                    })
                    .collect();
                let mem_chart = LineChart::new("pulse-mem-abs-chart")
                    .label("Cluster Memory usage (absolute)")
                    .labels(labels)
                    .height(if cpu_series.is_some() { 112.0 } else { 168.0 })
                    .max_x_labels(6)
                    .format(move |v| {
                        if is_pct {
                            format!("{v:.0}%")
                        } else if v >= 1024.0 {
                            format!("{:.1}Gi", v / 1024.0)
                        } else {
                            format!("{v:.0}Mi")
                        }
                    })
                    .series_colored(
                        if is_pct { "Memory %" } else { "Memory (MiB)" },
                        vals,
                        theme.k8s.running.fg,
                    )
                    .build(k);
                abs_col = abs_col.child(mem_chart);
            }
            abs_col
        };

        card_shell(theme)
            .grow(2.0)
            .min_w(300.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text("CPU & Memory Utilization Trend")
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(chip_pill(&source_badge, theme))
                    .child(chip_pill(
                        if use_normalized_pct {
                            "% of alloc"
                        } else {
                            "absolute units"
                        },
                        theme,
                    ))
                    .child(
                        Button::new(if gui.pulse_chart_table_view {
                            "Chart"
                        } else {
                            "Table"
                        })
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::TogglePulseChartTableView);
                        })
                        .build(k)
                        .key("pulse-chart-table-toggle"),
                    ),
            )
            .child(if gui.pulse_chart_table_view {
                let mut tbl = col().w_full().gap(4.0);
                for (name, series_opt) in [("CPU", cpu_series), ("Memory", mem_series)] {
                    if let Some(s) = series_opt {
                        let last = s
                            .points
                            .last()
                            .map(|p| format_series_point(lang, s.unit, p.value))
                            .unwrap_or_else(|| "—".to_owned());
                        tbl = tbl.child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    text(format!("{name} ({})", s.label))
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_base)
                                        .grow(1.0)
                                        .min_w(0.0),
                                )
                                .child(chip_pill(&format!("{} pts", s.points.len()), theme))
                                .child(status_pill(&last, theme.k8s.running, theme)),
                        );
                    }
                }
                tbl
            } else {
                chart_el
            })
    } else {
        card_shell(theme)
            .grow(2.0)
            .min_w(300.0)
            .child(
                text("CPU & Memory Utilization Trend")
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(
                text("No metrics time-series received yet. Click Refresh to poll metrics.k8s.io.")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
    };

    let pod_bar_chart = BarChart::new("pulse-pod-health-bars")
        .label("Pod health breakdown")
        .horizontal()
        .bar("Healthy", pods_healthy as f32)
        .bar("Degraded", pods_degraded as f32)
        .bar("Failed", pods_failed as f32)
        .color(k.c.text_accent)
        .format(|v| format!("{v:.0}"))
        .build(k);

    let sanitizer_widget = if let Some(report) = &cs.sanitizer_report {
        let sc = if report.score >= 85 {
            theme.k8s.running
        } else if report.score >= 65 {
            theme.k8s.pending
        } else {
            theme.k8s.failed
        };
        row()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .center_y()
            .child(score_ring(
                report.score as f32 / 100.0,
                40.0,
                sc.fg,
                k.c.icon_muted,
                "Cluster Sanitizer Score",
            ))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        row()
                            .gap(6.0)
                            .center_y()
                            .child(
                                text(format!("{}/100", report.score))
                                    .font(theme.ty_section)
                                    .color(sc.fg),
                            )
                            .child(status_pill(&format!("Grade {}", report.grade), sc, theme)),
                    )
                    .child(
                        text(format!("{} findings reported", report.findings.len()))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            )
            .child(
                Button::new("Open")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Sanitizer));
                    })
                    .build(k),
            )
    } else {
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(
                text("Sanitizer not yet run")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new("Scan")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Sanitizer));
                    })
                    .build(k),
            )
    };

    let side_card = card_shell(theme)
        .grow(1.0)
        .min_w(260.0)
        .child(
            text("Workload Health & Sanitizer")
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(pod_bar_chart)
        .child(h_divider(k.c.border_muted))
        .child(sanitizer_widget);

    charts_row = charts_row.child(cpu_mem_card).child(side_card);
    content = content.child(charts_row);

    // 4. Lower Triage Split: Degraded Workloads + Live Events Feed
    let mut lower_row = row().w_full().min_w(0.0).gap(12.0).flex_wrap().shrink();

    let mut problem_card = card_shell(theme).grow(1.0).min_w(280.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(
                text("Degraded Workloads Triage")
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(chip_pill(&format!("{}", failing_pods.len()), theme)),
    );
    if failing_pods.is_empty() {
        problem_card = problem_card.child(
            text("All observed pods are healthy.")
                .font(k.ty.small)
                .color(theme.k8s.running.fg),
        );
    } else {
        for rec in failing_pods.into_iter().take(6) {
            let nav_key = rec.key.clone();
            let log_key = rec.key.clone();
            let status = effective_status_label(rec);
            let colors = theme.status_colors(&status, rec.health);
            problem_card = problem_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .py(3.0)
                    .child(
                        text(rec.key.display_qualified())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(&status, colors, theme))
                    .child(
                        Button::new("Logs")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::StartLogsForKey {
                                        key: log_key.clone(),
                                        previous: true,
                                    },
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("Inspect")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::OpenInspector {
                                        key: nav_key.clone(),
                                        tab: InspectorTab::Overview,
                                    },
                                );
                            })
                            .build(k),
                    ),
            );
        }
    }

    let mut events_card = card_shell(theme).grow(1.0).min_w(280.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "nav.events"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new(if gui.pulse_events_warnings_only {
                    "Warnings ●"
                } else {
                    "Warnings Only"
                })
                .variant(if gui.pulse_events_warnings_only {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePulseEventsWarningsOnly);
                })
                .build(k)
                .key("pulse-ev-warnings-toggle"),
            )
            .child(
                Button::new("Timeline")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Timeline));
                    })
                    .build(k),
            ),
    );
    let hist = compute_pulse_event_burst(
        cs,
        &gui.namespace_scope,
        gui.pulse_events_warnings_only,
        ctx.now_ms,
    );
    let mut burst_meta = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            &format!("{} warn · {} normal", hist.total_warning, hist.total_normal),
            theme,
        ));
    if hist.burst_detected {
        burst_meta = burst_meta.child(status_pill("Burst detected", theme.k8s.failed, theme));
    }
    if let Some((reason, cnt)) = &hist.top_reason {
        burst_meta = burst_meta.child(chip_pill(&format!("top: {reason} ({cnt})"), theme));
    }
    let burst_chart = {
        let mut chart = BarChart::new("pulse-ev-burst-histogram")
            .label("Event burst histogram")
            .color(if gui.pulse_events_warnings_only || hist.burst_detected {
                theme.k8s.failed.fg
            } else {
                theme.k8s.pending.fg
            })
            .format(|v| format!("{v:.0}"));
        for (lbl, cnt) in &hist.buckets {
            chart = chart.bar(lbl.clone(), *cnt as f32);
        }
        chart.build(k)
    };
    events_card = events_card.child(burst_meta).child(burst_chart);

    let visible_events: Vec<_> = cs
        .timeline_entries
        .iter()
        .filter(|ev| {
            !gui.pulse_events_warnings_only
                || matches!(ev.health, HealthLevel::Error | HealthLevel::Warning)
        })
        .take(6)
        .collect();
    if visible_events.is_empty() {
        events_card = events_card.child(
            text("Cluster events will stream here as watches receive updates.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for ev in visible_events {
            let ev_color = theme.status_colors(&ev.summary, ev.health);
            events_card = events_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .py(3.0)
                    .child(
                        el().size(7.0, 7.0)
                            .radius(4.0)
                            .fill(ev_color.fg)
                            .shrink_by(0.0)
                            .a11y_hidden(),
                    )
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(1.0)
                            .child(
                                text(ev.target_name.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(
                                text(ev.summary.clone())
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            ),
                    )
                    .child(chip_pill(
                        &format_record_age(lang, ev.timestamp_epoch_ms, ctx.now_ms),
                        theme,
                    )),
            );
        }
    }

    if !cs.prometheus_alerts.is_empty() {
        let mut alert_strip = card_shell(theme).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(format!(
                        "Active Prometheus Alerts ({})",
                        cs.prometheus_alerts.len()
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    Button::new("Open PromQL")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::PromQl));
                        })
                        .build(k),
                ),
        );
        let mut pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for a in cs.prometheus_alerts.iter().take(6) {
            let h = if a.severity.eq_ignore_ascii_case("critical") {
                HealthLevel::Error
            } else {
                HealthLevel::Warning
            };
            pills = pills.child(status_pill(
                &format!("{} ({})", a.name, a.severity),
                theme.status_colors(&a.severity, h),
                theme,
            ));
        }
        alert_strip = alert_strip.child(pills);
        content = content.child(alert_strip);
    }

    // F-20.6 Alert / Event Correlated Incidents Card
    let mut incidents_card = card_shell(theme)
        .key("pulse-correlated-incidents-card")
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
                    text(tr(lang, "incidents.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("{}", cs.incidents.len()), theme))
                .child(
                    Button::new(tr(lang, "shell.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::BuildIncidents);
                        })
                        .build(k)
                        .key("pulse-incidents-refresh-btn"),
                ),
        );
    if cs.incidents.is_empty() {
        incidents_card = incidents_card.child(
            text("No correlated incidents detected. Click Refresh to correlate alerts, warning events, and topology.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for inc in &cs.incidents {
            let sev_colors = theme.status_colors(&inc.title, inc.severity);
            let alerts_label = tr_fmt(
                lang,
                "incidents.alerts_count",
                &[("count", &inc.alert_names.len().to_string())],
            );
            let events_label = tr_fmt(
                lang,
                "incidents.events_count",
                &[("count", &inc.warning_event_count.to_string())],
            );
            let mut inc_hdr = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    match inc.severity {
                        HealthLevel::Error => "CRITICAL",
                        HealthLevel::Warning => "WARNING",
                        HealthLevel::Pending => "PENDING",
                        HealthLevel::Healthy => "HEALTHY",
                        HealthLevel::Unknown => "INFO",
                    },
                    sev_colors,
                    theme,
                ))
                .child(
                    text(inc.title.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                )
                .child(chip_pill(&alerts_label, theme))
                .child(chip_pill(&events_label, theme))
                .child(chip_pill(
                    &format!("{} resources", inc.affected_resources.len()),
                    theme,
                ));
            if let Some(root_key) = &inc.root_candidate {
                let nav_root = root_key.clone();
                let root_label = format!(
                    "{}: {}",
                    tr(lang, "incidents.root_candidate"),
                    root_key.display_qualified()
                );
                inc_hdr = inc_hdr.child(
                    Button::new(root_label)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: nav_root.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("pulse-incident-root-{}", inc.id)),
                );
            }
            let mut inc_box = col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, sev_colors.border.alpha(0.6))
                .child(inc_hdr);
            if !inc.summary.trim().is_empty() {
                inc_box = inc_box.child(
                    text(inc.summary.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            incidents_card = incidents_card.child(inc_box);
        }
    }
    content = content.child(incidents_card);

    lower_row = lower_row.child(problem_card).child(events_card);
    content = content.child(lower_row);

    col()
        .key("pulse-view")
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

fn utilization_color(pct: f32, theme: &crate::theme::ClustivoTheme) -> Color {
    if pct >= 0.90 {
        theme.k8s.failed.fg
    } else if pct >= 0.75 {
        theme.k8s.pending.fg
    } else {
        theme.k8s.running.fg
    }
}

fn source_label(src: MetricsSourceKind) -> &'static str {
    match src {
        MetricsSourceKind::PrometheusProxy => "Prometheus Proxy",
        MetricsSourceKind::PrometheusExternal => "Prometheus",
        MetricsSourceKind::MetricsServer => "metrics.k8s.io",
        MetricsSourceKind::RequestsLimits => "Requests/Limits",
        MetricsSourceKind::KubeletStats => "Kubelet Stats",
    }
}

fn kpi_tile(
    label: &str,
    value: &str,
    accent: Color,
    subtitle: &str,
    bar_frac: Option<f32>,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let mut tile = col()
        .w(168.0)
        .grow(1.0)
        .min_w(136.0)
        .padding(11.0)
        .gap(4.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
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
        );
    if let Some(frac) = bar_frac {
        tile = tile.child(Progress::new(Some(frac.clamp(0.0, 1.0))).build(k));
    }
    tile.child(
        text(subtitle)
            .font(k.ty.small)
            .color(k.c.text_faint)
            .truncate()
            .shrink()
            .min_w(0.0),
    )
}

/// Counts DRA `ResourceSlice` objects across all `resource.k8s.io/*` API versions (`T4-14`).
#[must_use]
fn count_dra_resource_slices(
    resources_by_kind: &BTreeMap<String, Vec<clustivo_types::ResourceRecord>>,
) -> usize {
    resources_by_kind
        .iter()
        .filter(|(k, _)| k.starts_with("resource.k8s.io/") && k.ends_with("/ResourceSlice"))
        .map(|(_, v)| v.len())
        .sum()
}

/// Normalizes a metrics time series against cluster allocatable capacity (`T4-30`).
#[must_use]
fn normalize_series_against_allocatable(
    series: &clustivo_types::MetricsSeries,
    allocatable: Option<u64>,
) -> Vec<f32> {
    series
        .points
        .iter()
        .map(|p| {
            if series.unit == MetricUnit::Percent {
                (p.value as f32).clamp(0.0, 100.0)
            } else if let Some(alloc) = allocatable.filter(|&a| a > 0) {
                ((p.value / alloc as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                p.value as f32
            }
        })
        .collect()
}

fn format_series_point(lang: clustivo_types::Language, unit: MetricUnit, value: f64) -> String {
    match unit {
        MetricUnit::Millicores => format_millicores(lang, value.max(0.0).round() as u64),
        MetricUnit::Bytes => format_bytes(lang, value.max(0.0).round() as u64),
        MetricUnit::Percent => format!("{value:.1}%"),
        _ => format!("{value:.1}"),
    }
}

struct PulseEventBurst {
    buckets: Vec<(String, u32)>,
    total_normal: u32,
    total_warning: u32,
    burst_detected: bool,
    top_reason: Option<(String, u32)>,
}

/// Computes an Event Burst Histogram over cluster `Event` records (falling back to
/// `timeline_entries`) with anomaly burst detection matching `clustivo-analysis` (`T4-52`).
fn compute_pulse_event_burst(
    cs: &crate::state::ClusterRuntimeState,
    ns_scope: &NamespaceScope,
    warnings_only: bool,
    now_ms: i64,
) -> PulseEventBurst {
    const N_BUCKETS: usize = 6;
    const BUCKET_MS: i64 = 60_000;
    let labels = ["-5m", "-4m", "-3m", "-2m", "-1m", "now"];
    let mut counts = [0_u32; N_BUCKETS];
    let mut total_normal = 0_u32;
    let mut total_warning = 0_u32;
    let mut reason_counts: BTreeMap<String, u32> = BTreeMap::new();

    let event_records: Vec<&clustivo_types::ResourceRecord> = cs
        .resources_by_kind
        .iter()
        .filter(|(k, _)| k.ends_with("/Event"))
        .flat_map(|(_, recs)| recs.iter())
        .filter(|r| ns_scope.matches(r.key.namespace.as_deref()))
        .collect();

    if !event_records.is_empty() {
        for ev in event_records {
            let is_warning = ev.health == HealthLevel::Warning
                || ev.health == HealthLevel::Error
                || ev.status_phase.eq_ignore_ascii_case("warning");
            if is_warning {
                total_warning += 1;
            } else {
                total_normal += 1;
            }
            if warnings_only && !is_warning {
                continue;
            }
            let age_buckets = ((now_ms - ev.created_at_epoch_ms).max(0) / BUCKET_MS) as usize;
            let idx = (N_BUCKETS - 1).saturating_sub(age_buckets.min(N_BUCKETS - 1));
            counts[idx] += 1;
            if let Some(reason) = ev
                .extra_columns
                .get("reason")
                .or_else(|| ev.extra_columns.get("Reason"))
                .filter(|s| !s.trim().is_empty())
            {
                *reason_counts.entry(reason.clone()).or_insert(0) += 1;
            }
        }
    } else {
        for ev in &cs.timeline_entries {
            if !ns_scope.matches(ev.namespace.as_deref()) {
                continue;
            }
            let is_warning = matches!(ev.health, HealthLevel::Error | HealthLevel::Warning);
            if is_warning {
                total_warning += 1;
            } else {
                total_normal += 1;
            }
            if warnings_only && !is_warning {
                continue;
            }
            let age_buckets = ((now_ms - ev.timestamp_epoch_ms).max(0) / BUCKET_MS) as usize;
            let idx = (N_BUCKETS - 1).saturating_sub(age_buckets.min(N_BUCKETS - 1));
            counts[idx] += 1;
        }
    }

    let total: u32 = counts.iter().sum();
    let peak = counts.iter().copied().max().unwrap_or(0);
    let avg = total as f64 / N_BUCKETS as f64;
    let burst_detected = peak >= 3 && (peak as f64) >= (avg * 2.0).max(3.0);
    let top_reason = reason_counts
        .into_iter()
        .max_by(|(rk_a, ca), (rk_b, cb)| ca.cmp(cb).then_with(|| rk_b.cmp(rk_a)));

    PulseEventBurst {
        buckets: labels
            .iter()
            .zip(counts)
            .map(|(l, c)| ((*l).to_owned(), c))
            .collect(),
        total_normal,
        total_warning,
        burst_detected,
        top_reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{
        ClusterId, MetricPoint, MetricsSeries, ObjectKey, ResourceCategory, ResourceKindRef,
        ResourceUid,
    };

    #[test]
    fn dra_count_aggregates_all_resource_k8s_io_versions() {
        let mut by_kind = BTreeMap::new();
        let make_rec = |version: &str, name: &str| clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: "resource.k8s.io".to_owned(),
                    version: version.to_owned(),
                    kind: "ResourceSlice".to_owned(),
                    plural: "resourceslices".to_owned(),
                    namespaced: false,
                    short_names: Vec::new(),
                    category: ResourceCategory::Cluster,
                },
                namespace: None,
                name: name.to_owned(),
                uid: ResourceUid::new(format!("uid-{version}-{name}")),
            },
            ..Default::default()
        };
        by_kind.insert(
            "resource.k8s.io/v1beta1/ResourceSlice".to_owned(),
            vec![make_rec("v1beta1", "s1")],
        );
        by_kind.insert(
            "resource.k8s.io/v1/ResourceSlice".to_owned(),
            vec![make_rec("v1", "s2"), make_rec("v1", "s3")],
        );
        assert_eq!(count_dra_resource_slices(&by_kind), 3);
    }

    #[test]
    fn cpu_series_normalizes_against_allocatable_not_synthetic_max() {
        let series = MetricsSeries {
            id: "cpu".to_owned(),
            label: "CPU".to_owned(),
            unit: MetricUnit::Millicores,
            source: MetricsSourceKind::MetricsServer,
            points: vec![
                MetricPoint {
                    timestamp_epoch_ms: 1,
                    value: 2000.0,
                },
                MetricPoint {
                    timestamp_epoch_ms: 2,
                    value: 4000.0,
                },
            ],
        };
        let norm = normalize_series_against_allocatable(&series, Some(8000));
        assert_eq!(norm, vec![25.0, 50.0]);
    }
}

//! High-Density Pod/Node Tile Heatmap (`F-11.6`):
//! Group-by (`Node`, `Namespace`, `Zone`, `Label`), Color-by (`Status`, `CPU %`, `Memory %`, `Restarts`),
//! clickable dense tile grid opening the Pod/Node Inspector Drawer.

use std::collections::BTreeMap;

use clustivo_i18n::tr;
use clustivo_types::{HealthLevel, ResourceRecord};
use rune::{Color, El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{
    GuiAction, HeatmapColorBy, HeatmapGroupBy, InspectorTab, effective_status_label,
};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, health_dot_color, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let cs = gui.active_cluster_state();

    let pods = cs
        .and_then(|c| c.resources_by_kind.get("/v1/Pod"))
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let nodes = cs
        .and_then(|c| c.resources_by_kind.get("/v1/Node"))
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let node_zones: BTreeMap<&str, &str> = nodes
        .iter()
        .filter_map(|n| {
            n.labels
                .get("topology.kubernetes.io/zone")
                .map(|z| (n.key.name.as_str(), z.as_str()))
        })
        .collect();

    let header = view_header(
        tr(lang, "heatmap.title"),
        &format!(
            "{} pods · {} nodes · {}: {}",
            pods.len(),
            nodes.len(),
            tr(lang, "heatmap.group_by"),
            gui.heatmap_group_by.label_for(lang)
        ),
        None,
        theme,
    );

    let mut controls = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "heatmap.group_by")))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
    for g in HeatmapGroupBy::ALL {
        controls = controls.child(
            Button::new(g.label_for(lang))
                .variant(if gui.heatmap_group_by == g {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetHeatmapGroupBy(g));
                })
                .build(k),
        );
    }
    controls = controls.child(
        text(format!("{}:", tr(lang, "heatmap.color_by")))
            .font(theme.ty_overline)
            .color(k.c.text_muted),
    );
    for c in HeatmapColorBy::ALL {
        controls = controls.child(
            Button::new(c.label_for(lang))
                .variant(if gui.heatmap_color_by == c {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetHeatmapColorBy(c));
                })
                .build(k),
        );
    }

    let grid = if pods.is_empty() {
        empty_state(
            "No Pods Loaded",
            "Connect to a cluster to visualize high-density Pod & Node tiles.",
            theme,
        )
    } else {
        let mut groups: BTreeMap<String, Vec<&ResourceRecord>> = BTreeMap::new();
        for pod in pods {
            let gkey = match gui.heatmap_group_by {
                HeatmapGroupBy::Node => pod
                    .node_name
                    .clone()
                    .unwrap_or_else(|| "unscheduled".to_owned()),
                HeatmapGroupBy::Namespace => pod
                    .key
                    .namespace
                    .clone()
                    .unwrap_or_else(|| "cluster".to_owned()),
                HeatmapGroupBy::Zone => pod
                    .node_name
                    .as_deref()
                    .and_then(|nn| node_zones.get(nn).copied())
                    .unwrap_or("default-zone")
                    .to_owned(),
                HeatmapGroupBy::Label => pod
                    .labels
                    .get("app")
                    .or_else(|| pod.labels.get("app.kubernetes.io/name"))
                    .cloned()
                    .unwrap_or_else(|| "unlabeled".to_owned()),
            };
            groups.entry(gkey).or_default().push(pod);
        }

        let mut stack = col().w_full().min_w(0.0).gap(10.0);
        for (group_name, group_pods) in groups {
            let unhealthy = group_pods
                .iter()
                .filter(|p| p.health != HealthLevel::Healthy)
                .count();
            let mut tiles = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            for pod in group_pods.iter().take(120) {
                let (tile_color, metric_badge) =
                    tile_color_and_badge(pod, gui.heatmap_color_by, theme);
                let key_click = pod.key.clone();
                tiles = tiles.child(
                    col()
                        .role("button")
                        .label(format!("{} {}", pod.key.name, metric_badge))
                        .w(148.0)
                        .padding(7.0)
                        .gap(3.0)
                        .radius(6.0)
                        .fill(tile_color.alpha(0.16))
                        .border(1.0, tile_color.alpha(0.55))
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: key_click.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .child(
                            text(pod.key.name.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .w_full()
                                .min_w(0.0),
                        )
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(4.0)
                                .center_y()
                                .child(chip_pill(&metric_badge, theme)),
                        ),
                );
            }

            let maybe_node_key = nodes
                .iter()
                .find(|n| n.key.name == group_name)
                .map(|n| n.key.clone());
            let mut grp_hdr = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(group_name)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("{} pods", group_pods.len()), theme))
                .child(chip_pill(&format!("{unhealthy} non-healthy"), theme));
            if let Some(nk) = maybe_node_key {
                grp_hdr = grp_hdr.child(
                    Button::new("Inspect Node")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: nk.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k),
                );
            }
            stack = stack.child(card_shell(theme).gap(8.0).child(grp_hdr).child(tiles));
        }
        stack
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(controls)
        .child(h_divider(k.c.border_weak))
        .child(grid);

    col()
        .key("heatmap-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k)
}

fn tile_color_and_badge(
    pod: &ResourceRecord,
    color_by: HeatmapColorBy,
    theme: &ClustivoTheme,
) -> (Color, String) {
    match color_by {
        HeatmapColorBy::Status => (
            health_dot_color(pod.health, theme),
            effective_status_label(pod),
        ),
        HeatmapColorBy::CpuPct => {
            let used = pod.cpu_usage_m.unwrap_or(0);
            let limit = pod.cpu_limit_m.or(pod.cpu_request_m).unwrap_or(500).max(1);
            let pct = ((used as f32 / limit as f32) * 100.0).clamp(0.0, 200.0);
            let col = if pct >= 90.0 {
                theme.k8s.failed.fg
            } else if pct >= 70.0 {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            };
            (col, format!("{pct:.0}% CPU"))
        }
        HeatmapColorBy::MemoryPct => {
            let used = pod.mem_usage_bytes.unwrap_or(0);
            let limit = pod
                .mem_limit_bytes
                .or(pod.mem_request_bytes)
                .unwrap_or(512 * 1024 * 1024)
                .max(1);
            let pct = ((used as f32 / limit as f32) * 100.0).clamp(0.0, 200.0);
            let col = if pct >= 90.0 {
                theme.k8s.failed.fg
            } else if pct >= 70.0 {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            };
            (col, format!("{pct:.0}% MEM"))
        }
        HeatmapColorBy::Restarts => {
            let r = pod.restarts.unwrap_or(0);
            let col = if r >= 5 {
                theme.k8s.failed.fg
            } else if r >= 1 {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            };
            (col, format!("{r} restarts"))
        }
    }
}

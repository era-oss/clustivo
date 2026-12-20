//! High-Density Pod/Node Tile Heatmap (`F-11.6`, `T4-37`):
//! - Faithful `build_pod_heatmap` / `build_node_heatmap` grouping & coloring semantics
//! - Pods/Nodes toggle, active namespace scope filtering, custom Label key input
//! - Shows `"n/a"` (neutral) when CPU/Memory metrics are absent — never fake green `0%`
//! - Paginated `+N more` expansion instead of silent 120-tile truncation

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use clustivo_i18n::tr;
use clustivo_types::{HealthLevel, NamespaceScope, ObjectKey, ResourceRecord};
use rune::{Color, El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, HeatmapColorBy, HeatmapGroupBy, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, view_header};

/// Default per-group visible tile page size before showing `+N more` (`T4-37`).
const DEFAULT_TILE_PAGE_SIZE: usize = 120;

/// View-local Pods (`false`) vs Nodes (`true`) heatmap mode (`T4-37`).
static HEATMAP_NODES_MODE: AtomicBool = AtomicBool::new(false);

/// View-local tile display limit per group (`T4-37`).
static HEATMAP_TILE_LIMIT: AtomicUsize = AtomicUsize::new(DEFAULT_TILE_PAGE_SIZE);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum HeatmapSeverity {
    Healthy,
    Pending,
    Warning,
    Critical,
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
struct HeatmapTile {
    key: ObjectKey,
    name: String,
    intensity: f32,
    severity: HeatmapSeverity,
    display_metric: String,
}

#[derive(Clone, Debug, PartialEq)]
struct HeatmapGroup {
    group_key: String,
    tiles: Vec<HeatmapTile>,
    unhealthy_count: usize,
}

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

    let nodes_mode = HEATMAP_NODES_MODE.load(Ordering::Relaxed);
    let tile_limit = HEATMAP_TILE_LIMIT
        .load(Ordering::Relaxed)
        .max(DEFAULT_TILE_PAGE_SIZE);
    let custom_label_key = gui.widgets.custom_label_col_edit.text.trim().to_owned();

    let groups = if nodes_mode {
        build_node_heatmap_groups(
            nodes,
            gui.heatmap_group_by,
            gui.heatmap_color_by,
            &custom_label_key,
        )
    } else {
        build_pod_heatmap_groups(
            pods,
            nodes,
            gui.heatmap_group_by,
            gui.heatmap_color_by,
            &gui.namespace_scope,
            &custom_label_key,
        )
    };
    let total_tiles: usize = groups.iter().map(|g| g.tiles.len()).sum();

    let header = view_header(
        tr(lang, "heatmap.title"),
        &format!(
            "{} {} shown · {} pods · {} nodes · {}: {}",
            total_tiles,
            if nodes_mode { "nodes" } else { "pods" },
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
            Button::new("Pods")
                .variant(if !nodes_mode {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                    HEATMAP_NODES_MODE.store(false, Ordering::Relaxed);
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("heatmap-mode-pods"),
        )
        .child(
            Button::new("Nodes")
                .variant(if nodes_mode {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                    HEATMAP_NODES_MODE.store(true, Ordering::Relaxed);
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("heatmap-mode-nodes"),
        )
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
    if gui.heatmap_group_by == HeatmapGroupBy::Label {
        controls = controls.child(
            TextInput::new(&gui.widgets.custom_label_col_edit)
                .placeholder("label key (default: app)")
                .label("Heatmap Label Key")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.custom_label_col_edit)
                .on_change(move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("heatmap-custom-label-input")
                .w(170.0),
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

    let grid = if groups.is_empty() {
        empty_state(
            if nodes_mode {
                "No Nodes Loaded"
            } else {
                "No Matching Pods"
            },
            if nodes_mode {
                "Connect to a cluster to visualize Node tiles."
            } else {
                "Connect to a cluster or broaden the active Namespace filter to visualize Pod tiles."
            },
            theme,
        )
    } else {
        let mut stack = col().w_full().min_w(0.0).gap(10.0);
        for grp in groups {
            let group_total = grp.tiles.len();
            let hidden_count = group_total.saturating_sub(tile_limit);
            let mut tiles = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            for tile in grp.tiles.iter().take(tile_limit) {
                let tile_color = severity_color(tile.severity, theme);
                let key_click = tile.key.clone();
                tiles = tiles.child(
                    col()
                        .role("button")
                        .label(format!("{} {}", tile.name, tile.display_metric))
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
                            text(tile.name.clone())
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
                                .child(chip_pill(&tile.display_metric, theme)),
                        ),
                );
            }
            if hidden_count > 0 {
                let next_limit = tile_limit.saturating_add(DEFAULT_TILE_PAGE_SIZE);
                tiles = tiles.child(
                    Button::new(format!("+{hidden_count} more"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                            HEATMAP_TILE_LIMIT.store(next_limit, Ordering::Relaxed);
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key(format!("heatmap-more-{}", grp.group_key)),
                );
            } else if tile_limit > DEFAULT_TILE_PAGE_SIZE && group_total > DEFAULT_TILE_PAGE_SIZE {
                tiles = tiles.child(
                    Button::new("Show 120")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                            HEATMAP_TILE_LIMIT.store(DEFAULT_TILE_PAGE_SIZE, Ordering::Relaxed);
                            s.gui_mut().bump_revision();
                        })
                        .build(k),
                );
            }

            let maybe_node_key = nodes
                .iter()
                .find(|n| n.key.name == grp.group_key)
                .map(|n| n.key.clone());
            let unit_word = if nodes_mode { "nodes" } else { "pods" };
            let mut grp_hdr = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(grp.group_key.clone())
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("{group_total} {unit_word}"), theme))
                .child(chip_pill(
                    &format!("{} non-healthy", grp.unhealthy_count),
                    theme,
                ));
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

fn severity_color(sev: HeatmapSeverity, theme: &ClustivoTheme) -> Color {
    match sev {
        HeatmapSeverity::Healthy => theme.k8s.running.fg,
        HeatmapSeverity::Pending => theme.k8s.pending.fg,
        HeatmapSeverity::Warning => theme.k8s.pending.fg,
        HeatmapSeverity::Critical => theme.k8s.failed.fg,
        HeatmapSeverity::Unknown => theme.k8s.neutral.fg,
    }
}

const fn severity_hotness(sev: HeatmapSeverity) -> u8 {
    match sev {
        HeatmapSeverity::Critical => 4,
        HeatmapSeverity::Warning => 3,
        HeatmapSeverity::Pending => 2,
        HeatmapSeverity::Unknown => 1,
        HeatmapSeverity::Healthy => 0,
    }
}

fn compute_utilization_pct(
    usage: Option<u64>,
    limit: Option<u64>,
    request: Option<u64>,
    fallback_alloc: Option<u64>,
) -> Option<f32> {
    let used = usage?;
    let denom = limit.or(request).or(fallback_alloc)?;
    if denom == 0 {
        return None;
    }
    Some(((used as f64 / denom as f64) * 100.0) as f32)
}

fn pct_to_severity(pct: f32) -> HeatmapSeverity {
    if pct >= 90.0 {
        HeatmapSeverity::Critical
    } else if pct >= 75.0 {
        HeatmapSeverity::Warning
    } else {
        HeatmapSeverity::Healthy
    }
}

fn color_tile(
    rec: &ResourceRecord,
    color_by: HeatmapColorBy,
    cpu_pct: Option<f32>,
    mem_pct: Option<f32>,
    restarts: u32,
) -> (f32, HeatmapSeverity, String) {
    match color_by {
        HeatmapColorBy::Status => {
            let (intensity, sev) = match rec.health {
                HealthLevel::Healthy => (0.15, HeatmapSeverity::Healthy),
                HealthLevel::Pending => (0.45, HeatmapSeverity::Pending),
                HealthLevel::Warning => (0.70, HeatmapSeverity::Warning),
                HealthLevel::Error => (1.0, HeatmapSeverity::Critical),
                HealthLevel::Unknown => (0.25, HeatmapSeverity::Unknown),
            };
            (intensity, sev, rec.status_phase.clone())
        }
        HeatmapColorBy::CpuPct => match cpu_pct {
            Some(pct) => (
                (pct / 100.0).clamp(0.0, 1.0),
                pct_to_severity(pct),
                format!("{pct:.0}% CPU"),
            ),
            None => (0.0, HeatmapSeverity::Unknown, "n/a".to_owned()),
        },
        HeatmapColorBy::MemoryPct => match mem_pct {
            Some(pct) => (
                (pct / 100.0).clamp(0.0, 1.0),
                pct_to_severity(pct),
                format!("{pct:.0}% Mem"),
            ),
            None => (0.0, HeatmapSeverity::Unknown, "n/a".to_owned()),
        },
        HeatmapColorBy::Restarts => {
            let intensity = (restarts as f32 / 10.0).clamp(0.0, 1.0);
            let sev = if restarts >= 5 {
                HeatmapSeverity::Critical
            } else if restarts >= 1 {
                HeatmapSeverity::Warning
            } else {
                HeatmapSeverity::Healthy
            };
            (intensity, sev, format!("{restarts} restarts"))
        }
    }
}

fn extract_node_allocatable(node: &ResourceRecord) -> (u64, u64) {
    let cpu = node
        .cpu_limit_m
        .or(node.cpu_request_m)
        .or_else(|| {
            node.summary_json
                .as_ref()
                .and_then(|j| j.pointer("/status/allocatable/cpu"))
                .and_then(|v| v.as_str())
                .and_then(|s| clustivo_types::Quantity::parse(s).ok())
                .and_then(|q| q.to_cpu_millicores().ok())
                .map(|m| m.0)
        })
        .unwrap_or(0);
    let mem = node
        .mem_limit_bytes
        .or(node.mem_request_bytes)
        .or_else(|| {
            node.summary_json
                .as_ref()
                .and_then(|j| j.pointer("/status/allocatable/memory"))
                .and_then(|v| v.as_str())
                .and_then(|s| clustivo_types::Quantity::parse(s).ok())
                .and_then(|q| q.to_memory_bytes().ok())
                .map(|b| b.0)
        })
        .unwrap_or(0);
    (cpu, mem)
}

fn detect_node_pool(node: &ResourceRecord) -> String {
    for key in [
        "eks.amazonaws.com/nodegroup",
        "cloud.google.com/gke-nodepool",
        "agentpool",
        "karpenter.sh/nodepool",
        "node.kubernetes.io/instance-type",
    ] {
        if let Some(v) = node.labels.get(key)
            && !v.trim().is_empty()
        {
            return v.clone();
        }
    }
    "default-pool".to_owned()
}

fn build_pod_heatmap_groups(
    pods: &[ResourceRecord],
    nodes: &[ResourceRecord],
    group_by: HeatmapGroupBy,
    color_by: HeatmapColorBy,
    ns_scope: &NamespaceScope,
    custom_label_key: &str,
) -> Vec<HeatmapGroup> {
    let mut node_zones: HashMap<&str, String> = HashMap::new();
    let mut node_caps: HashMap<&str, (u64, u64)> = HashMap::new();
    for node in nodes {
        let zone = node
            .labels
            .get("topology.kubernetes.io/zone")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/zone"))
            .cloned()
            .unwrap_or_else(|| "unknown-zone".to_owned());
        node_zones.insert(node.key.name.as_str(), zone);
        node_caps.insert(node.key.name.as_str(), extract_node_allocatable(node));
    }

    let mut groups_map: BTreeMap<String, Vec<HeatmapTile>> = BTreeMap::new();
    for pod in pods {
        if !ns_scope.matches(pod.key.namespace.as_deref()) {
            continue;
        }

        let group_key = match group_by {
            HeatmapGroupBy::Node => pod
                .node_name
                .clone()
                .unwrap_or_else(|| "unscheduled".to_owned()),
            HeatmapGroupBy::Namespace => pod
                .key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned()),
            HeatmapGroupBy::Zone => pod
                .node_name
                .as_deref()
                .and_then(|nn| node_zones.get(nn).cloned())
                .unwrap_or_else(|| "unscheduled".to_owned()),
            HeatmapGroupBy::Label => {
                if !custom_label_key.is_empty() {
                    pod.labels
                        .get(custom_label_key)
                        .cloned()
                        .unwrap_or_else(|| "(unlabeled)".to_owned())
                } else {
                    pod.labels
                        .get("app")
                        .or_else(|| pod.labels.get("app.kubernetes.io/name"))
                        .cloned()
                        .unwrap_or_else(|| "(unlabeled)".to_owned())
                }
            }
        };

        let (node_cpu, node_mem) = pod
            .node_name
            .as_deref()
            .and_then(|nn| node_caps.get(nn).copied())
            .unwrap_or((0, 0));

        let cpu_pct = compute_utilization_pct(
            pod.cpu_usage_m,
            pod.cpu_limit_m.filter(|&v| v > 0),
            pod.cpu_request_m.filter(|&v| v > 0),
            (node_cpu > 0).then_some(node_cpu),
        );
        let mem_pct = compute_utilization_pct(
            pod.mem_usage_bytes,
            pod.mem_limit_bytes.filter(|&v| v > 0),
            pod.mem_request_bytes.filter(|&v| v > 0),
            (node_mem > 0).then_some(node_mem),
        );
        let restarts = pod.restarts.unwrap_or(0);
        let (intensity, severity, display_metric) =
            color_tile(pod, color_by, cpu_pct, mem_pct, restarts);

        groups_map.entry(group_key).or_default().push(HeatmapTile {
            key: pod.key.clone(),
            name: pod.key.name.clone(),
            intensity,
            severity,
            display_metric,
        });
    }

    finalize_groups(groups_map)
}

fn build_node_heatmap_groups(
    nodes: &[ResourceRecord],
    group_by: HeatmapGroupBy,
    color_by: HeatmapColorBy,
    custom_label_key: &str,
) -> Vec<HeatmapGroup> {
    let mut groups_map: BTreeMap<String, Vec<HeatmapTile>> = BTreeMap::new();
    for node in nodes {
        let group_key = match group_by {
            HeatmapGroupBy::Zone => node
                .labels
                .get("topology.kubernetes.io/zone")
                .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/zone"))
                .cloned()
                .unwrap_or_else(|| "unknown-zone".to_owned()),
            HeatmapGroupBy::Label => {
                if !custom_label_key.is_empty() {
                    node.labels
                        .get(custom_label_key)
                        .cloned()
                        .unwrap_or_else(|| "(unlabeled)".to_owned())
                } else {
                    node.labels
                        .get("kubernetes.io/role")
                        .or_else(|| node.labels.get("node.kubernetes.io/instance-type"))
                        .cloned()
                        .unwrap_or_else(|| "(unlabeled)".to_owned())
                }
            }
            HeatmapGroupBy::Node | HeatmapGroupBy::Namespace => detect_node_pool(node),
        };
        let (cpu_alloc, mem_alloc) = extract_node_allocatable(node);
        let cpu_pct = compute_utilization_pct(
            node.cpu_usage_m,
            (cpu_alloc > 0).then_some(cpu_alloc),
            None,
            None,
        );
        let mem_pct = compute_utilization_pct(
            node.mem_usage_bytes,
            (mem_alloc > 0).then_some(mem_alloc),
            None,
            None,
        );
        let (intensity, severity, display_metric) = color_tile(node, color_by, cpu_pct, mem_pct, 0);

        groups_map.entry(group_key).or_default().push(HeatmapTile {
            key: node.key.clone(),
            name: node.key.name.clone(),
            intensity,
            severity,
            display_metric,
        });
    }

    finalize_groups(groups_map)
}

fn finalize_groups(groups_map: BTreeMap<String, Vec<HeatmapTile>>) -> Vec<HeatmapGroup> {
    let mut groups = Vec::with_capacity(groups_map.len());
    for (group_key, mut tiles) in groups_map {
        tiles.sort_by(|a, b| {
            severity_hotness(b.severity)
                .cmp(&severity_hotness(a.severity))
                .then_with(|| {
                    b.intensity
                        .partial_cmp(&a.intensity)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.name.cmp(&b.name))
        });
        let unhealthy_count = tiles
            .iter()
            .filter(|t| t.severity != HeatmapSeverity::Healthy)
            .count();
        groups.push(HeatmapGroup {
            group_key,
            tiles,
            unhealthy_count,
        });
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ResourceKindRef, ResourceUid};

    fn sample_pod(name: &str, ns: &str, cpu_usage_m: Option<u64>) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef::pod(),
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("uid-{ns}-{name}")),
            },
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            cpu_usage_m,
            cpu_limit_m: Some(1_000),
            ..Default::default()
        }
    }

    #[test]
    fn missing_metrics_render_na_unknown_and_honors_namespace_scope() {
        let pods = vec![
            sample_pod("api-0", "prod", None),
            sample_pod("worker-0", "staging", Some(500)),
        ];
        let groups = build_pod_heatmap_groups(
            &pods,
            &[],
            HeatmapGroupBy::Namespace,
            HeatmapColorBy::CpuPct,
            &NamespaceScope::Named("prod".to_owned()),
            "",
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group_key, "prod");
        assert_eq!(groups[0].tiles.len(), 1);
        assert_eq!(groups[0].tiles[0].display_metric, "n/a");
        assert_eq!(groups[0].tiles[0].severity, HeatmapSeverity::Unknown);
    }
}

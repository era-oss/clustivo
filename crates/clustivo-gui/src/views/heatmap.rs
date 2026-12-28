//! High-Density Pod/Node Tile Heatmap (`F-11.6`, `T4-37`):
//! - Faithful `build_pod_heatmap` / `build_node_heatmap` grouping & coloring semantics
//! - Pods/Nodes toggle, active namespace scope filtering, custom Label key input
//! - Shows `"n/a"` (neutral) when CPU/Memory metrics are absent — never fake green `0%`
//! - Paginated `+N more` expansion instead of silent 120-tile truncation

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{HealthLevel, NamespaceScope, ObjectKey, ResourceRecord};
use rune::{Color, El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_OBSERVE;
use crate::state::{ActiveView, GuiAction, HeatmapColorBy, HeatmapGroupBy, InspectorTab};
use crate::theme::{ClustivoTheme, chrome};
use crate::view_state::DEFAULT_HEATMAP_TILE_PAGE_SIZE;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

type HeatmapGroupsCacheKey = (
    Option<String>,
    u64,
    bool,
    HeatmapGroupBy,
    HeatmapColorBy,
    u64,
    String,
);

thread_local! {
    static HEATMAP_TABLE_VIEW: Cell<bool> = const { Cell::new(false) };
    static HEATMAP_GROUPS_CACHE: RefCell<Option<(HeatmapGroupsCacheKey, Rc<Vec<HeatmapGroup>>)>> =
        const { RefCell::new(None) };
}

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

    let nodes_mode = gui.view_states.heatmap.nodes_mode;
    let tile_limit = gui.view_states.heatmap.effective_tile_limit();
    let custom_label_key = gui.widgets.custom_label_col_edit.text.trim().to_owned();

    let groups: Rc<Vec<HeatmapGroup>> = {
        let mut ns_hasher = std::collections::hash_map::DefaultHasher::new();
        gui.namespace_scope.hash(&mut ns_hasher);
        let cache_key: HeatmapGroupsCacheKey = (
            cs.map(|c| c.entry.cluster_id.0.clone()),
            cs.map_or(0, |c| c.resources_revision),
            nodes_mode,
            gui.heatmap_group_by,
            gui.heatmap_color_by,
            ns_hasher.finish(),
            custom_label_key.clone(),
        );
        HEATMAP_GROUPS_CACHE.with(|slot| {
            if let Some((ref cached_key, ref cached_groups)) = *slot.borrow()
                && *cached_key == cache_key
            {
                return Rc::clone(cached_groups);
            }
            let built = Rc::new(if nodes_mode {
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
            });
            *slot.borrow_mut() = Some((cache_key, Rc::clone(&built)));
            built
        })
    };
    let total_tiles: usize = groups.iter().map(|g| g.tiles.len()).sum();
    let total_unhealthy: usize = groups.iter().map(|g| g.unhealthy_count).sum();
    let table_view = HEATMAP_TABLE_VIEW.with(Cell::get);

    let view_mode_toggle = row()
        .key("heatmap-view-mode-toggle")
        .shrink_by(0.0)
        .gap(2.0)
        .padding(2.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_muted)
        .center_y()
        .child(
            Button::new(tr(lang, "common.tiles_view"))
                .variant(if !table_view {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    HEATMAP_TABLE_VIEW.with(|c| c.set(false));
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("heatmap-mode-tiles-btn"),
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
                    HEATMAP_TABLE_VIEW.with(|c| c.set(true));
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("heatmap-mode-table-btn"),
        );

    let header = workbench_header(
        tr(lang, "heatmap.title"),
        &tr_fmt(
            lang,
            "heatmap.subtitle",
            &[
                ("shown", &total_tiles.to_string()),
                (
                    "unit",
                    if nodes_mode {
                        tr(lang, "heatmap.nodes_lower")
                    } else {
                        tr(lang, "heatmap.pods_lower")
                    },
                ),
                ("pods", &pods.len().to_string()),
                ("nodes", &nodes.len().to_string()),
                ("group_by_label", tr(lang, "heatmap.group_by")),
                ("group_by", gui.heatmap_group_by.label_for(lang)),
            ],
        ),
        Some(&ICON_OBSERVE),
        Some(view_mode_toggle),
        theme,
    );

    let tiles_s = total_tiles.to_string();
    let groups_s = groups.len().to_string();
    let unhealthy_s = total_unhealthy.to_string();
    let pods_s = pods.len().to_string();
    let nodes_s = nodes.len().to_string();
    let summary_kpis = kpi_strip(
        &[
            KpiItem {
                key: "heatmap-kpi-tiles",
                label: if nodes_mode {
                    tr(lang, "heatmap.kpi_nodes_shown")
                } else {
                    tr(lang, "heatmap.kpi_pods_shown")
                },
                value: &tiles_s,
                value_color: Some(k.c.text_base),
                active: false,
            },
            KpiItem {
                key: "heatmap-kpi-groups",
                label: tr(lang, "heatmap.kpi_groups"),
                value: &groups_s,
                value_color: Some(k.c.info.fg),
                active: false,
            },
            KpiItem {
                key: "heatmap-kpi-unhealthy",
                label: tr(lang, "heatmap.kpi_non_healthy"),
                value: &unhealthy_s,
                value_color: Some(if total_unhealthy > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "heatmap-kpi-inventory",
                label: tr(lang, "common.kpi_pods"),
                value: &pods_s,
                value_color: Some(k.c.text_muted),
                active: !nodes_mode,
            },
            KpiItem {
                key: "heatmap-kpi-nodes",
                label: tr(lang, "common.kpi_nodes"),
                value: &nodes_s,
                value_color: Some(k.c.text_muted),
                active: nodes_mode,
            },
        ],
        theme,
    )
    .key("heatmap-kpi-strip");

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
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().view_states.heatmap.nodes_mode = false;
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
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().view_states.heatmap.nodes_mode = true;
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetHeatmapGroupBy(g));
                })
                .build(k),
        );
    }
    if gui.heatmap_group_by == HeatmapGroupBy::Label {
        controls = controls.child(
            TextInput::new(&gui.widgets.custom_label_col_edit)
                .placeholder(tr(lang, "heatmap.label_key_placeholder"))
                .label(tr(lang, "heatmap.label_key_a11y"))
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetHeatmapColorBy(c));
                })
                .build(k),
        );
    }

    let grid = if groups.is_empty() {
        empty_state_with_action(
            Some(&ICON_OBSERVE),
            if nodes_mode {
                tr(lang, "heatmap.empty_nodes_title")
            } else {
                tr(lang, "heatmap.empty_pods_title")
            },
            if nodes_mode {
                tr(lang, "heatmap.empty_nodes_detail")
            } else {
                tr(lang, "heatmap.empty_pods_detail")
            },
            Some(tr(lang, "heatmap.open_workloads")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
            }),
        )
    } else if table_view {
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
            .key("heatmap-accessible-table")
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
                        text(tr(lang, "heatmap.col_group"))
                            .grow(1.2)
                            .min_w(96.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    )
                    .child(
                        text(tr(lang, "heatmap.col_resource"))
                            .grow(2.0)
                            .min_w(140.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    )
                    .child(
                        text(tr(lang, "heatmap.col_metric_status"))
                            .w(140.0)
                            .shrink_by(0.0)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    ),
            );
        for grp in groups.iter() {
            for tile in grp.tiles.iter().take(tile_limit) {
                let (glyph, colors) = severity_glyph_and_colors(tile.severity, theme);
                let key_click = tile.key.clone();
                table_card = table_card.child(
                    row()
                        .role("button")
                        .label(format!("{} {}", tile.name, tile.display_metric))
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                            text(grp.group_key.clone())
                                .grow(1.2)
                                .min_w(96.0)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink(),
                        )
                        .child(
                            text(tile.name.clone())
                                .grow(2.0)
                                .min_w(140.0)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink(),
                        )
                        .child(spacer())
                        .child(ds_status_pill(&tile.display_metric, glyph, colors, theme)),
                );
            }
        }
        table_card
    } else {
        let mut stack = col().w_full().min_w(0.0).gap(10.0);
        for grp in groups.iter() {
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                tiles = tiles.child(
                    Button::new(tr_fmt(
                        lang,
                        "common.more_count",
                        &[("count", &hidden_count.to_string())],
                    ))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                        s.gui_mut().view_states.heatmap.expand_tile_limit();
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key(format!("heatmap-more-{}", grp.group_key)),
                );
            } else if tile_limit > DEFAULT_HEATMAP_TILE_PAGE_SIZE
                && group_total > DEFAULT_HEATMAP_TILE_PAGE_SIZE
            {
                tiles = tiles.child(
                    Button::new(tr(lang, "heatmap.show_120"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            s.gui_mut().view_states.heatmap.reset_tile_limit();
                            s.gui_mut().bump_revision();
                        })
                        .build(k),
                );
            }

            let maybe_node_key = nodes
                .iter()
                .find(|n| n.key.name == grp.group_key)
                .map(|n| n.key.clone());
            let unit_word = if nodes_mode {
                tr(lang, "heatmap.nodes_lower")
            } else {
                tr(lang, "heatmap.pods_lower")
            };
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
                    &tr_fmt(
                        lang,
                        "heatmap.non_healthy_count",
                        &[("count", &grp.unhealthy_count.to_string())],
                    ),
                    theme,
                ));
            if let Some(nk) = maybe_node_key {
                grp_hdr = grp_hdr.child(
                    Button::new(tr(lang, "heatmap.inspect_node"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
        .child(summary_kpis)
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

fn severity_glyph_and_colors(
    sev: HeatmapSeverity,
    theme: &ClustivoTheme,
) -> (StatusGlyph, rune_kit::StateColors) {
    match sev {
        HeatmapSeverity::Healthy => (StatusGlyph::CircleFilled, theme.k8s.running),
        HeatmapSeverity::Pending | HeatmapSeverity::Warning => {
            (StatusGlyph::Triangle, theme.k8s.pending)
        }
        HeatmapSeverity::Critical => (StatusGlyph::Diamond, theme.k8s.failed),
        HeatmapSeverity::Unknown => (StatusGlyph::CircleDashed, theme.k8s.neutral),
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
    let mut node_zones: HashMap<&str, &str> = HashMap::with_capacity(nodes.len());
    let mut node_caps: HashMap<&str, (u64, u64)> = HashMap::with_capacity(nodes.len());
    for node in nodes {
        let zone = node
            .labels
            .get("topology.kubernetes.io/zone")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/zone"))
            .map(String::as_str)
            .unwrap_or("unknown-zone");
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
                .and_then(|nn| node_zones.get(nn).copied())
                .unwrap_or("unscheduled")
                .to_owned(),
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

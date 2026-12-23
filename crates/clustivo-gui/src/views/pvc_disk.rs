//! Dedicated Mounted PVC Disk-Free Dashboard (`F-20.7`, `:dfpv`).
//!
//! Displays per-volume utilization bars, data source badges (`Prometheus` / `KubeletStats`),
//! threshold warning pills, inode usage, RBAC fallback notice, and 1-click Safe Resize trigger.

use clustivo_i18n::tr;
use clustivo_types::{Language, MetricsSourceKind, PvcDiskUsageRow};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar};

use crate::correlation::{resolve_node_key, resolve_pod_key};
use crate::host::GuiHost;
use crate::state::{ConfirmActionKind, GuiAction, InspectorTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, resource_jump_chip, status_pill,
    view_header,
};

fn format_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{bytes} B")
    }
}

fn source_label(src: MetricsSourceKind) -> &'static str {
    match src {
        MetricsSourceKind::PrometheusProxy => "Prometheus (Proxy)",
        MetricsSourceKind::PrometheusExternal => "Prometheus",
        MetricsSourceKind::KubeletStats => "KubeletStats",
        MetricsSourceKind::MetricsServer => "MetricsServer",
        MetricsSourceKind::RequestsLimits => "RequestsLimits",
    }
}

fn next_size_suggestion(capacity_bytes: u64) -> String {
    let gib = (capacity_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
        .ceil()
        .max(1.0) as u64;
    let bumped = (gib + (gib / 2).max(1)).max(gib + 1);
    format!("{bumped}Gi")
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ComputePvcDiskUsage);
        })
        .build(k)
        .key("pvc-disk-refresh-btn");

    let mut root = col()
        .key("view-pvc-disk")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "dfpv.title"),
            tr(lang, "dfpv.nav"),
            Some(refresh_btn),
            theme,
        ));

    let rows = gui
        .active_cluster_state()
        .map(|cs| cs.pvc_disk_usage.as_slice())
        .unwrap_or(&[]);

    if rows.is_empty() {
        return root.child(empty_state(
            tr(lang, "dfpv.title"),
            "No mounted PVC disk usage metrics collected yet. Click Refresh or run :dfpv.",
            theme,
        ));
    }

    let total_cap: u64 = rows.iter().map(|r| r.capacity_bytes).sum();
    let total_used: u64 = rows.iter().filter_map(|r| r.used_bytes).sum();
    let crit_count = rows
        .iter()
        .filter(|r| r.used_percent.is_some_and(|p| p >= 90.0))
        .count();
    let warn_count = rows
        .iter()
        .filter(|r| r.used_percent.is_some_and(|p| (75.0..90.0).contains(&p)))
        .count();
    let has_fallback_note = rows.iter().any(|r| {
        r.note.as_deref().is_some_and(|n| {
            n.to_ascii_lowercase().contains("rbac") || n.to_ascii_lowercase().contains("fallback")
        })
    });

    let mut summary_row = row()
        .key("pvc-disk-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&format!("Volumes: {}", rows.len()), theme))
        .child(chip_pill(
            &format!("Capacity: {}", format_bytes(total_cap)),
            theme,
        ))
        .child(chip_pill(
            &format!("{}: {}", tr(lang, "dfpv.used"), format_bytes(total_used)),
            theme,
        ))
        .child(status_pill(
            &format!("Critical >=90%: {crit_count}"),
            if crit_count > 0 {
                theme.k8s.failed
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill(
            &format!("Warning >=75%: {warn_count}"),
            if warn_count > 0 {
                theme.k8s.pending
            } else {
                theme.k8s.neutral
            },
            theme,
        ));

    if has_fallback_note {
        summary_row = summary_row.child(status_pill(
            tr(lang, "dfpv.rbac_fallback"),
            theme.k8s.pending,
            theme,
        ));
    }

    let is_ro = gui.is_read_only(gui.active_cluster.as_ref());
    // BUG-11: Check if any VolumeAttributesClass exists on the cluster before enabling VAC edits.
    let has_vac_classes = gui.active_cluster_state().is_some_and(|cs| {
        cs.resources_by_kind
            .iter()
            .any(|(kind, recs)| kind.ends_with("/VolumeAttributesClass") && !recs.is_empty())
    }) || rows.iter().any(|r| r.volume_attributes_class.is_some());

    let mut summary_card = card_shell(theme).gap(6.0).child(summary_row);
    if is_ro {
        summary_card = summary_card.child(
            text(tr(lang, "safety.read_only_blocked"))
                .font(k.ty.small)
                .color(theme.k8s.failed.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else if !has_vac_classes {
        summary_card = summary_card.child(
            text(if lang == Language::Vi {
                "Không tìm thấy VolumeAttributesClass nào trên cụm này (chỉnh sửa VAC bị vô hiệu hóa). Tạo VolumeAttributesClass trước khi gán cho PVC."
            } else {
                "No VolumeAttributesClass objects detected on this cluster (VAC modification disabled). Create a VolumeAttributesClass before assigning one to a PVC."
            })
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    }
    root = root.child(summary_card);

    let mut list_col = col().key("pvc-disk-list").w_full().min_w(0.0).gap(8.0);
    for (idx, row_item) in rows.iter().enumerate() {
        list_col = list_col.child(render_pvc_row(row_item, idx, is_ro, has_vac_classes, ctx));
    }

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list_col)
            .scroll_bar(k),
    )
}

fn render_pvc_row<S: GuiHost>(
    item: &PvcDiskUsageRow,
    idx: usize,
    is_ro: bool,
    has_vac_classes: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let pct = item.used_percent.unwrap_or(0.0).clamp(0.0, 100.0);

    let (threshold_label, threshold_colors) = if item.used_percent.is_none() {
        ("No usage data", theme.k8s.neutral)
    } else if pct >= 90.0 {
        ("Critical >=90%", theme.k8s.failed)
    } else if pct >= 75.0 {
        ("Warning >=75%", theme.k8s.pending)
    } else {
        ("Healthy", theme.k8s.running)
    };

    let pvc_key_inspect = item.pvc_key.clone();
    let pvc_key_vac = item.pvc_key.clone();
    let pvc_key_resize = item.pvc_key.clone();
    let suggested = next_size_suggestion(item.capacity_bytes);

    let ns_label = item.pvc_key.namespace.as_deref().unwrap_or("default");

    let used_str = item
        .used_bytes
        .map(format_bytes)
        .unwrap_or_else(|| "—".to_owned());
    let avail_str = item
        .available_bytes
        .map(format_bytes)
        .unwrap_or_else(|| "—".to_owned());
    let inodes_str = item
        .inodes_used_percent
        .map(|p| format!("{p:.1}%"))
        .unwrap_or_else(|| "—".to_owned());

    let mut meta_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(threshold_label, threshold_colors, theme))
        .child(chip_pill(source_label(item.source), theme))
        .child(chip_pill(
            &format!("{}: {used_str}", tr(lang, "dfpv.used")),
            theme,
        ))
        .child(chip_pill(
            &format!("{}: {avail_str}", tr(lang, "dfpv.available")),
            theme,
        ))
        .child(chip_pill(
            &format!("Cap: {}", format_bytes(item.capacity_bytes)),
            theme,
        ))
        .child(chip_pill(
            &format!("{}: {inodes_str}", tr(lang, "dfpv.inodes")),
            theme,
        ));

    if let Some(sc) = &item.storage_class {
        meta_bar = meta_bar.child(chip_pill(&format!("SC: {sc}"), theme));
    }
    if let Some(vac) = &item.volume_attributes_class {
        meta_bar = meta_bar.child(chip_pill(&format!("VAC: {vac}"), theme));
    }

    let mut mounted_row = row()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y();
    if let Some(pod_name) = &item.pod_name {
        let pod_key = resolve_pod_key(
            ctx.gui,
            &item.pvc_key.cluster_id,
            item.pvc_key.namespace.as_deref(),
            pod_name,
        );
        let pod_key_logs = pod_key.clone();
        mounted_row = mounted_row
            .child(resource_jump_chip(
                &format!("Pod: {pod_name}"),
                pod_key.clone(),
                InspectorTab::Overview,
                format!("pvc-disk-pod-inspect-{idx}"),
                ctx,
            ))
            .child(resource_jump_chip(
                "Files",
                pod_key,
                InspectorTab::Files,
                format!("pvc-disk-pod-files-{idx}"),
                ctx,
            ))
            .child(
                Button::new("Logs")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::StartLogsForKey {
                                key: pod_key_logs.clone(),
                                previous: false,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("pvc-disk-pod-logs-{idx}")),
            );
    } else {
        mounted_row = mounted_row.child(chip_pill("Pod: —", theme));
    }
    if let Some(node_name) = &item.node_name {
        let node_key = resolve_node_key(ctx.gui, &item.pvc_key.cluster_id, node_name);
        mounted_row = mounted_row.child(resource_jump_chip(
            &format!("Node: {node_name}"),
            node_key,
            InspectorTab::Overview,
            format!("pvc-disk-node-inspect-{idx}"),
            ctx,
        ));
    } else {
        mounted_row = mounted_row.child(chip_pill("Node: —", theme));
    }

    let mut card = card_shell(theme)
        .key(format!("pvc-disk-row-{idx}"))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(160.0)
                        .gap(4.0)
                        .child(
                            text(format!("{ns_label}/{}", item.pvc_key.name))
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(mounted_row),
                )
                .child(spacer())
                .child(
                    Button::new("Inspect")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: pvc_key_inspect.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k),
                )
                .child({
                    let vac_disabled = is_ro || !has_vac_classes;
                    let vac_a11y_hint = if is_ro {
                        tr(lang, "safety.read_only_blocked")
                    } else if !has_vac_classes {
                        if lang == Language::Vi {
                            "Không có VolumeAttributesClass trên cụm"
                        } else {
                            "No VolumeAttributesClass available on cluster"
                        }
                    } else {
                        tr(lang, "pvc.vac_title")
                    };
                    let current_vac_seed = item.volume_attributes_class.clone().unwrap_or_default();
                    Button::new(tr(lang, "pvc.vac_title"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(vac_disabled)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            // BUG-11: Never read stale hidden `pvc_vac_edit` directly from `:dfpv`
                            // to silently dispatch a live mutation! Always seed with this PVC's
                            // current VAC (or blank) and open Inspector > Actions for explicit review.
                            s.gui_mut().widgets.pvc_vac_edit =
                                rune::TextEdit::new(current_vac_seed.clone());
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: pvc_key_vac.clone(),
                                    tab: InspectorTab::Actions,
                                },
                            );
                        })
                        .build(k)
                        .label(vac_a11y_hint)
                        .key(format!("pvc-disk-vac-btn-{idx}"))
                })
                .child(
                    Button::new(format!("{} → {suggested}", tr(lang, "dfpv.resize_btn")))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(!item.allow_expansion || is_ro)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::ResizePvc {
                                    key: pvc_key_resize.clone(),
                                    new_size: suggested.clone(),
                                }),
                            );
                        })
                        .build(k)
                        .key(format!("pvc-disk-resize-btn-{idx}")),
                ),
        )
        .child(
            Progress::new(
                item.used_percent
                    .map(|p| (p as f32 / 100.0).clamp(0.0, 1.0)),
            )
            .label(format!("{pct:.1}%"))
            .show_value()
            .build(k),
        )
        .child(h_divider(k.c.border_weak))
        .child(meta_bar);

    if let Some(note) = &item.note {
        card = card.child(
            text(note.clone())
                .font(k.ty.small)
                .color(theme.k8s.pending.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    card
}

//! Collision-compacted Change & Event Timeline + SQLite Config Snapshot Time-Machine (`F-11.8`, `F-11.9`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::rc::Rc;

type TimelineFilteredCacheKey = (Option<String>, u64, usize, u64, Option<ChangeTimelineKind>);

thread_local! {
    static TIMELINE_FILTERED_CACHE: RefCell<Option<(TimelineFilteredCacheKey, Rc<Vec<usize>>)>> =
        const { RefCell::new(None) };
}

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ChangeTimelineEntry, ChangeTimelineKind, ClusterConnectionState, SnapshotChangeKind,
};
use rune::{El, Icon, ScrollSpec, Tx, col, icon, row, spacer, text};
use rune_kit::diff::{DiffView, FileDiff, LineKind};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{
    StatusGlyph, classify_status_glyph, status_pill as ds_status_pill,
};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::correlation::resolve_timeline_target_key;
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_EVENTS;
use crate::state::{GuiAction, InspectorTab, TimelineSubTab, format_utc_hms};
use crate::theme::chrome;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, format_record_age, resource_ego_map_button,
    resource_jump_chip,
};

static ICON_TIMELINE_CHECK: Icon = Icon {
    name: "clustivo-timeline-check",
    view: 16.0,
    body: r#"<path d="M3.2 8.4L6.6 11.8L12.8 4.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

const MAX_TIMELINE_INLINE_HUNK_LINES: usize = 40;
const MAX_SNAPSHOT_DIFF_CACHE_ENTRIES: usize = 256;

struct CachedDiffEntry {
    file_diff: FileDiff,
    additions: usize,
    deletions: usize,
    patch: Option<String>,
}

struct CachedDiffSummary {
    key: (String, String, usize, u64),
    summary: clustivo_core::SnapshotDiffSummary,
}

thread_local! {
    static SNAPSHOT_DIFF_CACHE: RefCell<HashMap<u64, CachedDiffEntry>> =
        RefCell::new(HashMap::new());
    static SNAPSHOT_SUMMARY_CACHE: RefCell<Option<CachedDiffSummary>> =
        const { RefCell::new(None) };
}

fn cached_snapshot_summary(
    diff: &clustivo_types::ConfigSnapshotDiff,
) -> clustivo_core::SnapshotDiffSummary {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for entry in &diff.entries {
        entry.object_ref.hash(&mut h);
        std::mem::discriminant(&entry.change).hash(&mut h);
        entry.left_yaml.hash(&mut h);
        entry.right_yaml.hash(&mut h);
    }
    let key = (
        diff.left.id.clone(),
        diff.right.id.clone(),
        diff.entries.len(),
        h.finish(),
    );
    SNAPSHOT_SUMMARY_CACHE.with(|slot| {
        if let Some(cached) = slot.borrow().as_ref()
            && cached.key == key
        {
            return cached.summary.clone();
        }
        let summary = clustivo_core::summarize_snapshot_diff(diff);
        *slot.borrow_mut() = Some(CachedDiffSummary {
            key,
            summary: summary.clone(),
        });
        summary
    })
}

fn snapshot_diff_cache_key(object_ref: &str, left: &str, right: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    object_ref.hash(&mut h);
    left.len().hash(&mut h);
    left.hash(&mut h);
    right.len().hash(&mut h);
    right.hash(&mut h);
    h.finish()
}

fn get_or_build_cached_diff(
    object_ref: &str,
    left_src: &str,
    right_src: &str,
) -> (usize, usize, FileDiff) {
    let key = snapshot_diff_cache_key(object_ref, left_src, right_src);
    SNAPSHOT_DIFF_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if let Some(entry) = map.get(&key) {
            return (entry.additions, entry.deletions, entry.file_diff.clone());
        }
        if map.len() >= MAX_SNAPSHOT_DIFF_CACHE_ENTRIES {
            map.clear();
        }
        let file_diff = FileDiff::from_texts(object_ref, left_src, right_src);
        let additions = file_diff.additions();
        let deletions = file_diff.deletions();
        let cloned = file_diff.clone();
        map.insert(
            key,
            CachedDiffEntry {
                file_diff,
                additions,
                deletions,
                patch: None,
            },
        );
        (additions, deletions, cloned)
    })
}

fn get_or_build_cached_patch(object_ref: &str, left_src: &str, right_src: &str) -> String {
    let key = snapshot_diff_cache_key(object_ref, left_src, right_src);
    SNAPSHOT_DIFF_CACHE.with(|cache| {
        let mut map = cache.borrow_mut();
        if let Some(entry) = map.get_mut(&key) {
            return entry
                .patch
                .get_or_insert_with(|| entry.file_diff.patch())
                .clone();
        }
        if map.len() >= MAX_SNAPSHOT_DIFF_CACHE_ENTRIES {
            map.clear();
        }
        let file_diff = FileDiff::from_texts(object_ref, left_src, right_src);
        let additions = file_diff.additions();
        let deletions = file_diff.deletions();
        let patch = file_diff.patch();
        map.insert(
            key,
            CachedDiffEntry {
                file_diff,
                additions,
                deletions,
                patch: Some(patch.clone()),
            },
        );
        patch
    })
}

struct CompactedGroup<'a> {
    latest: &'a ChangeTimelineEntry,
    count: usize,
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let tabs = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new(tr(lang, "timeline.live_tab"))
                .variant(if gui.timeline_sub_tab == TimelineSubTab::LiveTimeline {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetTimelineSubTab(TimelineSubTab::LiveTimeline),
                    );
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "timeline.snapshots_tab"))
                .variant(if gui.timeline_sub_tab == TimelineSubTab::Snapshots {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetTimelineSubTab(TimelineSubTab::Snapshots),
                    );
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let act = if s.gui().timeline_sub_tab == TimelineSubTab::Snapshots {
                        GuiAction::ListConfigSnapshots
                    } else {
                        GuiAction::RefreshActiveView
                    };
                    dispatch(s, tx, act);
                })
                .build(k),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "timeline.title"),
            tr(lang, "nav.snapshots"),
            Some(&ICON_EVENTS),
            Some(tabs),
            theme,
        ));

    if let Some(cursor_ts) = gui.synced_time_cursor_ms {
        content = content.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .padding(8.0)
                .radius(6.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .child(chip_pill(
                    &format!(
                        "{} {}",
                        tr(lang, "timeline.sync_cursor"),
                        format_utc_hms(cursor_ts)
                    ),
                    theme,
                ))
                .child(
                    Button::new(tr(lang, "timeline.clear_cursor"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetSyncedTimeCursor(None));
                        })
                        .build(k),
                ),
        );
    }

    content = match gui.timeline_sub_tab {
        TimelineSubTab::LiveTimeline => render_live_timeline(content, ctx),
        TimelineSubTab::Snapshots => render_snapshots_tab(content, ctx),
    };

    col()
        .key("timeline-view")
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

fn render_live_timeline<S: GuiHost>(mut content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let entries = gui
        .active_cluster_state()
        .map_or(&[][..], |c| c.timeline_entries.as_slice());

    let filters = [
        (None, tr(lang, "timeline.filter_all")),
        (
            Some(ChangeTimelineKind::Rollout),
            tr(lang, "timeline.filter_rollout"),
        ),
        (
            Some(ChangeTimelineKind::HelmRevision),
            tr(lang, "timeline.filter_helm"),
        ),
        (
            Some(ChangeTimelineKind::ConfigChange),
            tr(lang, "timeline.filter_audit"),
        ),
        (
            Some(ChangeTimelineKind::KubernetesEvent),
            tr(lang, "timeline.filter_k8s_event"),
        ),
    ];
    let mut filter_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for (kind, label) in filters {
        let active = gui.timeline_kind_filter == kind;
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTimelineKindFilter(kind));
                })
                .build(k),
        );
    }
    filter_bar = filter_bar.child(spacer());
    content = content.child(filter_bar);

    let filtered_indices: Rc<Vec<usize>> = {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        if let Some(first) = entries.first() {
            first.id.hash(&mut h);
            first.timestamp_epoch_ms.hash(&mut h);
        }
        if let Some(last) = entries.last() {
            last.id.hash(&mut h);
            last.timestamp_epoch_ms.hash(&mut h);
        }
        let cache_key: TimelineFilteredCacheKey = (
            gui.active_cluster_state()
                .map(|c| c.entry.cluster_id.0.clone()),
            gui.active_cluster_state()
                .map_or(0, |c| c.resources_revision),
            entries.len(),
            h.finish(),
            gui.timeline_kind_filter,
        );
        TIMELINE_FILTERED_CACHE.with(|slot| {
            if let Some((ref cached_key, ref cached)) = *slot.borrow()
                && *cached_key == cache_key
            {
                return Rc::clone(cached);
            }
            let mut idxs: Vec<usize> = entries
                .iter()
                .enumerate()
                .filter(|(_, e)| gui.timeline_kind_filter.is_none_or(|k| e.kind == k))
                .map(|(i, _)| i)
                .collect();
            idxs.sort_by_key(|&i| std::cmp::Reverse(entries[i].timestamp_epoch_ms));
            let built = Rc::new(idxs);
            *slot.borrow_mut() = Some((cache_key, Rc::clone(&built)));
            built
        })
    };
    let filtered: Vec<&ChangeTimelineEntry> = filtered_indices
        .iter()
        .filter_map(|&i| entries.get(i))
        .collect();

    if filtered.is_empty() {
        let is_connecting = gui.active_cluster_state().is_some_and(|c| {
            matches!(c.entry.connection_state, ClusterConnectionState::Connecting)
        });
        if is_connecting {
            return content.child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr(lang, "timeline.loading"),
            ));
        }
        return content.child(empty_state_with_action(
            Some(&ICON_EVENTS),
            tr(lang, "timeline.title"),
            tr(lang, "timeline.empty"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveView);
            }),
        ));
    }

    let mut groups: Vec<CompactedGroup<'_>> = Vec::new();
    for entry in filtered {
        if let Some(last) = groups.last_mut()
            && last.latest.target_name == entry.target_name
            && last.latest.kind == entry.kind
            && last.latest.summary == entry.summary
        {
            last.count += 1;
        } else {
            groups.push(CompactedGroup {
                latest: entry,
                count: 1,
            });
        }
    }

    for (grp_idx, grp) in groups.into_iter().enumerate() {
        let entry = grp.latest;
        let colors = theme.status_colors(&entry.summary, entry.health);
        let kind_label = match entry.kind {
            ChangeTimelineKind::Rollout => tr(lang, "timeline.filter_rollout"),
            ChangeTimelineKind::HelmRevision => tr(lang, "timeline.filter_helm"),
            ChangeTimelineKind::ConfigChange => tr(lang, "timeline.filter_audit"),
            ChangeTimelineKind::KubernetesEvent => tr(lang, "timeline.filter_k8s_event"),
        };
        let pin_ts = entry.timestamp_epoch_ms;
        let row_h = if theme.dense {
            chrome::TABLE_ROW_H_DENSE
        } else {
            chrome::TABLE_ROW_H
        };
        let mut header = row()
            .w_full()
            .min_w(0.0)
            .min_h(row_h)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(ds_status_pill(
                kind_label,
                classify_status_glyph(&entry.summary, entry.health),
                colors,
                theme,
            ))
            .child(
                text(entry.target_name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(100.0),
            );
        if grp.count > 1 {
            header = header.child(ds_status_pill(
                &format!("×{}", grp.count),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }
        if let Some(ns) = &entry.namespace {
            header = header.child(chip_pill(ns, theme));
        }
        header = header.child(chip_pill(
            &format_record_age(ctx.lang, entry.timestamp_epoch_ms, ctx.now_ms),
            theme,
        ));
        if entry.kind == ChangeTimelineKind::HelmRevision {
            let rel_cid = entry.cluster_id.clone();
            let rel_ns = entry
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let rel_name = entry.target_name.clone();
            header = header.child(
                Button::new(tr(lang, "images.open_release"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenDecodedHelmRelease {
                                cluster_id: rel_cid.clone(),
                                namespace: rel_ns.clone(),
                                name: rel_name.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key(format!("timeline-open-helm-{grp_idx}")),
            );
        } else if let Some(target_key) = resolve_timeline_target_key(gui, entry) {
            let supports_logs = matches!(
                target_key.kind.kind.as_str(),
                "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "ReplicaSet"
            );
            header = header
                .child(resource_jump_chip(
                    tr(lang, "table.inspect"),
                    target_key.clone(),
                    InspectorTab::Overview,
                    format!("timeline-inspect-{grp_idx}"),
                    ctx,
                ))
                .child(resource_ego_map_button(
                    target_key.clone(),
                    format!("timeline-ego-{grp_idx}"),
                    ctx,
                ));
            if supports_logs {
                let logs_key = target_key;
                header = header.child(
                    Button::new(tr(lang, "nav.logs"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::StartLogsForKey {
                                    key: logs_key.clone(),
                                    previous: false,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("timeline-logs-{grp_idx}")),
                );
            }
        }
        header = header.child(
            Button::new(tr(lang, "timeline.sync_cursor"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSyncedTimeCursor(Some(pin_ts)));
                })
                .build(k),
        );

        let mut card = card_shell(theme).gap(5.0).child(header).child(
            text(entry.summary.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
        if let Some(detail) = &entry.detail {
            card = card.child(
                text(detail.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        content = content.child(card);
    }

    content
}

fn render_snapshots_tab<S: GuiHost>(mut content: El, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let cs = gui.active_cluster_state();
    let snaps = cs.map(|c| c.config_snapshots.as_slice()).unwrap_or(&[]);

    content = content.child(
        card_shell(theme).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.snapshot_label_edit)
                        .placeholder(tr(lang, "timeline.capture_placeholder"))
                        .label(tr(lang, "snapshots.save"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.snapshot_label_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "snapshots.save"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let lbl = s.gui().widgets.snapshot_label_edit.text.clone();
                            dispatch(s, tx, GuiAction::SaveConfigSnapshot(lbl));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "snapshots.diff"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DiffConfigSnapshots);
                        })
                        .build(k),
                ),
        ),
    );

    if snaps.is_empty() {
        return content.child(empty_state_with_action(
            Some(&ICON_EVENTS),
            tr(lang, "snapshots.title"),
            tr(lang, "timeline.no_snapshots"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ListConfigSnapshots);
            }),
        ));
    }

    for sn in snaps {
        let id_l = sn.id.clone();
        let id_r = sn.id.clone();
        let is_l = gui.snapshot_left_id.as_deref() == Some(sn.id.as_str());
        let is_r = gui.snapshot_right_id.as_deref() == Some(sn.id.as_str());
        content = content.child(
            card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(sn.label.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "timeline.objs_count",
                            &[("count", &sn.resource_count.to_string())],
                        ),
                        theme,
                    ))
                    .child({
                        let lbl = tr(lang, "timeline.compare_left");
                        let mut btn = row()
                            .role("button")
                            .label(lbl.to_owned())
                            .shrink_by(0.0)
                            .h(26.0)
                            .px(8.0)
                            .gap(4.0)
                            .center_y()
                            .radius(5.0)
                            .fill(if is_l {
                                k.c.info.bg
                            } else {
                                rune::Color::TRANSPARENT
                            })
                            .border(
                                1.0,
                                if is_l {
                                    k.c.info.border
                                } else {
                                    rune::Color::TRANSPARENT
                                },
                            )
                            .focus_ring(2.0, 1.0, k.c.border_focus)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetSnapshotCompareLeft(id_l.clone()));
                            });
                        if is_l {
                            btn = btn.child(
                                icon(&ICON_TIMELINE_CHECK, 12.0)
                                    .color(k.c.info.fg)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            );
                        }
                        btn.child(
                            text(lbl)
                                .font(k.ty.small_medium)
                                .color(if is_l { k.c.info.fg } else { k.c.text_muted })
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                    })
                    .child({
                        let lbl = tr(lang, "timeline.compare_right");
                        let mut btn = row()
                            .role("button")
                            .label(lbl.to_owned())
                            .shrink_by(0.0)
                            .h(26.0)
                            .px(8.0)
                            .gap(4.0)
                            .center_y()
                            .radius(5.0)
                            .fill(if is_r {
                                k.c.info.bg
                            } else {
                                rune::Color::TRANSPARENT
                            })
                            .border(
                                1.0,
                                if is_r {
                                    k.c.info.border
                                } else {
                                    rune::Color::TRANSPARENT
                                },
                            )
                            .focus_ring(2.0, 1.0, k.c.border_focus)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetSnapshotCompareRight(id_r.clone()));
                            });
                        if is_r {
                            btn = btn.child(
                                icon(&ICON_TIMELINE_CHECK, 12.0)
                                    .color(k.c.info.fg)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            );
                        }
                        btn.child(
                            text(lbl)
                                .font(k.ty.small_medium)
                                .color(if is_r { k.c.info.fg } else { k.c.text_muted })
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                    }),
            ),
        );
    }

    if let Some(diff) = cs.and_then(|c| c.config_snapshot_diff.as_ref()) {
        let active_diff_idx = gui.snapshot_active_diff_idx;
        let diff_summary = cached_snapshot_summary(diff);
        let added_s = format!("+{}", diff_summary.added);
        let removed_s = format!("-{}", diff_summary.removed);
        let modified_s = format!("~{}", diff_summary.modified);
        let high_risk_s = diff_summary.high_risk_count.to_string();
        let mut summary_strip = row()
            .key("timeline-snapshot-diff-summary-strip")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                kpi_strip(
                    &[
                        KpiItem {
                            key: "timeline-diff-kpi-added",
                            label: tr(lang, "snapshots.added"),
                            value: &added_s,
                            value_color: Some(theme.k8s.running.fg),
                            active: false,
                        },
                        KpiItem {
                            key: "timeline-diff-kpi-removed",
                            label: tr(lang, "snapshots.removed"),
                            value: &removed_s,
                            value_color: Some(theme.k8s.failed.fg),
                            active: false,
                        },
                        KpiItem {
                            key: "timeline-diff-kpi-modified",
                            label: tr(lang, "snapshots.modified"),
                            value: &modified_s,
                            value_color: Some(k.c.info.fg),
                            active: false,
                        },
                        KpiItem {
                            key: "timeline-diff-kpi-risk",
                            label: tr(lang, "timeline.kpi_high_risk"),
                            value: &high_risk_s,
                            value_color: Some(if diff_summary.high_risk_count > 0 {
                                theme.k8s.failed.fg
                            } else {
                                theme.k8s.running.fg
                            }),
                            active: false,
                        },
                    ],
                    theme,
                )
                .key("timeline-diff-kpi-strip"),
            );
        for tag in &diff_summary.semantic_tags {
            summary_strip = summary_strip.child(chip_pill(tag, theme));
        }
        content = content.child(
            card_shell(theme)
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
                            text(format!(
                                "{}: {} -> {} ({})",
                                tr(lang, "snapshots.diff"),
                                diff.left.label,
                                diff.right.label,
                                diff.entries.len()
                            ))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "timeline.copy_markdown"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    let Some(diff) = s
                                        .gui()
                                        .active_cluster_state()
                                        .and_then(|c| c.config_snapshot_diff.as_ref())
                                    else {
                                        return;
                                    };
                                    let md = clustivo_core::format_snapshot_diff_markdown(diff);
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyText {
                                            label: tr(
                                                s.gui().config.language,
                                                "timeline.snapshot_diff_label",
                                            )
                                            .to_owned(),
                                            text: md,
                                            sensitive: false,
                                        },
                                    );
                                })
                                .build(k)
                                .key("timeline-copy-snapshot-diff-md-btn"),
                        ),
                )
                .child(summary_strip),
        );

        // Interactive rune-kit DiffView for the selected snapshot diff entry (`T4-38`, `DR-49`)
        if let Some(active_idx) = active_diff_idx
            && active_idx < diff.entries.len()
            && !gui.widgets.yaml_diff.files().is_empty()
        {
            let active_entry = &diff.entries[active_idx];
            let diff_el = DiffView::new(
                |s: &S| &s.gui().widgets.yaml_diff,
                |s: &mut S| &mut s.gui_mut().widgets.yaml_diff,
            )
            .key("timeline-snapshot-diff-view")
            .build(ctx.host, k);

            content = content.child(
                card_shell(theme)
                    .key("timeline-snapshot-diff-viewer-card")
                    .gap(8.0)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                text(tr_fmt(
                                    lang,
                                    "timeline.diff_view_title",
                                    &[("ref_name", &active_entry.object_ref)],
                                ))
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(120.0),
                            )
                            .child(
                                Button::new(tr(lang, "action.close"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                                        s.gui_mut().snapshot_active_diff_idx = None;
                                        s.gui_mut().bump_revision();
                                    })
                                    .build(k),
                            ),
                    )
                    .child(col().w_full().min_w(0.0).min_h(220.0).child(diff_el)),
            );
        }

        // Render ALL diff entries (cached FileDiff, lazy patch, capped inline hunks; full view via DiffView button).
        let collapse_inline_hunks = diff.entries.len() > 6;
        for (idx, entry) in diff.entries.iter().enumerate() {
            let badge = match entry.change {
                SnapshotChangeKind::Added => ds_status_pill(
                    tr(lang, "snapshots.added"),
                    StatusGlyph::CircleFilled,
                    theme.k8s.running,
                    theme,
                ),
                SnapshotChangeKind::Removed => ds_status_pill(
                    tr(lang, "snapshots.removed"),
                    StatusGlyph::Diamond,
                    theme.k8s.failed,
                    theme,
                ),
                SnapshotChangeKind::Modified => ds_status_pill(
                    tr(lang, "snapshots.modified"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ),
            };
            let left_src = entry.left_yaml.as_deref().unwrap_or("");
            let right_src = entry.right_yaml.as_deref().unwrap_or("");
            let is_active_entry = active_diff_idx == Some(idx);
            let show_inline_hunks = !collapse_inline_hunks || is_active_entry;

            let (adds, dels, file_diff_opt) = if show_inline_hunks {
                let (a, d, fd) = get_or_build_cached_diff(&entry.object_ref, left_src, right_src);
                (a, d, Some(fd))
            } else {
                let key = snapshot_diff_cache_key(&entry.object_ref, left_src, right_src);
                let counts = SNAPSHOT_DIFF_CACHE.with(|cache| {
                    let mut map = cache.borrow_mut();
                    if let Some(cached) = map.get(&key) {
                        (cached.additions, cached.deletions)
                    } else {
                        if map.len() >= MAX_SNAPSHOT_DIFF_CACHE_ENTRIES {
                            map.clear();
                        }
                        let fd = FileDiff::from_texts(&entry.object_ref, left_src, right_src);
                        let a = fd.additions();
                        let d = fd.deletions();
                        map.insert(
                            key,
                            CachedDiffEntry {
                                file_diff: fd,
                                additions: a,
                                deletions: d,
                                patch: None,
                            },
                        );
                        (a, d)
                    }
                });
                (counts.0, counts.1, None)
            };

            let open_ref = entry.object_ref.clone();
            let open_left = if !collapse_inline_hunks || is_active_entry {
                Some(left_src.to_owned())
            } else {
                None
            };
            let open_right = if !collapse_inline_hunks || is_active_entry {
                Some(right_src.to_owned())
            } else {
                None
            };

            let mut card = card_shell(theme).gap(6.0).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(badge)
                    .child(chip_pill(&entry.kind, theme))
                    .child(
                        text(entry.object_ref.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(120.0),
                    )
                    .child(ds_status_pill(
                        &format!("+{adds}"),
                        StatusGlyph::CircleFilled,
                        theme.k8s.running,
                        theme,
                    ))
                    .child(ds_status_pill(
                        &format!("-{dels}"),
                        StatusGlyph::Diamond,
                        theme.k8s.failed,
                        theme,
                    ))
                    .child(
                        Button::new(tr(lang, "timeline.diff_view_btn"))
                            .variant(if is_active_entry {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, _tx: &mut Tx| {
                                let fd = if let (Some(l), Some(r)) =
                                    (open_left.as_deref(), open_right.as_deref())
                                {
                                    get_or_build_cached_diff(&open_ref, l, r).2
                                } else if let Some(ent) = s
                                    .gui()
                                    .active_cluster_state()
                                    .and_then(|c| c.config_snapshot_diff.as_ref())
                                    .and_then(|d| d.entries.get(idx))
                                {
                                    let l = ent.left_yaml.as_deref().unwrap_or("");
                                    let r = ent.right_yaml.as_deref().unwrap_or("");
                                    get_or_build_cached_diff(&ent.object_ref, l, r).2
                                } else {
                                    return;
                                };
                                s.gui_mut().widgets.yaml_diff.set_files(vec![fd]);
                                s.gui_mut().invalidate_yaml_diff_cache();
                                s.gui_mut().snapshot_active_diff_idx = Some(idx);
                                s.gui_mut().bump_revision();
                            })
                            .build(k)
                            .key(format!("snapshot-open-diffview-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "action.copy"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                let Some(ent) = s
                                    .gui()
                                    .active_cluster_state()
                                    .and_then(|c| c.config_snapshot_diff.as_ref())
                                    .and_then(|d| d.entries.get(idx))
                                else {
                                    return;
                                };
                                let l = ent.left_yaml.as_deref().unwrap_or("");
                                let r = ent.right_yaml.as_deref().unwrap_or("");
                                let patch = get_or_build_cached_patch(&ent.object_ref, l, r);
                                if patch.is_empty() {
                                    return;
                                }
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: tr(
                                            s.gui().config.language,
                                            "timeline.snapshot_diff_label",
                                        )
                                        .to_owned(),
                                        text: patch,
                                        sensitive: false,
                                    },
                                );
                            })
                            .build(k),
                    ),
            );

            // Inline unified diff hunks (capped for performance; full diff available via DiffView button)
            if let Some(file_diff) = file_diff_opt
                && !file_diff.hunks.is_empty()
            {
                let mut diff_lines_col = col()
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(1.0)
                    .radius(6.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_muted);
                let mut emitted_lines = 0usize;
                let mut total_lines = 0usize;
                for hunk in &file_diff.hunks {
                    total_lines += hunk.lines.len();
                    if emitted_lines < MAX_TIMELINE_INLINE_HUNK_LINES {
                        diff_lines_col = diff_lines_col.child(
                            text(hunk.header())
                                .font(theme.ty_mono_code)
                                .color(k.c.info.fg)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        );
                    }
                    for line in &hunk.lines {
                        if emitted_lines >= MAX_TIMELINE_INLINE_HUNK_LINES {
                            break;
                        }
                        emitted_lines += 1;
                        let (prefix, bg, fg) = match line.kind {
                            LineKind::Added => {
                                ("+", Some(theme.k8s.running.bg), theme.k8s.running.fg)
                            }
                            LineKind::Removed => {
                                ("-", Some(theme.k8s.failed.bg), theme.k8s.failed.fg)
                            }
                            LineKind::Context => (" ", None, k.c.text_muted),
                        };
                        let mut line_el = row().w_full().min_w(0.0).px(4.0).child(
                            text(format!("{prefix}{}", line.text))
                                .font(theme.ty_mono_code)
                                .color(fg)
                                .selectable(true)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        );
                        if let Some(fill_bg) = bg {
                            line_el = line_el.fill(fill_bg);
                        }
                        diff_lines_col = diff_lines_col.child(line_el);
                    }
                }
                if total_lines > emitted_lines {
                    diff_lines_col = diff_lines_col.child(
                        text(tr_fmt(
                            lang,
                            "timeline.more_diff_lines",
                            &[("count", &(total_lines - emitted_lines).to_string())],
                        ))
                        .font(theme.ty_overline)
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    );
                }
                card = card.child(diff_lines_col);
            }
            content = content.child(card);
        }
    } else if snaps.len() >= 2 {
        content = content.child(
            text(tr(lang, "timeline.select_two_snapshots"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    content
}

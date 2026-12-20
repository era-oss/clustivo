//! Collision-compacted Change & Event Timeline + SQLite Config Snapshot Time-Machine (`F-11.8`, `F-11.9`).

use clustivo_i18n::tr;
use clustivo_types::{ChangeTimelineEntry, ChangeTimelineKind, SnapshotChangeKind};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, TimelineSubTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, format_record_age, status_pill, view_header,
};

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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(view_header(
            tr(lang, "timeline.title"),
            tr(lang, "snapshots.title"),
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
                    &format!("{} @{cursor_ts}", tr(lang, "timeline.sync_cursor")),
                    theme,
                ))
                .child(
                    Button::new(tr(lang, "timeline.clear_cursor"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTimelineKindFilter(kind));
                })
                .build(k),
        );
    }
    filter_bar = filter_bar.child(spacer());
    content = content.child(filter_bar);

    let mut filtered: Vec<&ChangeTimelineEntry> = entries
        .iter()
        .filter(|e| gui.timeline_kind_filter.is_none_or(|k| e.kind == k))
        .collect();
    filtered.sort_by_key(|a| std::cmp::Reverse(a.timestamp_epoch_ms));

    if filtered.is_empty() {
        return content.child(empty_state(
            tr(lang, "timeline.title"),
            tr(lang, "timeline.empty"),
            theme,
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

    for grp in groups {
        let entry = grp.latest;
        let colors = theme.status_colors(&entry.summary, entry.health);
        let kind_label = match entry.kind {
            ChangeTimelineKind::Rollout => tr(lang, "timeline.filter_rollout"),
            ChangeTimelineKind::HelmRevision => tr(lang, "timeline.filter_helm"),
            ChangeTimelineKind::ConfigChange => tr(lang, "timeline.filter_audit"),
            ChangeTimelineKind::KubernetesEvent => tr(lang, "timeline.filter_k8s_event"),
        };
        let pin_ts = entry.timestamp_epoch_ms;
        let mut header = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                el().size(8.0, 8.0)
                    .radius(4.0)
                    .fill(colors.fg)
                    .shrink_by(0.0)
                    .a11y_hidden(),
            )
            .child(status_pill(kind_label, colors, theme))
            .child(
                text(entry.target_name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(100.0),
            );
        if grp.count > 1 {
            header = header.child(status_pill(
                &format!("×{}", grp.count),
                theme.k8s.pending,
                theme,
            ));
        }
        if let Some(ns) = &entry.namespace {
            header = header.child(chip_pill(ns, theme));
        }
        header = header
            .child(chip_pill(
                &format_record_age(ctx.lang, entry.timestamp_epoch_ms, ctx.now_ms),
                theme,
            ))
            .child(
                Button::new(tr(lang, "timeline.sync_cursor"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let lbl = s.gui().widgets.snapshot_label_edit.text.clone();
                            dispatch(s, tx, GuiAction::SaveConfigSnapshot(lbl));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "snapshots.diff"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DiffConfigSnapshots);
                        })
                        .build(k),
                ),
        ),
    );

    if snaps.is_empty() {
        return content.child(empty_state(
            tr(lang, "snapshots.title"),
            tr(lang, "timeline.no_snapshots"),
            theme,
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
                            .grow(1.0)
                            .min_w(120.0),
                    )
                    .child(chip_pill(&format!("{} objs", sn.resource_count), theme))
                    .child(
                        Button::new(if is_l {
                            format!("{} ✓", tr(lang, "timeline.compare_left"))
                        } else {
                            tr(lang, "timeline.compare_left").to_owned()
                        })
                        .variant(if is_l {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetSnapshotCompareLeft(id_l.clone()));
                        })
                        .build(k),
                    )
                    .child(
                        Button::new(if is_r {
                            format!("{} ✓", tr(lang, "timeline.compare_right"))
                        } else {
                            tr(lang, "timeline.compare_right").to_owned()
                        })
                        .variant(if is_r {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetSnapshotCompareRight(id_r.clone()));
                        })
                        .build(k),
                    ),
            ),
        );
    }

    if let Some(diff) = cs.and_then(|c| c.config_snapshot_diff.as_ref()) {
        content = content.child(
            card_shell(theme).gap(8.0).child(
                text(format!(
                    "{}: {} -> {} ({})",
                    tr(lang, "snapshots.diff"),
                    diff.left.label,
                    diff.right.label,
                    diff.entries.len()
                ))
                .font(theme.ty_section)
                .color(k.c.text_base),
            ),
        );
        for entry in diff.entries.iter().take(12) {
            let badge = match entry.change {
                SnapshotChangeKind::Added => {
                    status_pill(tr(lang, "snapshots.added"), theme.k8s.running, theme)
                }
                SnapshotChangeKind::Removed => {
                    status_pill(tr(lang, "snapshots.removed"), theme.k8s.failed, theme)
                }
                SnapshotChangeKind::Modified => {
                    status_pill(tr(lang, "snapshots.modified"), theme.k8s.pending, theme)
                }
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
                            .color(k.c.text_base),
                    ),
            );
            if let Some(right) = &entry.right_yaml {
                card = card.child(
                    CodeView::new(right)
                        .language("yaml")
                        .line_numbers(true)
                        .build(k),
                );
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

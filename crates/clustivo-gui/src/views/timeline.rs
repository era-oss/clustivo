//! Collision-compacted Change & Incident Timeline view (`:timeline`):
//! correlates rollouts, Helm revisions, config changes, and warning/error K8s events.

use clustivo_types::{ChangeTimelineEntry, ChangeTimelineKind};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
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
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new("Refresh")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshActiveView);
        })
        .build(k);

    let entries = gui
        .active_cluster_state()
        .map_or(&[][..], |c| c.timeline_entries.as_slice());

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            "Change & Event Timeline",
            "Collision-compacted chronological correlation of rollouts, Helm revisions, config edits & K8s events",
            Some(refresh_btn),
            theme,
        ));

    // Kind filter pills
    let filters = [
        (None, "All"),
        (Some(ChangeTimelineKind::Rollout), "Rollouts"),
        (Some(ChangeTimelineKind::HelmRevision), "Helm"),
        (Some(ChangeTimelineKind::ConfigChange), "Config"),
        (Some(ChangeTimelineKind::KubernetesEvent), "Events"),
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
            "No Timeline Events Yet",
            "Events, rollouts, and Helm revisions appear here as cluster watches stream updates.",
            theme,
        ));
    }

    // Collision-compact consecutive entries targeting the same resource & summary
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
            ChangeTimelineKind::Rollout => "Rollout",
            ChangeTimelineKind::HelmRevision => "Helm",
            ChangeTimelineKind::ConfigChange => "Config",
            ChangeTimelineKind::KubernetesEvent => "Event",
        };
        let mut header = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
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
        header = header.child(chip_pill(
            &format_record_age(ctx.lang, entry.timestamp_epoch_ms, ctx.now_ms),
            theme,
        ));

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

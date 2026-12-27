//! Orphan Sweeper (`F-20.2`, `:kor` / `:orphans`).
//!
//! Pure-Rust 25-kind unused resource detector with category/kind filter pills, `kor/used`
//! annotation badge, selectable rows, mandatory backup-before-delete confirmation bar, and
//! production typed-name confirmation gate (`SafetyGuard`).

use clustivo_i18n::{format_age, tr, tr_fmt};
use clustivo_types::{ClusterConnectionState, ObjectKey, OrphanedResourceEntry};
use rune::{El, Icon, ScrollSpec, Tx, col, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{
    KpiItem, empty_state_with_action, kpi_strip as ds_kpi_strip, workbench_header,
};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_STORAGE;
use crate::state::{GuiAction, InspectorTab};
use crate::theme::chrome;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static ICON_ORPHAN_CHECK: Icon = Icon {
    name: "clustivo-orphan-check",
    view: 16.0,
    body: r#"<path d="M3.2 8.4L6.6 11.8L12.8 4.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let sweep_btn = Button::new(tr(lang, "orphans.sweep_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanOrphanedResources);
        })
        .build(k)
        .key("orphans-sweep-btn");

    let root = col()
        .key("view-orphans")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "orphans.title"),
            tr(lang, "orphans.nav"),
            Some(&ICON_STORAGE),
            Some(sweep_btn),
            theme,
        ));

    let is_connecting = gui.active_cluster_state().is_some_and(|cs| {
        matches!(
            cs.entry.connection_state,
            ClusterConnectionState::Connecting
        )
    });
    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.orphan_report.as_ref())
    else {
        if is_connecting {
            return root.child(skeleton_table_rows(
                6,
                ctx.reduced_motion,
                theme,
                tr(lang, "orphans.loading"),
            ));
        }
        return root.child(empty_state_with_action(
            Some(&ICON_STORAGE),
            tr(lang, "orphans.title"),
            tr(lang, "orphans.empty_detail"),
            Some(tr(lang, "orphans.sweep_btn")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanOrphanedResources);
            }),
        ));
    };

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    let active_cluster = gui.active_cluster.as_ref();
    let is_prod = gui.is_production(active_cluster);
    let is_ro = gui.is_read_only(active_cluster);
    let prod_cluster_name = active_cluster
        .map(|cid| gui.cluster_display_name(cid))
        .unwrap_or_default();
    let prod_cluster_id = active_cluster
        .map(|cid| cid.as_str().to_owned())
        .unwrap_or_default();

    let protected_count = report
        .entries
        .iter()
        .filter(|e| e.suppressed_by_annotation)
        .count();
    let selected_count = gui
        .orphan_selected_keys
        .iter()
        .filter(|k| active_cluster.is_some_and(|cid| &k.cluster_id == cid))
        .count();

    // 1. KPI Summary Strip
    let total_s = report.entries.len().to_string();
    let reclaim_s = format_bytes(report.total_reclaimable_bytes);
    let sel_s = selected_count.to_string();
    let prot_s = protected_count.to_string();
    let kpi_strip = ds_kpi_strip(
        &[
            KpiItem {
                key: "orphans-kpi-total",
                label: tr(lang, "orphans.total"),
                value: &total_s,
                value_color: Some(theme.k8s.pending.fg),
                active: false,
            },
            KpiItem {
                key: "orphans-kpi-reclaimable",
                label: tr(lang, "orphans.reclaimable"),
                value: &reclaim_s,
                value_color: Some(theme.kit.c.info.fg),
                active: false,
            },
            KpiItem {
                key: "orphans-kpi-selected",
                label: tr(lang, "orphans.selected"),
                value: &sel_s,
                value_color: Some(if selected_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.neutral.fg
                }),
                active: selected_count > 0,
            },
            KpiItem {
                key: "orphans-kpi-protected",
                label: tr(lang, "orphans.protected"),
                value: &prot_s,
                value_color: Some(theme.k8s.running.fg),
                active: false,
            },
        ],
        theme,
    )
    .key("orphans-kpi-strip");

    // 2. Kind/category filter pills
    let mut filter_bar = row()
        .key("orphans-kind-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr_fmt(
                lang,
                "security.filter_all_count",
                &[("count", &report.entries.len().to_string())],
            ))
            .variant(if gui.orphan_kind_filter.is_none() {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetOrphanKindFilter(None));
            })
            .build(k)
            .key("orphans-filter-all"),
        );

    for (kind, count) in &report.counts_by_kind {
        let active = gui.orphan_kind_filter.as_deref() == Some(kind.as_str());
        let kind_owned = kind.clone();
        filter_bar = filter_bar.child(
            Button::new(format!("{kind} ({count})"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetOrphanKindFilter(Some(kind_owned.clone())),
                    );
                })
                .build(k)
                .key(format!("orphans-filter-{kind}")),
        );
    }

    let filter_card = card_shell(theme)
        .gap(8.0)
        .child(kpi_strip)
        .child(filter_bar);
    body = body.child(filter_card);

    // 3. Last deletion backup notice (if any)
    if let Some(last_del) = gui
        .active_cluster_state()
        .and_then(|cs| cs.last_orphan_delete.as_ref())
    {
        body = body.child(
            card_shell(theme).key("orphans-backup-banner").child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(ds_status_pill(
                        tr(lang, "orphans.backup_notice"),
                        StatusGlyph::CircleFilled,
                        theme.k8s.running,
                        theme,
                    ))
                    .child(
                        text(tr_fmt(
                            lang,
                            "orphans.delete_summary",
                            &[
                                ("deleted", &last_del.deleted_keys.len().to_string()),
                                ("failed", &last_del.failed.len().to_string()),
                                ("path", &last_del.backup_bundle_path),
                            ],
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    ),
            ),
        );
    }

    // 4. Mandatory backup-before-delete confirmation bar when rows are selected (`BUG-12`)
    if selected_count > 0 {
        let typed = gui.widgets.confirm_input_edit.text.trim().to_owned();
        // Match SafetyGuard's accepted cluster identifiers (display name or canonical cluster_id)
        // so Production orphan deletion never deadlocks when catalog display_name differs from cluster_id.
        let prod_confirmed = !is_prod
            || (!typed.is_empty()
                && (typed == prod_cluster_name
                    || (!prod_cluster_id.is_empty() && typed == prod_cluster_id)));
        let can_delete = !is_ro && prod_confirmed;
        let confirm_arg = if is_prod { Some(typed.clone()) } else { None };

        let mut confirm_col = col().w_full().min_w(0.0).gap(8.0).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(ds_status_pill(
                    tr(lang, "orphans.backup_notice"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "orphans.selected_for_delete",
                        &[("count", &selected_count.to_string())],
                    ),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "orphans.delete_selected"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(!can_delete)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            if is_prod {
                                s.gui_mut().widgets.confirm_input_edit = rune::TextEdit::new("");
                            }
                            dispatch(
                                s,
                                tx,
                                GuiAction::DeleteSelectedOrphans {
                                    confirmation_name: confirm_arg.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key("orphans-delete-selected-btn"),
                ),
        );

        if is_prod {
            let prompt_target =
                if !prod_cluster_id.is_empty() && prod_cluster_id != prod_cluster_name {
                    tr_fmt(
                        lang,
                        "orphans.prod_prompt_or",
                        &[("name", &prod_cluster_name), ("id", &prod_cluster_id)],
                    )
                } else {
                    format!("`{prod_cluster_name}`")
                };
            confirm_col = confirm_col.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(ds_status_pill(
                        tr(lang, "shell.prod_badge"),
                        StatusGlyph::Diamond,
                        theme.k8s.prod_lock,
                        theme,
                    ))
                    .child(
                        text(format!(
                            "{}: {prompt_target}",
                            tr(lang, "orphans.confirm_prod_title")
                        ))
                        .font(k.ty.small_medium)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    )
                    .child(
                        TextInput::new(&gui.widgets.confirm_input_edit)
                            .placeholder(&prod_cluster_name)
                            .label(tr(lang, "orphans.confirm_prod_title"))
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.confirm_input_edit)
                            .build(k)
                            .key("orphans-prod-confirm-input")
                            .grow(1.0)
                            .min_w(180.0),
                    ),
            );
        }

        if is_ro {
            confirm_col = confirm_col.child(
                text(tr(lang, "safety.read_only_blocked"))
                    .font(k.ty.small)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        body = body.child(
            card_shell(theme)
                .key("orphans-confirm-bar")
                .border(1.5, theme.k8s.pending.border)
                .child(confirm_col),
        );
    }

    // 5. Filtered selectable orphan rows
    let filtered: Vec<&OrphanedResourceEntry> = report
        .entries
        .iter()
        .filter(|e| {
            gui.orphan_kind_filter
                .as_deref()
                .is_none_or(|f| e.key.kind.kind == f || e.category == f)
        })
        .collect();

    if filtered.is_empty() {
        body = body.child(empty_state_with_action(
            Some(&ICON_STORAGE),
            tr(lang, "orphans.empty_filter_title"),
            tr(lang, "orphans.empty_filter_detail"),
            Some(tr(lang, "orphans.show_all_kinds")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetOrphanKindFilter(None));
            }),
        ));
    } else {
        let mut list_col = col().key("orphans-list").w_full().min_w(0.0).gap(6.0);
        for (idx, entry) in filtered.iter().enumerate() {
            let selected = gui.orphan_selected_keys.contains(&entry.key);
            list_col = list_col.child(render_orphan_row(entry, idx, selected, ctx));
        }
        body = body.child(list_col);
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
            .child(body)
            .scroll_bar(k),
    )
}

fn render_orphan_row<S: GuiHost>(
    entry: &OrphanedResourceEntry,
    idx: usize,
    selected: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let key_for_toggle: ObjectKey = entry.key.clone();
    let key_for_inspect: ObjectKey = entry.key.clone();

    let age_text = entry
        .age_ms
        .filter(|&ms| ms > 0)
        .map(|age_ms| {
            let created_ms = ctx.now_ms.saturating_sub(age_ms);
            format_age(lang, created_ms, ctx.now_ms)
        })
        .unwrap_or_else(|| "—".to_owned());

    let ns_label = entry
        .key
        .namespace
        .as_deref()
        .unwrap_or_else(|| tr(lang, "security.cluster_scoped"));

    let mut badge_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&entry.key.kind.kind, theme))
        .child(chip_pill(&entry.category, theme))
        .child(chip_pill(
            &tr_fmt(lang, "orphans.age_chip", &[("age", &age_text)]),
            theme,
        ));

    if let Some(bytes) = entry.reclaimable_storage_bytes {
        badge_row = badge_row.child(chip_pill(&format_bytes(bytes), theme));
    }
    if entry.suppressed_by_annotation {
        badge_row = badge_row.child(ds_status_pill(
            &format!("kor/used • {}", tr(lang, "orphans.kept_annotation")),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ));
    }

    let row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };
    let mut select_btn = row()
        .key(format!("orphan-select-btn-{idx}"))
        .role("button")
        .label(if selected {
            tr_fmt(lang, "orphans.deselect_a11y", &[("name", &entry.key.name)])
        } else {
            tr_fmt(lang, "orphans.select_a11y", &[("name", &entry.key.name)])
        })
        .shrink_by(0.0)
        .min_w(0.0)
        .h(26.0)
        .px(8.0)
        .gap(5.0)
        .center_y()
        .radius(5.0)
        .disabled(entry.suppressed_by_annotation)
        .fill(if selected { k.c.info.bg } else { k.c.layer_01 })
        .border(
            1.0,
            if selected {
                k.c.info.border
            } else {
                k.c.border_weak
            },
        )
        .focus_ring(2.0, 1.0, k.c.border_focus);
    if selected {
        select_btn = select_btn.child(
            icon(&ICON_ORPHAN_CHECK, 12.0)
                .color(k.c.info.fg)
                .shrink_by(0.0)
                .a11y_hidden(),
        );
    }
    select_btn = select_btn.child(
        text(if selected {
            tr(lang, "orphans.selected")
        } else {
            tr(lang, "orphans.select_btn")
        })
        .font(k.ty.small_medium)
        .color(if entry.suppressed_by_annotation {
            k.c.text_faint
        } else if selected {
            k.c.info.fg
        } else {
            k.c.text_base
        })
        .truncate()
        .shrink()
        .min_w(0.0),
    );
    if !entry.suppressed_by_annotation {
        select_btn = select_btn.on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ToggleOrphanSelection(key_for_toggle.clone()),
            );
        });
    }

    card_shell(theme)
        .key(format!("orphan-row-{idx}"))
        .border(
            if selected { 1.5 } else { 1.0 },
            if selected {
                theme.k8s.pending.border
            } else {
                k.c.border_weak
            },
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .min_h(row_h)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(select_btn)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(160.0)
                        .gap(2.0)
                        .child(
                            text(entry.key.name.clone())
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(ns_label.to_owned())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "table.inspect"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: key_for_inspect.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k),
                ),
        )
        .child(h_divider(k.c.border_weak))
        .child(badge_row)
        .child(
            text(entry.reason.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

//! Orphan Sweeper (`F-20.2`, `:kor` / `:orphans`).
//!
//! Pure-Rust 25-kind unused resource detector with category/kind filter pills, `kor/used`
//! annotation badge, selectable rows, mandatory backup-before-delete confirmation bar, and
//! production typed-name confirmation gate (`SafetyGuard`).

use clustivo_i18n::{format_age, tr};
use clustivo_types::{ObjectKey, OrphanedResourceEntry};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(view_header(
            tr(lang, "orphans.title"),
            tr(lang, "orphans.nav"),
            Some(sweep_btn),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.orphan_report.as_ref())
    else {
        return root.child(empty_state(
            tr(lang, "orphans.title"),
            "Run Sweep Orphans or :kor to scan 25 Kubernetes resource kinds for unused objects.",
            theme,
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
    let kpi_strip = row()
        .key("orphans-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(kpi_box(
            tr(lang, "orphans.total"),
            &report.entries.len().to_string(),
            theme.k8s.pending,
            theme,
        ))
        .child(kpi_box(
            tr(lang, "orphans.reclaimable"),
            &format_bytes(report.total_reclaimable_bytes),
            theme.kit.c.info,
            theme,
        ))
        .child(kpi_box(
            tr(lang, "orphans.selected"),
            &selected_count.to_string(),
            if selected_count > 0 {
                theme.k8s.failed
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(kpi_box(
            tr(lang, "orphans.protected"),
            &protected_count.to_string(),
            theme.k8s.running,
            theme,
        ));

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
            Button::new(format!("All ({})", report.entries.len()))
                .variant(if gui.orphan_kind_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .child(status_pill(
                        tr(lang, "orphans.backup_notice"),
                        theme.k8s.running,
                        theme,
                    ))
                    .child(
                        text(format!(
                            "Deleted {} • Failed {} • {}",
                            last_del.deleted_keys.len(),
                            last_del.failed.len(),
                            last_del.backup_bundle_path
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
                .child(status_pill(
                    tr(lang, "orphans.backup_notice"),
                    theme.k8s.pending,
                    theme,
                ))
                .child(chip_pill(
                    &format!("{selected_count} selected for delete"),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "orphans.delete_selected"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(!can_delete)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    format!("`{prod_cluster_name}` (or `{prod_cluster_id}`)")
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
                    .child(status_pill(
                        tr(lang, "shell.prod_badge"),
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
        body = body.child(empty_state(
            "No Matching Orphans",
            "Try clearing the kind filter or running a fresh sweep.",
            theme,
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

    let ns_label = entry.key.namespace.as_deref().unwrap_or("cluster-scoped");

    let mut badge_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&entry.key.kind.kind, theme))
        .child(chip_pill(&entry.category, theme))
        .child(chip_pill(&format!("Age: {age_text}"), theme));

    if let Some(bytes) = entry.reclaimable_storage_bytes {
        badge_row = badge_row.child(chip_pill(&format_bytes(bytes), theme));
    }
    if entry.suppressed_by_annotation {
        badge_row = badge_row.child(status_pill(
            &format!("kor/used • {}", tr(lang, "orphans.kept_annotation")),
            theme.k8s.running,
            theme,
        ));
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
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(if selected { "✓ Selected" } else { "Select" })
                        .variant(if selected {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .disabled(entry.suppressed_by_annotation)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ToggleOrphanSelection(key_for_toggle.clone()),
                            );
                        })
                        .build(k)
                        .key(format!("orphan-select-btn-{idx}")),
                )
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
                    Button::new("Inspect")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

fn kpi_box(label: &str, value: &str, colors: rune_kit::StateColors, theme: &ClustivoTheme) -> El {
    col()
        .shrink()
        .min_w(120.0)
        .px(10.0)
        .py(6.0)
        .gap(2.0)
        .radius(6.0)
        .fill(colors.bg)
        .border(1.0, colors.border)
        .child(
            text(label)
                .font(theme.kit.ty.small)
                .color(colors.fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(value)
                .font(theme.ty_section)
                .color(colors.fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

//! Complete Track E Virtualized Resource Table with Property Filter DSL bar,
//! hidden-column match chips beside Name, Error Zoom toggle, Derived Worst-Pod Status
//! badges, and inline quick actions.

use std::borrow::Cow;
use std::rc::Rc;

use clustivo_i18n::{format_bytes, format_millicores, tr};
use rune::{Align, El, Tx, col, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, SortDir, Table, TableColumn, TableStyle, TextInput,
};

use crate::host::GuiHost;
use crate::state::{
    ConfirmActionKind, FilteredResourceRow, GuiAction, InspectorTab, TableSortDir,
    effective_status_label,
};
use crate::views::{ViewRenderCtx, chip_pill, empty_state, format_record_age, status_pill};

/// Renders the virtualized Kubernetes resource table and Property Filter DSL bar.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let now_ms = ctx.now_ms;

    let rows: Rc<Vec<FilteredResourceRow>> = Rc::new(gui.filtered_resources(now_ms));
    let total_rows = rows.len();
    let multi_cluster = gui.active_table_clusters().len() > 1;
    let namespaced = gui.active_kind.namespaced;
    let kind_name = gui.active_kind.kind.clone();

    // Filter DSL bar + Error Zoom + Quick Action bar
    let filter_input = TextInput::new(&gui.widgets.filter_edit)
        .placeholder(tr(lang, "shell.filter_placeholder"))
        .label("Property Filter DSL")
        .invalid(gui.filter_error.is_some())
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.filter_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.filter_edit.text.clone();
            dispatch(s, tx, GuiAction::SetFilterQuery(val));
        })
        .build(k)
        .key("property-filter-input")
        .grow(1.0)
        .min_w(160.0);

    let error_zoom_btn = Button::new(if gui.error_zoom {
        format!("{} (ON)", tr(lang, "shell.error_zoom"))
    } else {
        tr(lang, "shell.error_zoom").to_owned()
    })
    .variant(if gui.error_zoom {
        ButtonVariant::Danger
    } else {
        ButtonVariant::Outline
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleErrorZoom);
    })
    .build(k)
    .key("table-error-zoom-btn");

    let mut filter_bar = row()
        .key("resource-filter-bar")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(8.0)
        .gap(8.0)
        .center_y()
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(filter_input)
        .child(error_zoom_btn);

    if !gui.filter_query.is_empty() {
        filter_bar = filter_bar.child(
            Button::new("Clear")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearFilter);
                })
                .build(k)
                .key("table-clear-filter-btn"),
        );
    }

    filter_bar = filter_bar.child(
        text(format!("{total_rows} {}", gui.active_kind.plural))
            .font(theme.ty_mono_num)
            .color(k.c.text_muted)
            .shrink()
            .min_w(0.0),
    );

    let mut container = col()
        .key("resource-table-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(0.0)
        .child(filter_bar);

    if let Some(err) = &gui.filter_error {
        container = container.child(
            row()
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(5.0)
                .fill(k.c.danger.bg)
                .border(1.0, k.c.danger.border)
                .child(
                    text(format!("Filter DSL error: {err}"))
                        .font(k.ty.small)
                        .color(k.c.danger.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    // Selected-row quick action strip (Inspect, YAML, Logs, Exec, Port-Forward, Delete)
    if let Some(sel_key) = gui.selected_key.clone() {
        let ro = gui.is_read_only(Some(&sel_key.cluster_id));
        let k_inspect = sel_key.clone();
        let k_yaml = sel_key.clone();
        let k_logs = sel_key.clone();
        let k_exec = sel_key.clone();
        let k_pf = sel_key.clone();
        let k_del = sel_key.clone();

        let action_strip = row()
            .key("table-selection-actions")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_muted)
            .child(
                text(format!(
                    "{}: {}",
                    sel_key.kind.kind,
                    sel_key.display_qualified()
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
            )
            .child(spacer())
            .child(
                Button::new(tr(lang, "inspector.overview"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: k_inspect.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k)
                    .key("row-action-inspect"),
            )
            .child(
                Button::new(tr(lang, "inspector.yaml"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: k_yaml.clone(),
                                tab: InspectorTab::Yaml,
                            },
                        );
                    })
                    .build(k)
                    .key("row-action-yaml"),
            )
            .child(
                Button::new(tr(lang, "action.logs"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::StartLogsForKey {
                                key: k_logs.clone(),
                                previous: false,
                            },
                        );
                    })
                    .build(k)
                    .key("row-action-logs"),
            )
            .child(
                Button::new(tr(lang, "action.exec"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenTerminalForPod {
                                key: k_exec.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("row-action-exec"),
            )
            .child(
                Button::new(tr(lang, "action.port_forward"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
                    })
                    .build(k)
                    .key("row-action-pf"),
            )
            .child(
                Button::new(tr(lang, "action.delete"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(ro)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestMutation(ConfirmActionKind::DeleteResource {
                                key: k_del.clone(),
                                force: false,
                            }),
                        );
                    })
                    .build(k)
                    .key("row-action-delete"),
            );
        container = container.child(action_strip);
    }

    if total_rows == 0 {
        return container.child(empty_state(
            &format!("No {} match the current scope", gui.active_kind.plural),
            "Try switching namespace, disabling Error Zoom (Ctrl+Z), or clearing the Property Filter DSL.",
            theme,
        ));
    }

    let rows_for_len = Rc::clone(&rows);
    let rows_for_id = Rc::clone(&rows);
    let rows_for_cell = Rc::clone(&rows);
    let rows_for_select = Rc::clone(&rows);
    let rows_for_open = Rc::clone(&rows);
    let theme_cloned = theme.clone();

    let mut table = Table::new(
        |s: &S| &s.gui().widgets.resources_table,
        |s: &mut S| &mut s.gui_mut().widgets.resources_table,
        move |_s: &S| rows_for_len.len(),
        move |_s: &S, i: usize| {
            rows_for_id
                .get(i)
                .map(|r| Cow::Owned(r.record.key.uid.0.clone()))
                .unwrap_or(Cow::Borrowed(""))
        },
    )
    .column(
        TableColumn::new("name", tr(lang, "col.name"))
            .flex(2.4)
            .min(180.0)
            .sortable(),
    );

    if multi_cluster {
        table = table.column(
            TableColumn::new("cluster", tr(lang, "col.cluster"))
                .width(120.0)
                .min(84.0)
                .sortable(),
        );
    }
    if namespaced {
        table = table.column(
            TableColumn::new("namespace", tr(lang, "col.namespace"))
                .width(124.0)
                .min(84.0)
                .sortable(),
        );
    }

    table = table.column(
        TableColumn::new("status", tr(lang, "col.status"))
            .width(172.0)
            .min(110.0)
            .sortable(),
    );

    match kind_name.as_str() {
        "Pod" => {
            table = table
                .column(
                    TableColumn::new("ready", tr(lang, "col.ready"))
                        .width(66.0)
                        .min(54.0)
                        .align(Align::End),
                )
                .column(
                    TableColumn::new("restarts", tr(lang, "col.restarts"))
                        .width(74.0)
                        .min(60.0)
                        .align(Align::End)
                        .sortable(),
                )
                .column(
                    TableColumn::new("cpu", tr(lang, "col.cpu"))
                        .width(74.0)
                        .min(56.0)
                        .align(Align::End)
                        .sortable(),
                )
                .column(
                    TableColumn::new("memory", tr(lang, "col.memory"))
                        .width(82.0)
                        .min(64.0)
                        .align(Align::End)
                        .sortable(),
                )
                .column(
                    TableColumn::new("node", tr(lang, "col.node"))
                        .flex(1.1)
                        .min(100.0)
                        .sortable(),
                );
        }
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => {
            table = table
                .column(
                    TableColumn::new("ready", tr(lang, "col.ready"))
                        .width(76.0)
                        .min(58.0)
                        .align(Align::End),
                )
                .column(
                    TableColumn::new("restarts", tr(lang, "col.restarts"))
                        .width(82.0)
                        .min(62.0)
                        .align(Align::End)
                        .sortable(),
                );
        }
        "Node" => {
            table = table
                .column(
                    TableColumn::new("cpu", tr(lang, "col.cpu"))
                        .width(104.0)
                        .min(72.0)
                        .align(Align::End)
                        .sortable(),
                )
                .column(
                    TableColumn::new("memory", tr(lang, "col.memory"))
                        .width(114.0)
                        .min(82.0)
                        .align(Align::End)
                        .sortable(),
                );
        }
        _ => {}
    }

    table = table
        .column(
            TableColumn::new("age", tr(lang, "col.age"))
                .width(70.0)
                .min(52.0)
                .align(Align::End)
                .sortable(),
        )
        .style(TableStyle {
            row_height: theme.row_height,
            header_height: theme.header_height,
            cell_pad: theme.cell_pad,
            font: if theme.dense {
                theme.ty_mono_num
            } else {
                k.ty.text_small
            },
            mono: theme.ty_mono_num,
            ..TableStyle::from_kit(k)
        })
        .zebra(!theme.high_contrast)
        .scroll_wide(true)
        .scroll_bar(true)
        .cell(move |_s: &S, idx: usize, col_id: &str| {
            let Some(row_data) = rows_for_cell.get(idx) else {
                return Cell::text("");
            };
            let rec = &row_data.record;
            match col_id {
                "name" => {
                    if row_data.hidden_matches.is_empty() {
                        Cell::text(rec.key.name.clone()).mono()
                    } else {
                        let mut name_row = row().w_full().min_w(0.0).gap(6.0).center_y().child(
                            text(rec.key.name.clone())
                                .font(theme_cloned.ty_mono_num)
                                .color(theme_cloned.kit.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        );
                        let shown = row_data.hidden_matches.iter().take(2);
                        for (c_name, c_val) in shown {
                            name_row = name_row
                                .child(chip_pill(&format!("{c_name}:{c_val}"), &theme_cloned));
                        }
                        if row_data.hidden_matches.len() > 2 {
                            let extra = row_data.hidden_matches.len() - 2;
                            name_row =
                                name_row.child(chip_pill(&format!("+{extra}"), &theme_cloned));
                        }
                        Cell::el(name_row)
                    }
                }
                "cluster" => Cell::el(chip_pill(&rec.key.cluster_id.0, &theme_cloned)),
                "namespace" => {
                    Cell::text(rec.key.namespace.clone().unwrap_or_else(|| "—".to_owned())).muted()
                }
                "status" => {
                    let label = effective_status_label(rec);
                    let colors = theme_cloned.status_colors(&label, rec.health);
                    Cell::el(status_pill(&label, colors, &theme_cloned))
                }
                "ready" => {
                    let txt = rec
                        .ready_ratio
                        .map(|(r, t)| format!("{r}/{t}"))
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(txt).mono()
                }
                "restarts" => {
                    let restarts = rec
                        .derived_pod_health
                        .as_ref()
                        .map(|d| d.total_restarts)
                        .or(rec.restarts)
                        .unwrap_or(0);
                    let cell = Cell::text(restarts.to_string()).mono();
                    if restarts >= 5 {
                        cell.color(theme_cloned.k8s.failed.fg)
                    } else if restarts > 0 {
                        cell.color(theme_cloned.k8s.pending.fg)
                    } else {
                        cell.muted()
                    }
                }
                "cpu" => {
                    let txt = rec
                        .cpu_usage_m
                        .map(|m| format_millicores(lang, m))
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(txt).mono()
                }
                "memory" => {
                    let txt = rec
                        .mem_usage_bytes
                        .map(|b| format_bytes(lang, b))
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(txt).mono()
                }
                "node" => {
                    Cell::text(rec.node_name.clone().unwrap_or_else(|| "—".to_owned())).muted()
                }
                "age" => {
                    Cell::text(format_record_age(lang, rec.created_at_epoch_ms, now_ms)).mono()
                }
                _ => Cell::text(""),
            }
        })
        .on_sort(move |s: &mut S, col_id: &str, dir: SortDir, tx: &mut Tx| {
            let mapped = match dir {
                SortDir::Ascending => TableSortDir::Ascending,
                SortDir::Descending => TableSortDir::Descending,
            };
            dispatch(
                s,
                tx,
                GuiAction::SetSort {
                    column: col_id.to_owned(),
                    dir: mapped,
                },
            );
        })
        .on_select(move |s: &mut S, row_uid: &str, tx: &mut Tx| {
            if let Some(found) = rows_for_select
                .iter()
                .find(|r| r.record.key.uid.0 == row_uid)
            {
                let key = found.record.key.clone();
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key,
                        tab: s.gui().inspector.tab,
                    },
                );
            }
        })
        .on_open(move |s: &mut S, row_uid: &str, tx: &mut Tx| {
            if let Some(found) = rows_for_open.iter().find(|r| r.record.key.uid.0 == row_uid) {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenInspector {
                        key: found.record.key.clone(),
                        tab: InspectorTab::Overview,
                    },
                );
            }
        });

    let table_el = table.build(ctx.host, k).grow(1.0).h_full().min_h(0.0);

    container.child(
        col()
            .w_full()
            .grow(1.0)
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .child(table_el),
    )
}

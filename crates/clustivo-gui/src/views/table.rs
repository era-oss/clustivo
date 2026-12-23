//! Complete Round 1 Virtualized Resource Table:
//! - Property Filter DSL bar w/ live column/value autocomplete popover & removable tokenized chips (`F-03.2`)
//! - Hidden-column match chips beside Name (`F-03.3`) & Error Zoom toggle (`F-03.4`)
//! - Dynamic CRD `additionalPrinterColumns` (`record.extra_columns`, `F-05.5`) & Custom Label Columns (`F-03.5`)
//! - Workload inline worst-pod breakdown `HoverCard` (`F-04.2`)
//! - Node inline allocatable CPU/Mem bars (amber >=80%, red >=95%) & condition `HoverCard` (`F-04.4`)
//! - Service 0-ready-endpoints warning pill (`F-05.1`)
//! - `:all` exhaustive sweep mode w/ exclude chips & time-window filter (`F-03.6`)
//! - RFC 9535 JSONPath query & CSV/JSON export bar (`F-03.7`)
//! - RBAC-aware button gating + tooltips (`F-13.3`)

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use clustivo_i18n::{format_bytes, format_millicores, tr};
use clustivo_types::{
    ClusterId, KubeletNodeStats, ResourceRecord, WebhookKind, WebhookRiskLevel,
    resolve_node_disk_summary,
};
use rune::{Align, El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, SortDir, Table, TableColumn, TableStyle, TextInput,
    Tooltip,
};

use crate::host::GuiHost;
use crate::state::{
    ConfirmActionKind, FilteredResourceRow, GuiAction, InspectorTab, RbacPerm, TableSortDir,
    collect_dynamic_extra_columns, effective_status_label, tokenize_filter_chips,
};
use crate::theme::ClustivoTheme;
use crate::views::{ViewRenderCtx, chip_pill, empty_state, format_record_age, status_pill};

/// Renders the virtualized Kubernetes resource table and all Round 1 interactive toolbars.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let now_ms = ctx.now_ms;

    let rows: Rc<Vec<FilteredResourceRow>> = Rc::new(gui.filtered_resources(now_ms));
    let total_rows = rows.len();
    let multi_cluster = gui.active_table_clusters().len() > 1;
    let sweep_mode = gui.sweep_all.active;
    let namespaced = sweep_mode || gui.active_kind.namespaced;
    let kind_name = gui.active_kind.kind.clone();
    let custom_label_cols = gui.custom_label_columns_for_active_kind();

    // Dynamic CRD `additionalPrinterColumns` (`F-05.5`)
    let rec_refs: Vec<&ResourceRecord> = rows.iter().map(|r| &r.record).collect();
    let dynamic_extra_cols =
        if !sweep_mode && !matches!(kind_name.as_str(), "Pod" | "Node" | "Event") {
            collect_dynamic_extra_columns(&rec_refs, 4)
        } else {
            Vec::new()
        };

    // Filter DSL bar + Autocomplete + `:all` + JSONPath + Error Zoom
    let filter_input = TextInput::new(&gui.widgets.filter_edit)
        .placeholder(tr(lang, "shell.filter_placeholder"))
        .label(tr(lang, "table.filter_dsl_label"))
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

    let suggest_btn = Button::new(tr(lang, "table.suggest"))
        .variant(if gui.filter_suggest_open {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleFilterSuggest);
        })
        .build(k)
        .key("table-filter-suggest-btn");

    let sweep_btn = Button::new(if sweep_mode {
        format!("{} ●", tr(lang, "action.sweep_all"))
    } else {
        ":all".to_owned()
    })
    .help(tr(lang, "action.sweep_all"))
    .variant(if sweep_mode {
        ButtonVariant::Submit
    } else {
        ButtonVariant::Outline
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleSweepAllMode);
    })
    .build(k)
    .key("table-sweep-all-btn");

    let jsonpath_btn = Button::new(if gui.jsonpath_bar.open {
        format!("{} ●", tr(lang, "action.jsonpath_query"))
    } else {
        tr(lang, "action.jsonpath_query").to_owned()
    })
    .variant(if gui.jsonpath_bar.open {
        ButtonVariant::Submit
    } else {
        ButtonVariant::Ghost
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleJsonPathBar);
    })
    .build(k)
    .key("table-jsonpath-btn");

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

    let autofit_btn = Button::new(tr(lang, "table.auto_fit"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::AutoFitTableColumns);
        })
        .build(k)
        .key("table-autofit-cols-btn");

    let webhooks_btn = Button::new(if gui.webhooks_panel_expanded {
        format!("{} ●", tr(lang, "nav.webhooks"))
    } else {
        tr(lang, "nav.webhooks").to_owned()
    })
    .variant(if gui.webhooks_panel_expanded {
        ButtonVariant::Submit
    } else {
        ButtonVariant::Ghost
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleWebhooksPanel);
    })
    .build(k)
    .key("table-webhooks-btn");

    let operators_btn = Button::new(tr(lang, "nav.operators"))
        .variant(if gui.selected_operator_kind.is_some() {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectOperators);
        })
        .build(k)
        .key("table-operators-btn");

    let wide_btn = Button::new(if gui.table_wide_mode {
        format!("{} ●", tr(lang, "views.wide_mode"))
    } else {
        tr(lang, "views.wide_mode").to_owned()
    })
    .variant(if gui.table_wide_mode {
        ButtonVariant::Submit
    } else {
        ButtonVariant::Ghost
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleTableWideMode);
    })
    .build(k)
    .key("table-wide-mode-btn");

    let export_ns = gui.selected_single_namespace();
    let export_gitops_btn = Button::new(tr(lang, "slice.export_action"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ExportSlicedGitOpsDirectory {
                    namespace: export_ns.clone(),
                    output_dir: "clustivo-gitops-export".to_owned(),
                },
            );
        })
        .build(k)
        .key("table-export-gitops-btn");

    let active_gvk_api_key = format!("{}/{}", gui.active_kind.api_version(), gui.active_kind.kind);
    let has_custom_view_cols = gui.custom_views.iter().any(|v| {
        !v.columns.is_empty()
            && (v.gvk_key == gui.active_kind.kind || v.gvk_key == active_gvk_api_key)
    });

    let is_live_workload = matches!(gui.active_kind.kind.as_str(), "Pod" | "Deployment");
    let newest_active =
        gui.sort_column == "age" && gui.sort_dir == crate::state::TableSortDir::Descending;
    let live_newest_btn = is_live_workload.then(|| {
        Button::new(if newest_active {
            "Live: Newest (ON)"
        } else {
            "Live: Newest"
        })
        .variant(if newest_active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .help(
            "Keep newest Pods/Deployments at the top without stealing scroll when you scroll down",
        )
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            let currently_newest = s.gui().sort_column == "age"
                && s.gui().sort_dir == crate::state::TableSortDir::Descending;
            if currently_newest {
                dispatch(
                    s,
                    tx,
                    GuiAction::SetSort {
                        column: "name".to_owned(),
                        dir: crate::state::TableSortDir::Ascending,
                    },
                );
            } else {
                dispatch(
                    s,
                    tx,
                    GuiAction::SetSort {
                        column: "age".to_owned(),
                        dir: crate::state::TableSortDir::Descending,
                    },
                );
            }
        })
        .build(k)
        .key("table-live-newest-btn")
    });

    let mut filter_bar = row()
        .key("resource-filter-bar")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(8.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(filter_input)
        .child(suggest_btn)
        .child(sweep_btn)
        .child(jsonpath_btn)
        .child(webhooks_btn)
        .child(operators_btn)
        .child(wide_btn)
        .child(export_gitops_btn)
        .child(autofit_btn)
        .child(error_zoom_btn);

    if let Some(btn) = live_newest_btn {
        filter_bar = filter_bar.child(btn);
    }

    if has_custom_view_cols {
        filter_bar = filter_bar.child(chip_pill("Custom Views", theme));
    }

    if !gui.persisted_column_widths.is_empty() {
        filter_bar = filter_bar.child(
            Button::new(tr(lang, "table.reset_cols"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetTableColumnWidths);
                })
                .build(k)
                .key("table-reset-cols-btn"),
        );
    }

    if !gui.filter_query.is_empty() {
        filter_bar = filter_bar.child(
            Button::new(tr(lang, "table.clear"))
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
        text(format!(
            "{total_rows} {}",
            if sweep_mode {
                "resources"
            } else {
                gui.active_kind.plural.as_str()
            }
        ))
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

    if let Some(slice_res) = gui
        .active_cluster_state()
        .and_then(|c| c.last_slice_export.as_ref())
    {
        container = container.child(
            row()
                .key("table-last-slice-export-bar")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(5.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(status_pill("GitOps Export", k.c.info, theme))
                .child(
                    text(format!(
                        "{} files written ({} skipped) -> {}",
                        slice_res.files_written, slice_res.documents_skipped, slice_res.output_dir
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                ),
        );
    }

    // Admission Webhooks & ValidatingAdmissionPolicy Audit Banner & Rows (`F-05.8`)
    if let Some(webhooks_el) = render_webhooks_audit_strip(ctx) {
        container = container.child(webhooks_el);
    }

    // Auto-Activated Ecosystem Operator Micro-Views Strip & Tailored Rows (`F-05.6`)
    if let Some(operators_el) = render_operators_microview_strip(ctx) {
        container = container.child(operators_el);
    }

    // Removable tokenized Property Filter DSL chips (`F-03.2`) + Custom Label Column bar (`F-03.5`)
    let filter_chips = tokenize_filter_chips(&gui.filter_query);
    if !filter_chips.is_empty() || !custom_label_cols.is_empty() || gui.filter_suggest_open {
        let mut chip_strip = row()
            .key("table-filter-chips-bar")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(5.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_muted);

        for (idx, chip) in filter_chips.iter().enumerate() {
            chip_strip = chip_strip.child(
                Button::new(format!("{chip} ×"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RemoveFilterChip(idx));
                    })
                    .build(k),
            );
        }

        for lbl in &custom_label_cols {
            let lbl_rm = lbl.clone();
            let chip_label = if let Some(ann) = lbl
                .strip_prefix("ann:")
                .or_else(|| lbl.strip_prefix("annotation:"))
            {
                format!("ann:{ann} ×")
            } else {
                format!("label:{lbl} ×")
            };
            chip_strip = chip_strip.child(
                Button::new(chip_label)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RemoveCustomLabelColumn(lbl_rm.clone()));
                    })
                    .build(k),
            );
        }

        // Custom Label / Annotation Column quick-add input (`T4-60`)
        let label_input = TextInput::new(&gui.widgets.custom_label_col_edit)
            .placeholder("+ label or ann:<key>")
            .label("Add custom label or annotation column")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.custom_label_col_edit)
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                let k_val = s.gui().widgets.custom_label_col_edit.text.clone();
                dispatch(s, tx, GuiAction::AddCustomLabelColumn(k_val));
            })
            .build(k)
            .w(150.0);

        chip_strip = chip_strip.child(spacer()).child(label_input).child(
            Button::new("+ Col")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let k_val = s.gui().widgets.custom_label_col_edit.text.clone();
                    dispatch(s, tx, GuiAction::AddCustomLabelColumn(k_val));
                })
                .build(k),
        );

        container = container.child(chip_strip);
    }

    // Live column/value autocomplete popover (`F-03.2`)
    if gui.filter_suggest_open {
        let mut distinct_statuses = BTreeSet::new();
        let mut distinct_nodes = BTreeSet::new();
        for r in rows.iter().take(100) {
            distinct_statuses.insert(effective_status_label(&r.record));
            if let Some(n) = &r.record.node_name {
                distinct_nodes.insert(n.clone());
            }
        }
        let mut suggestions = vec![
            "status = Running".to_owned(),
            "status != Running".to_owned(),
            "restarts > 0".to_owned(),
            "age < 1h".to_owned(),
            "ip : 10.".to_owned(),
            "-l app=".to_owned(),
        ];
        for st in distinct_statuses.into_iter().take(4) {
            let tok = format!("status = {st}");
            if !suggestions.contains(&tok) {
                suggestions.push(tok);
            }
        }
        for n in distinct_nodes.into_iter().take(3) {
            suggestions.push(format!("node : {n}"));
        }

        let mut sug_row = row()
            .key("filter-dsl-autocomplete-popover")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_base)
            .child(
                text(tr(lang, "table.suggestions"))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            );
        for tok in suggestions {
            let tok_click = tok.clone();
            sug_row = sug_row.child(
                Button::new(tok)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::AppendFilterToken(tok_click.clone()));
                    })
                    .build(k),
            );
        }
        container = container.child(sug_row);
    }

    // `:all` Exhaustive Sweep Mode bar (`F-03.6`)
    if sweep_mode {
        let windows: &[(Option<i64>, &str)] = &[
            (None, "All Time"),
            (Some(900), "15m"),
            (Some(3600), "1h"),
            (Some(86400), "24h"),
        ];
        let common_excludes = ["Event", "EndpointSlice", "ReplicaSet", "Lease"];
        let mut sweep_bar = row()
            .key("sweep-all-controls")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .child(status_pill(":all Sweep", k.c.info, theme));
        if let Some(res) = &gui.sweep_all.result {
            sweep_bar = sweep_bar.child(chip_pill(
                &format!(
                    "{} kinds • {} objects",
                    res.scanned_kinds,
                    res.records.len()
                ),
                theme,
            ));
        }
        for (secs, label) in windows {
            let active = gui.sweep_all.since_seconds == *secs;
            let s_val = *secs;
            sweep_bar = sweep_bar.child(
                Button::new(*label)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetSweepAllSince(s_val));
                    })
                    .build(k),
            );
        }
        sweep_bar = sweep_bar.child(
            text(tr(lang, "table.exclude"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
        for kind_ex in common_excludes {
            let excluded = gui
                .sweep_all
                .exclude_kinds
                .iter()
                .any(|k| k.eq_ignore_ascii_case(kind_ex));
            let ex_str = kind_ex.to_owned();
            sweep_bar = sweep_bar.child(
                Button::new(if excluded {
                    format!("−{kind_ex}")
                } else {
                    kind_ex.to_owned()
                })
                .variant(if excluded {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSweepExcludeKind(ex_str.clone()));
                })
                .build(k),
            );
        }
        container = container.child(sweep_bar);
    }

    // RFC 9535 JSONPath Query & Export Bar (`F-03.7`)
    if gui.jsonpath_bar.open {
        let jp_input = TextInput::new(&gui.widgets.jsonpath_edit)
            .placeholder("$.metadata.name or $.spec.containers[*].image")
            .label("RFC 9535 JSONPath")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.jsonpath_edit)
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                let expr = s.gui().widgets.jsonpath_edit.text.clone();
                dispatch(s, tx, GuiAction::RunJsonPathQuery(expr));
            })
            .build(k)
            .key("jsonpath-query-input")
            .grow(1.0)
            .min_w(180.0);

        let mut jp_bar = col()
            .key("jsonpath-query-bar")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(6.0)
            .gap(6.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_weak)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill("RFC 9535 JSONPath", theme))
                    .child(jp_input)
                    .child(
                        Button::new(tr(lang, "table.run"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                let expr = s.gui().widgets.jsonpath_edit.text.clone();
                                dispatch(s, tx, GuiAction::RunJsonPathQuery(expr));
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "table.export_csv"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(gui.jsonpath_bar.result.is_none())
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ExportJsonPath { csv: true });
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "table.export_json"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(gui.jsonpath_bar.result.is_none())
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ExportJsonPath { csv: false });
                            })
                            .build(k),
                    ),
            );

        if let Some(res) = &gui.jsonpath_bar.result {
            let mut preview = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            preview = preview.child(chip_pill(&format!("{} matched", res.matched_count), theme));
            for r in res.rows.iter().take(5) {
                let vals = if r.values.is_empty() {
                    "—".to_owned()
                } else {
                    r.values.join(", ")
                };
                preview = preview.child(chip_pill(&format!("{}: {vals}", r.key.name), theme));
            }
            jp_bar = jp_bar.child(preview);
        }
        container = container.child(jp_bar);
    }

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

    // Selected-row quick action strip gated by BOTH Read-Only AND RBAC (`F-13.3`)!
    if let Some(sel_key) = gui.selected_key.clone() {
        let exec_gate = gui.action_gate_reason(Some(&sel_key.cluster_id), RbacPerm::ExecPods, true);
        let pf_gate =
            gui.action_gate_reason(Some(&sel_key.cluster_id), RbacPerm::PortForward, false);
        let del_gate =
            gui.action_gate_reason(Some(&sel_key.cluster_id), RbacPerm::MutateWorkloads, true);

        let k_inspect = sel_key.clone();
        let k_yaml = sel_key.clone();
        let k_logs = sel_key.clone();
        let k_exec = sel_key.clone();
        let k_pf = sel_key.clone();
        let k_del = sel_key.clone();

        let exec_btn = gated_button(
            "row-action-exec",
            tr(lang, "action.exec"),
            ButtonVariant::Ghost,
            exec_gate,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::OpenTerminalForPod {
                        key: k_exec.clone(),
                    },
                );
            },
            theme,
            layer,
        );
        let pf_btn = gated_button(
            "row-action-pf",
            tr(lang, "action.port_forward"),
            ButtonVariant::Ghost,
            pf_gate,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
            },
            theme,
            layer,
        );
        let del_btn = gated_button(
            "row-action-delete",
            tr(lang, "action.delete"),
            ButtonVariant::Danger,
            del_gate,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestMutation(ConfirmActionKind::DeleteResource {
                        key: k_del.clone(),
                        force: false,
                    }),
                );
            },
            theme,
            layer,
        );

        let action_strip = row()
            .key("table-selection-actions")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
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
            .child(exec_btn)
            .child(pf_btn)
            .child(del_btn);
        container = container.child(action_strip);
    }

    if total_rows == 0 {
        return container.child(empty_state(
            &format!("No {} match the current scope", gui.active_kind.plural),
            "Try switching namespace, disabling Error Zoom (Ctrl+Shift+Z / Alt+Z), or clearing the Property Filter DSL.",
            theme,
        ));
    }

    // Workload worst-pod breakdown or Node conditions HoverCard mounted cleanly into `layer` (`F-04.2`, `F-04.4`)
    if let Some(uid) = &gui.hover_workload_uid
        && let Some(found) = rows.iter().find(|r| &r.record.key.uid.0 == uid)
        && let Some(derived) = &found.record.derived_pod_health
    {
        let mut card = col()
            .key("workload-hover-breakdown-card")
            .w(290.0)
            .padding(10.0)
            .gap(6.0)
            .radius(8.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_strong)
            .child(
                text(format!("{} — Child Pods", found.record.key.name))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text(format!(
                    "Ready {}/{}  •  Restarts: {}",
                    derived.ready_pods, derived.total_pods, derived.total_restarts
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted),
            );
        let mut pills = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
        for item in &derived.breakdown {
            pills = pills.child(status_pill(
                &format!("{} ({})", item.state, item.count),
                theme.status_colors(&item.state, item.health),
                theme,
            ));
        }
        card = card.child(pills);
        layer.push(
            k.elevate(card, &k.elevation.overlay)
                .pin(None, Some(124.0), Some(28.0), None),
        );
    }
    if let Some(uid) = &gui.hover_node_uid
        && let Some(found) = rows.iter().find(|r| &r.record.key.uid.0 == uid)
    {
        let rec = &found.record;
        let active_flags: Vec<&str> = rec
            .extra_columns
            .get("Conditions")
            .or_else(|| rec.extra_columns.get("conditions"))
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|f| !f.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let node_status_colors = theme.status_colors(&rec.status_phase, rec.health);
        let mut card = col()
            .key("node-condition-hover-card")
            .w(292.0)
            .padding(10.0)
            .gap(6.0)
            .radius(8.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_strong)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(&rec.key.name)
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(&rec.status_phase, node_status_colors, theme)),
            );
        if active_flags.is_empty() {
            card = card.child(
                text(tr(lang, "inspector.conditions.none_active"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        } else {
            let mut pills = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
            for flag in &active_flags {
                pills = pills.child(status_pill(
                    &format!("{flag} = True"),
                    theme.k8s.failed,
                    theme,
                ));
            }
            card = card
                .child(
                    text(format!(
                        "{} ({})",
                        tr(lang, "inspector.conditions.active_issues"),
                        active_flags.len()
                    ))
                    .font(k.ty.small)
                    .color(theme.k8s.failed.fg),
                )
                .child(pills);
        }
        layer.push(
            k.elevate(card, &k.elevation.overlay)
                .pin(None, Some(124.0), Some(28.0), None),
        );
    }

    let rows_for_len = Rc::clone(&rows);
    let rows_for_id = Rc::clone(&rows);
    let rows_for_cell = Rc::clone(&rows);
    let rows_for_select = Rc::clone(&rows);
    let rows_for_open = Rc::clone(&rows);
    let theme_cloned = theme.clone();
    let jp_result_rc = Rc::new(gui.jsonpath_bar.result.clone());
    let jp_open = gui.jsonpath_bar.open && gui.jsonpath_bar.result.is_some();
    let cluster_display_names: Rc<std::collections::HashMap<String, String>> = Rc::new(
        gui.cluster_order
            .iter()
            .map(|cid| (cid.0.clone(), gui.cluster_display_name(cid)))
            .collect(),
    );
    let node_kubelet_stats: Rc<HashMap<(ClusterId, String), KubeletNodeStats>> =
        Rc::new(if kind_name == "Node" {
            gui.clusters
                .iter()
                .flat_map(|(cid, cs)| {
                    cs.kubelet_stats
                        .iter()
                        .map(|st| ((cid.clone(), st.node_name.clone()), st.clone()))
                })
                .collect()
        } else {
            HashMap::new()
        });
    let cell_tooltip_layer: Rc<std::cell::RefCell<Vec<El>>> =
        Rc::new(std::cell::RefCell::new(Vec::new()));
    let cell_tooltip_layer_for_cell = Rc::clone(&cell_tooltip_layer);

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
            .flex(2.2)
            .min(180.0)
            .sortable(),
    );

    if sweep_mode {
        table = table.column(
            TableColumn::new("kind", "Kind")
                .width(120.0)
                .min(84.0)
                .sortable(),
        );
    }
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
            .width(178.0)
            .min(116.0)
            .sortable(),
    );

    if !sweep_mode {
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
            "CronJob" => {
                table = table
                    .column(
                        TableColumn::new("cj_schedule", "Schedule")
                            .width(126.0)
                            .min(90.0),
                    )
                    .column(
                        TableColumn::new("cj_suspend", "Suspend")
                            .width(78.0)
                            .min(60.0),
                    )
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
                        TableColumn::new("node_cpu_bar", "CPU Alloc")
                            .width(136.0)
                            .min(108.0)
                            .sortable(),
                    )
                    .column(
                        TableColumn::new("node_mem_bar", "Mem Alloc")
                            .width(136.0)
                            .min(108.0)
                            .sortable(),
                    )
                    .column(
                        TableColumn::new("node_disk_bar", "Disk")
                            .width(142.0)
                            .min(112.0)
                            .sortable(),
                    );
            }
            "Service" => {
                table = table
                    .column(
                        TableColumn::new("ip", tr(lang, "col.ip"))
                            .width(116.0)
                            .min(84.0),
                    )
                    .column(
                        TableColumn::new("svc_endpoints", "Endpoints")
                            .width(126.0)
                            .min(96.0),
                    );
            }
            _ => {}
        }

        // Dynamic CRD `additionalPrinterColumns` (`F-05.5`)
        for extra_col in &dynamic_extra_cols {
            let col_id = format!("extra:{extra_col}");
            table = table.column(
                TableColumn::new(col_id, extra_col.clone())
                    .width(130.0)
                    .min(84.0),
            );
        }

        // Custom Promoted Label / Annotation Columns (`F-03.5`, `T4-60`)
        for lbl_key in &custom_label_cols {
            let col_id = format!("label:{lbl_key}");
            let header_label = if let Some(ann) = lbl_key
                .strip_prefix("ann:")
                .or_else(|| lbl_key.strip_prefix("annotation:"))
            {
                format!("ann:{ann}")
            } else {
                format!("lbl:{lbl_key}")
            };
            table = table.column(
                TableColumn::new(col_id, header_label)
                    .width(116.0)
                    .min(78.0)
                    .sortable(),
            );
        }
    }

    if jp_open {
        table = table.column(
            TableColumn::new("jsonpath_val", "JSONPath")
                .width(160.0)
                .min(100.0),
        );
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
            if let Some(extra_key) = col_id.strip_prefix("extra:") {
                let val = rec
                    .extra_columns
                    .get(extra_key)
                    .cloned()
                    .unwrap_or_else(|| "—".to_owned());
                return Cell::text(val).mono();
            }
            if let Some(lbl_key) = col_id.strip_prefix("label:") {
                let val_opt = if let Some(ann_key) = lbl_key
                    .strip_prefix("ann:")
                    .or_else(|| lbl_key.strip_prefix("annotation:"))
                {
                    rec.annotations.get(ann_key)
                } else {
                    rec.labels.get(lbl_key)
                };
                return match val_opt {
                    Some(v) => Cell::el(chip_pill(v, &theme_cloned)),
                    None => Cell::text("—").muted(),
                };
            }
            match col_id {
                "name" => {
                    if row_data.hidden_matches.is_empty() {
                        Cell::text(rec.key.name.clone()).mono()
                    } else {
                        // T4-11: Reserve room for Name before showing hidden-match chips;
                        // collapse overflow into `+N` with hover Tooltip listing all hidden matches.
                        let chip_budget = if rec.key.name.len() > 26 {
                            0
                        } else if rec.key.name.len() > 16 {
                            1
                        } else {
                            2
                        };
                        let mut name_row = row().w_full().min_w(0.0).gap(6.0).center_y().child(
                            text(rec.key.name.clone())
                                .font(theme_cloned.ty_mono_num)
                                .color(theme_cloned.kit.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        );
                        for (c_name, c_val) in row_data.hidden_matches.iter().take(chip_budget) {
                            name_row = name_row
                                .child(chip_pill(&format!("{c_name}:{c_val}"), &theme_cloned));
                        }
                        if row_data.hidden_matches.len() > chip_budget {
                            let extra = row_data.hidden_matches.len() - chip_budget;
                            let all_matches = row_data
                                .hidden_matches
                                .iter()
                                .map(|(c_name, c_val)| format!("{c_name}: {c_val}"))
                                .collect::<Vec<_>>()
                                .join("\n");
                            let overflow_chip = chip_pill(&format!("+{extra}"), &theme_cloned)
                                .label(all_matches.clone());
                            let tipped = Tooltip::new(format!("tt-hm-{}", rec.key.uid.0))
                                .trigger(overflow_chip)
                                .text(&theme_cloned.kit, all_matches)
                                .build(
                                    &theme_cloned.kit,
                                    &mut cell_tooltip_layer_for_cell.borrow_mut(),
                                );
                            name_row = name_row.child(tipped);
                        }
                        Cell::el(name_row)
                    }
                }
                "kind" => Cell::el(chip_pill(&rec.key.kind.kind, &theme_cloned)),
                "cluster" => {
                    // T4-48: Color-coded Cluster display-name chip
                    let display = cluster_display_names
                        .get(&rec.key.cluster_id.0)
                        .cloned()
                        .unwrap_or_else(|| rec.key.cluster_id.0.clone());
                    Cell::el(color_coded_scope_chip(&display, &theme_cloned))
                }
                "namespace" => {
                    // T4-48: Color-coded Namespace chip
                    match rec.key.namespace.as_deref() {
                        Some(ns) if !ns.is_empty() => {
                            Cell::el(color_coded_scope_chip(ns, &theme_cloned))
                        }
                        _ => Cell::text("—").muted(),
                    }
                }
                "cj_schedule" => {
                    let sched = rec
                        .extra_columns
                        .get("Schedule")
                        .or_else(|| rec.extra_columns.get("schedule"))
                        .cloned()
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(sched).mono()
                }
                "cj_suspend" => {
                    let susp = rec
                        .extra_columns
                        .get("Suspend")
                        .or_else(|| rec.extra_columns.get("suspend"))
                        .cloned()
                        .unwrap_or_else(|| "False".to_owned());
                    if susp.eq_ignore_ascii_case("true") {
                        Cell::el(status_pill(
                            "Suspended",
                            theme_cloned.k8s.pending,
                            &theme_cloned,
                        ))
                    } else {
                        Cell::text(susp).muted()
                    }
                }
                "status" => {
                    let label = effective_status_label(rec);
                    let colors = theme_cloned.status_colors(&label, rec.health);
                    let pill = status_pill(&label, colors, &theme_cloned);
                    if rec.derived_pod_health.is_some() {
                        let uid_hover = rec.key.uid.0.clone();
                        Cell::el(pill.on_hover_change(
                            move |s: &mut S, hovered: bool, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetHoverWorkloadUid(
                                        hovered.then(|| uid_hover.clone()),
                                    ),
                                );
                            },
                        ))
                    } else if rec.key.kind.kind == "Node" {
                        let uid_hover = rec.key.uid.0.clone();
                        Cell::el(pill.on_hover_change(
                            move |s: &mut S, hovered: bool, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetHoverNodeUid(hovered.then(|| uid_hover.clone())),
                                );
                            },
                        ))
                    } else {
                        Cell::el(pill)
                    }
                }
                "ip" => {
                    // T4-15: Read capitalized "ClusterIP" first (with lowercase fallbacks)
                    let ip_val = rec
                        .pod_ip
                        .as_deref()
                        .or_else(|| rec.extra_columns.get("ClusterIP").map(String::as_str))
                        .or_else(|| rec.extra_columns.get("clusterIP").map(String::as_str))
                        .or_else(|| rec.extra_columns.get("ip").map(String::as_str))
                        .unwrap_or("—");
                    Cell::text(ip_val.to_owned()).mono()
                }
                "svc_endpoints" => {
                    let is_zero = rec.ready_ratio.is_some_and(|(r, _)| r == 0)
                        || rec
                            .extra_columns
                            .get("endpoints")
                            .is_some_and(|v| v.trim() == "0" || v.contains("0 ready"));
                    if is_zero {
                        Cell::el(status_pill(
                            "0 ready endpoints",
                            theme_cloned.k8s.failed,
                            &theme_cloned,
                        ))
                    } else if let Some((r, t)) = rec.ready_ratio {
                        Cell::el(status_pill(
                            &format!("{r}/{t} ready"),
                            theme_cloned.k8s.running,
                            &theme_cloned,
                        ))
                    } else if let Some(ep) = rec.extra_columns.get("endpoints") {
                        Cell::text(ep.clone()).mono()
                    } else {
                        Cell::text("unknown").muted()
                    }
                }
                "node_cpu_bar" => {
                    // T4-13: Render "N/A" when Node CPU metrics are absent instead of fake 0%
                    match rec.cpu_usage_m {
                        Some(used) => {
                            let alloc =
                                rec.cpu_limit_m.or(rec.cpu_request_m).unwrap_or(4000).max(1);
                            let pct = ((used as f32 / alloc as f32) * 100.0).clamp(0.0, 100.0);
                            Cell::el(render_allocatable_bar(
                                &format!("{} ({:.0}%)", format_millicores(lang, used), pct),
                                pct,
                                &theme_cloned,
                            ))
                        }
                        None => Cell::text("N/A").muted(),
                    }
                }
                "node_mem_bar" => {
                    // T4-13: Render "N/A" when Node Memory metrics are absent instead of fake 0%
                    match rec.mem_usage_bytes {
                        Some(used) => {
                            let alloc = rec
                                .mem_limit_bytes
                                .or(rec.mem_request_bytes)
                                .unwrap_or(8 * 1024 * 1024 * 1024)
                                .max(1);
                            let pct =
                                ((used as f64 / alloc as f64) * 100.0).clamp(0.0, 100.0) as f32;
                            Cell::el(render_allocatable_bar(
                                &format!("{} ({:.0}%)", format_bytes(lang, used), pct),
                                pct,
                                &theme_cloned,
                            ))
                        }
                        None => Cell::text("N/A").muted(),
                    }
                }
                "node_disk_bar" => {
                    let st =
                        node_kubelet_stats.get(&(rec.key.cluster_id.clone(), rec.key.name.clone()));
                    match resolve_node_disk_summary(rec.summary_json.as_ref(), st) {
                        Some(disk) => {
                            match (disk.used_bytes, disk.total_bytes, disk.used_percent) {
                                (Some(used), Some(total), Some(pct)) => {
                                    Cell::el(render_disk_usage_bar(
                                        &format!(
                                            "{}/{} ({:.0}%)",
                                            format_bytes(lang, used),
                                            format_bytes(lang, total),
                                            pct
                                        ),
                                        pct,
                                        &theme_cloned,
                                    ))
                                }
                                (_, Some(total), _) => {
                                    Cell::text(format!("N/A / {}", format_bytes(lang, total)))
                                        .mono()
                                        .muted()
                                }
                                _ => Cell::text("N/A").muted(),
                            }
                        }
                        None => Cell::text("N/A").muted(),
                    }
                }
                "jsonpath_val" => {
                    let matched = jp_result_rc
                        .as_ref()
                        .as_ref()
                        .and_then(|res| res.rows.iter().find(|r| r.key.uid == rec.key.uid))
                        .map(|r| r.values.join(", "))
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(matched).mono()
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
    layer.extend(cell_tooltip_layer.borrow_mut().drain(..));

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

/// Renders an inline Node allocatable bar colored amber at >=80% and red at >=95% (`F-04.4`).
fn render_allocatable_bar(label: &str, pct: f32, theme: &ClustivoTheme) -> El {
    render_inline_usage_bar(label, pct, 80.0, 95.0, theme)
}

/// Renders an inline Node disk bar colored amber at >=80% and red at >=90%.
fn render_disk_usage_bar(label: &str, pct: f32, theme: &ClustivoTheme) -> El {
    render_inline_usage_bar(label, pct, 80.0, 90.0, theme)
}

fn render_inline_usage_bar(
    label: &str,
    pct: f32,
    warn_pct: f32,
    crit_pct: f32,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let fill_col = if pct >= crit_pct {
        theme.k8s.failed.fg
    } else if pct >= warn_pct {
        theme.k8s.pending.fg
    } else {
        theme.k8s.running.fg
    };
    col()
        .w_full()
        .min_w(0.0)
        .gap(2.0)
        .child(
            text(label)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .w_full()
                .min_w(0.0),
        )
        .child(
            row()
                .w_full()
                .h(4.0)
                .radius(2.0)
                .fill(k.c.layer_03)
                .child(
                    el().grow((pct.clamp(0.0, 100.0) / 100.0).max(0.01))
                        .h_full()
                        .radius(2.0)
                        .fill(fill_col)
                        .a11y_hidden(),
                )
                .child(
                    el().grow((1.0 - (pct.clamp(0.0, 100.0) / 100.0)).max(0.0))
                        .h_full()
                        .a11y_hidden(),
                ),
        )
}

/// Renders an RBAC/Read-Only gated button wrapped in a [`Tooltip`] when disabled (`F-13.3`).
#[allow(clippy::too_many_arguments)]
fn gated_button<S: GuiHost>(
    key_id: &str,
    label: &str,
    variant: ButtonVariant,
    gate_reason: Option<&'static str>,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
    theme: &ClustivoTheme,
    layer: &mut Vec<El>,
) -> El {
    let k = &theme.kit;
    let btn = Button::new(label)
        .variant(variant)
        .control_size(ControlSize::Small)
        .disabled(gate_reason.is_some())
        .on_press_tx(on_press)
        .build(k)
        .key(key_id.to_owned());

    if let Some(reason) = gate_reason {
        Tooltip::new(format!("tt-{key_id}"))
            .trigger(btn)
            .text(k, reason)
            .build(k, layer)
    } else {
        btn
    }
}

/// Renders the Admission Webhooks & ValidatingAdmissionPolicy Audit Banner & Rows (`F-05.8`).
fn render_webhooks_audit_strip<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Option<El> {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let report = gui
        .active_cluster_state()
        .and_then(|c| c.webhook_report.as_ref());

    let has_risk = report.is_some_and(|r| r.critical_count > 0 || r.warning_count > 0);
    let viewing_webhook_kind = matches!(
        gui.active_kind.kind.as_str(),
        "MutatingWebhookConfiguration"
            | "ValidatingWebhookConfiguration"
            | "ValidatingAdmissionPolicy"
            | "MutatingAdmissionPolicy"
            | "MutatingAdmissionPolicyBinding"
    );
    if !gui.webhooks_panel_expanded && !has_risk && !viewing_webhook_kind {
        return None;
    }

    let (banner_bg, banner_border, pill_colors) = match report {
        Some(r) if r.critical_count > 0 => (
            theme.k8s.failed.bg,
            theme.k8s.failed.border,
            theme.k8s.failed,
        ),
        Some(r) if r.warning_count > 0 => (
            theme.k8s.pending.bg,
            theme.k8s.pending.border,
            theme.k8s.pending,
        ),
        _ => (k.c.layer_01, k.c.border_weak, theme.k8s.running),
    };

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(tr(lang, "webhooks.title"), pill_colors, theme));

    if let Some(r) = report {
        if r.critical_count > 0 {
            header = header.child(status_pill(
                &format!(
                    "{} critical ({})",
                    r.critical_count,
                    tr(lang, "webhooks.failure_policy_fail")
                ),
                theme.k8s.failed,
                theme,
            ));
        }
        if r.warning_count > 0 {
            header = header.child(status_pill(
                &format!("{} warnings", r.warning_count),
                theme.k8s.pending,
                theme,
            ));
        }
        header = header.child(chip_pill(&format!("{} audited", r.entries.len()), theme));
    }

    header = header
        .child(spacer())
        .child(
            Button::new(tr(lang, "webhooks.inspect"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectWebhooks);
                })
                .build(k)
                .key("webhooks-inspect-refresh-btn"),
        )
        .child(
            Button::new(if gui.webhooks_panel_expanded {
                "Collapse"
            } else {
                "Details"
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleWebhooksPanel);
            })
            .build(k),
        );

    let mut panel = col()
        .key("webhooks-audit-banner")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(7.0)
        .gap(6.0)
        .fill(banner_bg)
        .border(1.0, banner_border)
        .child(header);

    if gui.webhooks_panel_expanded
        && let Some(r) = report
    {
        for entry in &r.entries {
            let kind_short = match entry.kind {
                WebhookKind::MutatingWebhookConfiguration => "Mutating",
                WebhookKind::ValidatingWebhookConfiguration => "Validating",
                WebhookKind::ValidatingAdmissionPolicy => "AdmissionPolicy",
                WebhookKind::MutatingAdmissionPolicy => "MutatingPolicy",
                WebhookKind::MutatingAdmissionPolicyBinding => "MutatingBinding",
            };
            let risk_colors = match entry.risk {
                WebhookRiskLevel::Critical => theme.k8s.failed,
                WebhookRiskLevel::Warning => theme.k8s.pending,
                WebhookRiskLevel::Healthy => theme.k8s.running,
            };
            let ep_badge = if !entry.service_exists && entry.service_name.is_some() {
                tr(lang, "webhooks.missing_service").to_owned()
            } else if entry.ready_endpoints == 0 && entry.service_name.is_some() {
                tr(lang, "webhooks.zero_endpoints").to_owned()
            } else if entry.risk == WebhookRiskLevel::Healthy {
                format!(
                    "{} ({} ep)",
                    tr(lang, "webhooks.healthy"),
                    entry.ready_endpoints
                )
            } else {
                format!("{} ready ep", entry.ready_endpoints)
            };
            let mut row_el = row()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(5.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(k.c.layer_01)
                .border(1.0, risk_colors.border)
                .child(status_pill(kind_short, risk_colors, theme))
                .child(
                    text(format!("{} / {}", entry.config_name, entry.webhook_name))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("failurePolicy: {}", entry.failure_policy),
                    theme,
                ))
                .child(status_pill(&ep_badge, risk_colors, theme));

            if !entry.finding.is_empty() {
                row_el = row_el.child(
                    text(entry.finding.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            panel = panel.child(row_el);
        }
    }

    Some(panel)
}

/// Renders the auto-activated Ecosystem Operator Micro-Views Strip & Tailored Rows (`F-05.6`).
fn render_operators_microview_strip<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Option<El> {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let summaries = gui
        .active_cluster_state()
        .map(|c| c.operator_summaries.as_slice())
        .unwrap_or(&[]);

    if summaries.is_empty() {
        return None;
    }

    let mut strip = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "operators.title"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );

    for summary in summaries {
        let op = summary.operator;
        let active = gui.selected_operator_kind == Some(op);
        let label = format!(
            "{} ({}/{})",
            summary.display_name, summary.healthy_count, summary.total_resources
        );
        strip = strip.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else if summary.unhealthy_count > 0 {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectOperatorMicroView(Some(op)));
                })
                .build(k)
                .key(format!("operator-pill-{op:?}")),
        );
    }

    strip = strip.child(spacer()).child(
        Button::new(tr(lang, "operators.inspect"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectOperators);
            })
            .build(k)
            .key("operators-rescan-btn"),
    );

    let mut wrapper = col()
        .key("operators-microview-strip")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(6.0)
        .gap(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_muted)
        .child(strip);

    if let Some(sel_op) = gui.selected_operator_kind
        && let Some(summary) = summaries.iter().find(|s| s.operator == sel_op)
    {
        let mut detail_col = col()
            .key(format!("operator-microview-detail-{sel_op:?}"))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(6.0)
            .radius(6.0)
            .fill(k.c.layer_01)
            .border(1.0, k.c.border_weak)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(format!("{} — {}", summary.display_name, summary.summary))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .wrap()
                            .grow(1.0)
                            .min_w(140.0),
                    )
                    .child(chip_pill(
                        &format!("{} CRDs", summary.detected_crds.len()),
                        theme,
                    )),
            );

        for op_row in summary.rows.iter().take(8) {
            let nav_key = op_row.key.clone();
            let colors = theme.status_colors(&op_row.status, op_row.health);
            let mut r_el = row()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(5.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(5.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_muted)
                .child(status_pill(&op_row.status, colors, theme))
                .child(
                    text(format!(
                        "{}: {}",
                        op_row.key.kind.kind,
                        op_row.key.display_qualified()
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                );
            for (col_lbl, col_val) in op_row.details.iter().take(4) {
                r_el = r_el.child(chip_pill(&format!("{col_lbl}: {col_val}"), theme));
            }
            r_el = r_el.child(spacer()).child(
                Button::new(tr(lang, "table.inspect"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: nav_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k),
            );
            for act in &op_row.quick_actions {
                let act_key = op_row.key.clone();
                let act_slug = act.clone();
                let disabled = gui
                    .action_gate_reason(
                        Some(&op_row.key.cluster_id),
                        RbacPerm::MutateWorkloads,
                        true,
                    )
                    .is_some();
                r_el = r_el.child(
                    Button::new(act.clone())
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(disabled)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RunOperatorQuickAction {
                                    key: act_key.clone(),
                                    action: act_slug.clone(),
                                },
                            );
                        })
                        .build(k),
                );
            }
            detail_col = detail_col.child(r_el);
        }
        wrapper = wrapper.child(detail_col);
    }

    Some(wrapper)
}

/// Deterministic color-coded Cluster or Namespace scope chip (`T4-48`).
fn color_coded_scope_chip(label: &str, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let hash = label.bytes().fold(0u32, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(u32::from(b))
    });
    let accent = if theme.pod_colors.is_empty() {
        k.c.text_accent
    } else {
        theme.pod_colors[(hash as usize) % theme.pod_colors.len()]
    };
    row()
        .shrink_by(0.0)
        .center_y()
        .gap(5.0)
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(k.c.layer_02)
        .border(1.0, accent)
        .child(el().size(6.0, 6.0).radius(3.0).fill(accent).a11y_hidden())
        .child(
            text(label)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

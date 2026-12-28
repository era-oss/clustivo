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
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

type OwnerIndexMap = BTreeMap<(String, String), (ObjectKey, String)>;
type NodeKubeletStatsMap = HashMap<(ClusterId, String), KubeletNodeStats>;
type SelectedUidsMap = BTreeMap<String, BTreeSet<String>>;
type SelectedUidsCacheEntry = ((usize, u64), Rc<SelectedUidsMap>);

thread_local! {
    static OWNER_INDEX_CACHE: RefCell<Option<(u64, Rc<OwnerIndexMap>)>> =
        const { RefCell::new(None) };
    static NODE_KUBELET_STATS_CACHE: RefCell<Option<(u64, Rc<NodeKubeletStatsMap>)>> =
        const { RefCell::new(None) };
    static SELECTED_UIDS_CACHE: RefCell<Option<SelectedUidsCacheEntry>> =
        const { RefCell::new(None) };
    static TOOLS_MENU_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

use clustivo_i18n::{MsgKey, format_bytes, format_millicores, tr, tr_key, tr_key_fmt};
use clustivo_types::{
    ClusterConnectionState, ClusterId, HealthLevel, KubectlCommandKind, KubectlCommandSpec,
    KubeletNodeStats, NamespaceScope, ObjectKey, ResourceRecord, WebhookKind, WebhookRiskLevel,
    resolve_node_disk_summary,
};
use rune::{Align, Cursor, El, Icon, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, ScrollBar, SortDir, StateColors, Table, TableColumn,
    TableStyle, TextInput, Tooltip,
};

use crate::components::modal::ModalFrame;
use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{
    StatusGlyph, classify_status_glyph, rbac_not_visible_badge, status_pill as dual_status_pill,
};
use crate::components::workbench::{ActionOverflowMenu, OverflowMenuItem, empty_state_with_action};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_SEARCH;
use crate::state::{
    BulkTableActionKind, ConfirmActionKind, GuiAction, InspectorTab, RbacPerm, TableSortDir,
    effective_status_label, tokenize_filter_chips,
};
use crate::theme::{ClustivoTheme, chrome, radius, spacing};
use crate::views::{ViewRenderCtx, chip_pill, format_record_age};

static ICON_CHECKBOX_UNCHECKED: Icon = Icon {
    name: "clustivo-checkbox-unchecked",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.2" width="11.6" height="11.6" rx="2.4" stroke="currentColor" stroke-width="1.4" fill="none"/>"#,
};
static ICON_CHECKBOX_CHECKED: Icon = Icon {
    name: "clustivo-checkbox-checked",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.2" width="11.6" height="11.6" rx="2.4" stroke="currentColor" stroke-width="1.5" fill="none"/><path d="M4.8 8.2L7 10.4L11.2 5.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_CHECKBOX_INDETERMINATE: Icon = Icon {
    name: "clustivo-checkbox-indeterminate",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.2" width="11.6" height="11.6" rx="2.4" stroke="currentColor" stroke-width="1.5" fill="none"/><path d="M4.8 8H11.2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" fill="none"/>"#,
};

/// Dual-coded status pill pairing an explicit SVG glyph with text and semantic tint.
fn dual_pill(label: &str, glyph: StatusGlyph, colors: StateColors, theme: &ClustivoTheme) -> El {
    dual_status_pill(label, glyph, colors, theme)
}

/// Dual-coded status pill automatically classified from a Kubernetes phase string & health level.
fn record_status_pill(label: &str, health: HealthLevel, theme: &ClustivoTheme) -> El {
    dual_status_pill(
        label,
        classify_status_glyph(label, health),
        theme.status_colors(label, health),
        theme,
    )
}

/// Renders a crisp pure-stroke SVG checkbox icon (zero Unicode/emoji tofu).
fn checkbox_svg(checked: bool, indeterminate: bool, color: rune::Color) -> El {
    let glyph = if checked {
        &ICON_CHECKBOX_CHECKED
    } else if indeterminate {
        &ICON_CHECKBOX_INDETERMINATE
    } else {
        &ICON_CHECKBOX_UNCHECKED
    };
    icon(glyph, 14.0).color(color).a11y_hidden()
}

pub(crate) const TABLE_VIEWPORT_KEY: &str = "resources-table/viewport-scroll-area/viewport";
const MAX_CONTAINER_DOTS: usize = 8;

/// Renders the virtualized Kubernetes resource table and all Round 1 interactive toolbars.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let now_ms = ctx.now_ms;

    let (rows, table_meta) = gui.filtered_resources_with_meta(now_ms);
    let total_rows = rows.len();
    let multi_cluster = gui.active_table_clusters().len() > 1;
    let sweep_mode = gui.sweep_all.active;
    let namespaced = sweep_mode || gui.active_kind.namespaced;
    let kind_name = gui.active_kind.kind.clone();
    let custom_label_cols = gui.custom_label_columns_for_active_kind();

    // Dynamic CRD `additionalPrinterColumns` (`F-05.5`) — memoized alongside `filtered_resources`.
    let dynamic_extra_cols = &table_meta.dynamic_extra_cols;

    // Compact 1-row filter bar: Search + Suggest + Active NS/Error facets + Counter + Kind mode + Stick Top + Tools ▾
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
        .min_w(105.0);

    let suggest_btn = Button::new(tr(lang, "table.suggest"))
        .variant(if gui.filter_suggest_open {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleFilterSuggest);
        })
        .build(k)
        .key("table-filter-suggest-btn");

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
            tr_key(lang, MsgKey::TableLiveNewestOn)
        } else {
            tr_key(lang, MsgKey::TableLiveNewest)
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
        .on_press(move |s: &mut S, tx: &mut Tx| {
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
        .px(spacing::MD)
        .py(spacing::SM)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(filter_input)
        .child(suggest_btn);

    if !gui.filter_query.is_empty() {
        filter_bar = filter_bar.child(
            Button::new(tr(lang, "table.clear"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearFilter);
                })
                .build(k)
                .key("table-clear-filter-btn"),
        );
    }

    // Single-source-of-truth chrome: show active namespace scope as compact removable facet chips
    // (global NS picker lives in the top Toolbar).
    if gui.active_kind.namespaced && !sweep_mode {
        match &gui.namespace_scope {
            NamespaceScope::All => {}
            NamespaceScope::Named(ns) => {
                let ns_rm = ns.clone();
                filter_bar = filter_bar.child(removable_ns_scope_chip(
                    &format!("table-ns-chip-{ns}"),
                    ns,
                    theme,
                    move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleNamespaceInMultiScope(ns_rm.clone()));
                    },
                ));
            }
            NamespaceScope::Multiple(list) => {
                const MAX_INLINE_NS_CHIPS: usize = 2;
                let mut ns_bar = row()
                    .min_w(0.0)
                    .gap(spacing::SM)
                    .flex_wrap()
                    .shrink()
                    .center_y();
                for ns in list.iter().take(MAX_INLINE_NS_CHIPS) {
                    let ns_rm = ns.clone();
                    ns_bar = ns_bar.child(removable_ns_scope_chip(
                        &format!("table-ns-chip-{ns}"),
                        ns,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleNamespaceInMultiScope(ns_rm.clone()));
                        },
                    ));
                }
                if list.len() > MAX_INLINE_NS_CHIPS {
                    let extra = list.len() - MAX_INLINE_NS_CHIPS;
                    ns_bar = ns_bar.child(chip_pill(&format!("+{extra}"), theme));
                }
                ns_bar = ns_bar.child(
                    Button::new(tr(lang, "shell.ns_clear_filter"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectNamespace(NamespaceScope::All));
                        })
                        .build(k)
                        .key("table-ns-clear-btn"),
                );
                filter_bar = filter_bar.child(ns_bar);
            }
        }
    }

    if gui.error_zoom {
        filter_bar = filter_bar.child(
            Button::new(format!("{} ×", tr(lang, "shell.error_zoom")))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleErrorZoom);
                })
                .build(k)
                .key("table-error-zoom-active-chip"),
        );
    }

    filter_bar = filter_bar.child(chip_pill(
        &format!(
            "{total_rows} {}",
            if sweep_mode {
                "resources"
            } else {
                gui.active_kind.plural.as_str()
            }
        ),
        theme,
    ));

    let events_stream_btn = (gui.active_kind.kind == "Event" && !sweep_mode).then(|| {
        let paused = gui.events_stream_paused;
        Button::new(if paused {
            tr_key(lang, MsgKey::TableResumeStream)
        } else {
            tr_key(lang, MsgKey::TablePauseStream)
        })
        .variant(if paused {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Submit
        })
        .control_size(ControlSize::Small)
        .help(if paused {
            "Event stream paused — click to resume live updates and catch up"
        } else {
            "Streaming live Kubernetes Events — click to pause updates"
        })
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleEventsStreamPaused);
        })
        .build(k)
        .key("table-events-stream-toggle-btn")
    });

    if let Some(btn) = events_stream_btn {
        filter_bar = filter_bar.child(btn);
    }

    if let Some(btn) = live_newest_btn {
        filter_bar = filter_bar.child(btn);
    }

    let pinned_top = gui.table_pinned_top;
    let stick_top_btn = Button::new(if pinned_top {
        tr_key(lang, MsgKey::TableStickTop)
    } else {
        tr_key(lang, MsgKey::TableJumpTop)
    })
    .variant(if pinned_top {
        ButtonVariant::Ghost
    } else {
        ButtonVariant::Outline
    })
    .control_size(ControlSize::Small)
    .help(if pinned_top {
        "Sticky-top active: live updates keep top row in view (scroll down to pause)"
    } else {
        "Sticky-top paused after scrolling down — click to jump back to top & resume"
    })
    .on_press(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::JumpTableToTop);
        tx.scroll_to_y(TABLE_VIEWPORT_KEY, 0.0);
    })
    .build(k)
    .key("table-stick-top-btn");
    filter_bar = filter_bar.child(stick_top_btn);

    // Secondary tools/export/audit/column actions folded into `Tools ▾` overflow menu
    let tools_menu_open = TOOLS_MENU_OPEN.with(std::cell::Cell::get);
    let export_ns = gui.selected_single_namespace();
    let sel_key_for_ai = gui.selected_key.clone();
    let has_persisted_widths = !gui.persisted_column_widths.is_empty();

    let mut tools_menu = ActionOverflowMenu::new(
        "table-tools-menu",
        tr_key(lang, MsgKey::TableToolsA11y),
        tools_menu_open,
        theme,
    )
    .trigger_text(tr_key(lang, MsgKey::TableTools))
    .item(OverflowMenuItem {
        key: "table-tool-error-zoom".to_owned(),
        label: tr(lang, "shell.error_zoom").to_owned(),
        checked: Some(gui.error_zoom),
        danger: false,
        disabled: false,
        on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
            TOOLS_MENU_OPEN.with(|c| c.set(false));
            dispatch(s, tx, GuiAction::ToggleErrorZoom);
            s.gui_mut().bump_revision();
        }),
    })
    .item(OverflowMenuItem {
        key: "table-tool-sweep-all".to_owned(),
        label: format!("{} (:all)", tr(lang, "action.sweep_all")),
        checked: Some(sweep_mode),
        danger: false,
        disabled: false,
        on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
            TOOLS_MENU_OPEN.with(|c| c.set(false));
            dispatch(s, tx, GuiAction::ToggleSweepAllMode);
            s.gui_mut().bump_revision();
        }),
    })
    .item(OverflowMenuItem {
        key: "table-tool-jsonpath".to_owned(),
        label: tr(lang, "action.jsonpath_query").to_owned(),
        checked: Some(gui.jsonpath_bar.open),
        danger: false,
        disabled: false,
        on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
            TOOLS_MENU_OPEN.with(|c| c.set(false));
            dispatch(s, tx, GuiAction::ToggleJsonPathBar);
            s.gui_mut().bump_revision();
        }),
    })
    .item(OverflowMenuItem {
        key: "table-tool-webhooks".to_owned(),
        label: tr(lang, "nav.webhooks").to_owned(),
        checked: Some(gui.webhooks_panel_expanded),
        danger: false,
        disabled: false,
        on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
            TOOLS_MENU_OPEN.with(|c| c.set(false));
            dispatch(s, tx, GuiAction::ToggleWebhooksPanel);
            s.gui_mut().bump_revision();
        }),
    })
    .item(OverflowMenuItem {
        key: "table-tool-operators".to_owned(),
        label: tr(lang, "nav.operators").to_owned(),
        checked: Some(gui.operators_panel_expanded || gui.selected_operator_kind.is_some()),
        danger: false,
        disabled: false,
        on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
            TOOLS_MENU_OPEN.with(|c| c.set(false));
            dispatch(s, tx, GuiAction::ToggleOperatorsPanel);
            s.gui_mut().bump_revision();
        }),
    });

    if let Some(sel_key) = sel_key_for_ai {
        let sel_key_kubectl = sel_key.clone();
        tools_menu = tools_menu
            .item(OverflowMenuItem {
                key: "table-tool-copy-kubectl".to_owned(),
                label: tr_key(lang, MsgKey::KubectlCopyAs).to_owned(),
                checked: None,
                danger: false,
                disabled: false,
                on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
                    TOOLS_MENU_OPEN.with(|c| c.set(false));
                    let spec = KubectlCommandSpec {
                        kind: KubectlCommandKind::Get,
                        resource_kind: Some(sel_key_kubectl.kind.kind.to_ascii_lowercase()),
                        resource_name: Some(sel_key_kubectl.name.clone()),
                        namespace: if sel_key_kubectl.kind.namespaced {
                            sel_key_kubectl.namespace.clone()
                        } else {
                            None
                        },
                        ..KubectlCommandSpec::default()
                    };
                    dispatch(s, tx, GuiAction::CopyAsKubectl(spec));
                    s.gui_mut().bump_revision();
                }),
            })
            .item(OverflowMenuItem {
                key: "table-tool-ask-ai".to_owned(),
                label: tr(lang, "ai.diagnose_selected").to_owned(),
                checked: None,
                danger: false,
                disabled: false,
                on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
                    TOOLS_MENU_OPEN.with(|c| c.set(false));
                    dispatch(
                        s,
                        tx,
                        GuiAction::AskAiAboutTarget {
                            key: sel_key.clone(),
                            prompt_prefix: "Diagnose and summarize".to_owned(),
                        },
                    );
                    s.gui_mut().bump_revision();
                }),
            });
    }

    tools_menu = tools_menu
        .item(OverflowMenuItem {
            key: "table-tool-wide-mode".to_owned(),
            label: tr(lang, "views.wide_mode").to_owned(),
            checked: Some(gui.table_wide_mode),
            danger: false,
            disabled: false,
            on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
                TOOLS_MENU_OPEN.with(|c| c.set(false));
                dispatch(s, tx, GuiAction::ToggleTableWideMode);
                s.gui_mut().bump_revision();
            }),
        })
        .item(OverflowMenuItem {
            key: "table-tool-autofit".to_owned(),
            label: tr(lang, "table.auto_fit").to_owned(),
            checked: None,
            danger: false,
            disabled: false,
            on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
                TOOLS_MENU_OPEN.with(|c| c.set(false));
                dispatch(s, tx, GuiAction::AutoFitTableColumns);
                s.gui_mut().bump_revision();
            }),
        });

    if has_persisted_widths {
        tools_menu = tools_menu.item(OverflowMenuItem {
            key: "table-tool-reset-cols".to_owned(),
            label: tr(lang, "table.reset_cols").to_owned(),
            checked: None,
            danger: false,
            disabled: false,
            on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
                TOOLS_MENU_OPEN.with(|c| c.set(false));
                dispatch(s, tx, GuiAction::ResetTableColumnWidths);
                s.gui_mut().bump_revision();
            }),
        });
    }

    let tools_trigger = tools_menu
        .item(OverflowMenuItem {
            key: "table-tool-export-gitops".to_owned(),
            label: tr(lang, "slice.export_action").to_owned(),
            checked: None,
            danger: false,
            disabled: false,
            on_select: Box::new(move |s: &mut S, tx: &mut Tx| {
                TOOLS_MENU_OPEN.with(|c| c.set(false));
                dispatch(
                    s,
                    tx,
                    GuiAction::ExportSlicedGitOpsDirectory {
                        namespace: export_ns.clone(),
                        output_dir: "clustivo-gitops-export".to_owned(),
                    },
                );
                s.gui_mut().bump_revision();
            }),
        })
        .build(
            layer,
            move |s: &mut S, _tx: &mut Tx| {
                TOOLS_MENU_OPEN.with(|c| c.set(!c.get()));
                s.gui_mut().bump_revision();
            },
            move |s: &mut S, _tx: &mut Tx| {
                TOOLS_MENU_OPEN.with(|c| c.set(false));
                s.gui_mut().bump_revision();
            },
        );
    filter_bar = filter_bar.child(tools_trigger);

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
                .child(dual_pill(
                    "GitOps Export",
                    StatusGlyph::CircleFilled,
                    k.c.info,
                    theme,
                ))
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
    if !filter_chips.is_empty()
        || !custom_label_cols.is_empty()
        || gui.filter_suggest_open
        || has_custom_view_cols
    {
        let mut chip_strip = row()
            .key("table-filter-chips-bar")
            .w_full()
            .min_w(0.0)
            .px(spacing::LG)
            .py(spacing::SM + 1.0)
            .gap(spacing::SM + 2.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_muted);

        if has_custom_view_cols {
            chip_strip = chip_strip.child(chip_pill("Custom Views", theme));
        }

        for (idx, chip) in filter_chips.iter().enumerate() {
            chip_strip = chip_strip.child(
                Button::new(format!("{chip} ×"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .child(dual_pill(
                ":all Sweep",
                StatusGlyph::CirclePartial,
                k.c.info,
                theme,
            ));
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ExportJsonPath { csv: true });
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "table.export_json"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(gui.jsonpath_bar.result.is_none())
                            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    text(tr_key_fmt(
                        lang,
                        MsgKey::TableFilterDslError,
                        &[("err", err)],
                    ))
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                ),
        );
    }

    // Selected-row quick action strip gated by BOTH Read-Only AND RBAC (`F-13.3`),
    // and scoped to match the active table kind so stale selections never confuse users!
    if let Some(sel_key) = gui
        .selected_key
        .clone()
        .filter(|sk| sweep_mode || sk.kind.kind == gui.active_kind.kind)
    {
        let exec_gate = gui.action_gate_reason(Some(&sel_key.cluster_id), RbacPerm::ExecPods, true);
        let pf_gate =
            gui.action_gate_reason(Some(&sel_key.cluster_id), RbacPerm::PortForward, false);
        let del_gate =
            gui.action_gate_reason(Some(&sel_key.cluster_id), RbacPerm::MutateWorkloads, true);

        let k_inspect = sel_key.clone();
        let k_yaml = sel_key.clone();
        let k_logs = sel_key.clone();
        let k_kubectl = sel_key.clone();
        let k_exec = sel_key.clone();
        let k_pf = sel_key.clone();
        let k_del = sel_key.clone();
        let imp_active = gui.active_impersonation().is_some();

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
            .px(8.0)
            .py(4.0)
            .gap(4.0)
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
            .child(
                Button::new(tr_key(lang, MsgKey::KubectlCopyAs))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .help(if imp_active {
                        tr_key(lang, MsgKey::KubectlImpersonationActive)
                    } else {
                        tr_key(lang, MsgKey::KubectlCopyAs)
                    })
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let spec = KubectlCommandSpec {
                            kind: KubectlCommandKind::Get,
                            resource_kind: Some(k_kubectl.kind.kind.to_ascii_lowercase()),
                            resource_name: Some(k_kubectl.name.clone()),
                            namespace: if k_kubectl.kind.namespaced {
                                k_kubectl.namespace.clone()
                            } else {
                                None
                            },
                            ..KubectlCommandSpec::default()
                        };
                        dispatch(s, tx, GuiAction::CopyAsKubectl(spec));
                    })
                    .build(k)
                    .key("row-action-copy-kubectl"),
            )
            .child(del_btn);
        container = container.child(action_strip);
    }

    if total_rows == 0 {
        let is_connecting = gui.active_cluster_state().is_some_and(|c| {
            matches!(c.entry.connection_state, ClusterConnectionState::Connecting)
        });
        let is_filtered = !gui.filter_query.is_empty()
            || gui.error_zoom
            || gui.namespace_scope != NamespaceScope::All;

        if is_connecting && !is_filtered {
            return container.child(
                col()
                    .key("table-loading-skeleton")
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .padding(spacing::LG)
                    .child(skeleton_table_rows(
                        8,
                        ctx.reduced_motion,
                        theme,
                        &format!("Loading {}…", gui.active_kind.plural),
                    )),
            );
        }

        if is_filtered {
            let has_query = !gui.filter_query.is_empty();
            let has_error_zoom = gui.error_zoom;
            return container.child(empty_state_with_action(
                Some(&ICON_SEARCH),
                &tr_key_fmt(
                    lang,
                    MsgKey::TableEmptyKindTitle,
                    &[("kind", &gui.active_kind.plural)],
                ),
                tr_key(lang, MsgKey::TableEmptyFilteredHint),
                Some(tr(lang, "table.clear")),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    if has_query {
                        dispatch(s, tx, GuiAction::ClearFilter);
                    }
                    if has_error_zoom {
                        dispatch(s, tx, GuiAction::ToggleErrorZoom);
                    }
                    if !has_query && !has_error_zoom {
                        dispatch(s, tx, GuiAction::SelectNamespace(NamespaceScope::All));
                    }
                }),
            ));
        }

        return container.child(empty_state_with_action(
            Some(&ICON_SEARCH),
            &tr_key_fmt(
                lang,
                MsgKey::TableEmptyKindTitle,
                &[("kind", &gui.active_kind.plural)],
            ),
            tr_key(lang, MsgKey::TableEmptyKindDetail),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveView);
            }),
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
                text(tr_key_fmt(
                    lang,
                    MsgKey::TableHoverChildPods,
                    &[("name", &found.record.key.name)],
                ))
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
            pills = pills.child(record_status_pill(
                &format!("{} ({})", item.state, item.count),
                item.health,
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
                    .child(record_status_pill(&rec.status_phase, rec.health, theme)),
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
                pills = pills.child(dual_pill(
                    &format!("{flag} = True"),
                    StatusGlyph::Diamond,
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

    let rows_for_len = Arc::clone(&rows);
    let rows_for_id = Arc::clone(&rows);
    let rows_for_cell = Arc::clone(&rows);
    let rows_for_select = Arc::clone(&rows);
    let rows_for_open = Arc::clone(&rows);
    let theme_cloned = theme.clone();
    let jp_open = gui.jsonpath_bar.open && gui.jsonpath_bar.result.is_some();
    let jp_values_by_uid: Rc<BTreeMap<String, HashMap<String, String>>> = Rc::new(if jp_open {
        let mut by_cluster: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
        if let Some(res) = gui.jsonpath_bar.result.as_ref() {
            for r in &res.rows {
                by_cluster
                    .entry(r.key.cluster_id.0.clone())
                    .or_default()
                    .insert(r.key.uid.0.clone(), r.values.join(", "));
            }
        }
        by_cluster
    } else {
        BTreeMap::new()
    });
    let cluster_display_names: Rc<std::collections::HashMap<String, String>> = Rc::new(
        gui.cluster_order
            .iter()
            .map(|cid| (cid.0.clone(), gui.cluster_display_name(cid)))
            .collect(),
    );
    let active_ns_scope_for_cell = gui.namespace_scope.clone();
    let node_kubelet_stats: Rc<NodeKubeletStatsMap> = if kind_name == "Node" {
        cached_node_kubelet_stats(gui)
    } else {
        Rc::new(HashMap::new())
    };
    let cell_tooltip_layer: Rc<std::cell::RefCell<Vec<El>>> =
        Rc::new(std::cell::RefCell::new(Vec::new()));
    let cell_tooltip_layer_for_cell = Rc::clone(&cell_tooltip_layer);
    let owner_index: Rc<OwnerIndexMap> = if !sweep_mode && kind_name == "Pod" {
        cached_owner_index(gui)
    } else {
        Rc::new(BTreeMap::new())
    };
    let selected_uids: Rc<SelectedUidsMap> = cached_selected_uids(&gui.table_selected_keys);
    let visible_selected_count = rows
        .iter()
        .filter(|r| {
            selected_uids
                .get(r.record.key.cluster_id.0.as_str())
                .is_some_and(|set| set.contains(r.record.key.uid.0.as_str()))
        })
        .count();
    let all_visible_selected = !rows.is_empty() && visible_selected_count == rows.len();
    let some_visible_selected = visible_selected_count > 0 && !all_visible_selected;
    let total_selected_count = gui.table_selected_keys.len();

    // Generic contextual bulk action bar across ALL resource kinds when rows are selected
    if total_selected_count > 0 {
        let delete_gate = gui.bulk_action_gate_reason(BulkTableActionKind::Delete);
        let can_restart_all = gui.bulk_selection_all_restartable();
        let restart_gate = can_restart_all
            .then(|| gui.bulk_action_gate_reason(BulkTableActionKind::Restart))
            .flatten();

        let mut bulk_bar = row()
            .key("table-bulk-action-bar")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(6.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.bg_accent.alpha(0.10))
            .border(1.0, k.c.border_focus.alpha(0.45))
            .child(dual_pill(
                &format!("{total_selected_count} selected"),
                StatusGlyph::CirclePartial,
                theme.k8s.creating,
                theme,
            ))
            .child(
                Button::new(if all_visible_selected {
                    tr_key(lang, MsgKey::TableUnselectAll)
                } else {
                    tr_key(lang, MsgKey::TableSelectAll)
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleTableSelectAllVisible);
                })
                .build(k)
                .key("table-bulk-select-all-btn"),
            )
            .child(
                Button::new(tr(lang, "table.clear"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ClearTableSelection);
                    })
                    .build(k)
                    .key("table-bulk-clear-btn"),
            )
            .child(spacer());

        if can_restart_all {
            let mut restart_btn = Button::new(format!("Restart Selected ({total_selected_count})"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(restart_gate.is_some())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestBulkTableAction(BulkTableActionKind::Restart),
                    );
                })
                .build(k)
                .key("table-bulk-restart-btn");
            if let Some(reason) = restart_gate {
                restart_btn = restart_btn.help(reason);
            }
            bulk_bar = bulk_bar.child(restart_btn);
        }

        let mut delete_btn = Button::new(format!("Delete Selected ({total_selected_count})"))
            .variant(ButtonVariant::Danger)
            .control_size(ControlSize::Small)
            .disabled(delete_gate.is_some())
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RequestBulkTableAction(BulkTableActionKind::Delete),
                );
            })
            .build(k)
            .key("table-bulk-delete-btn");
        if let Some(reason) = delete_gate {
            delete_btn = delete_btn.help(reason);
        }
        bulk_bar = bulk_bar.child(delete_btn);
        if let Some(reason) = delete_gate {
            bulk_bar = bulk_bar.child(chip_pill(reason, theme));
        }

        container = container.child(bulk_bar);
    }

    let has_ephemeral = table_meta.has_ephemeral;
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
    );
    let columns = resource_table_columns(
        lang,
        &kind_name,
        sweep_mode,
        multi_cluster,
        namespaced,
        has_ephemeral,
        dynamic_extra_cols,
        &custom_label_cols,
        jp_open,
    );
    for col_spec in columns {
        table = table.column(col_spec);
    }
    let base_row_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE
    } else {
        chrome::TABLE_ROW_H
    };
    let base_header_h = if theme.dense {
        chrome::TABLE_HEADER_H_DENSE
    } else {
        chrome::TABLE_HEADER_H
    };
    table = table
        .style(TableStyle {
            row_height: theme.row_height.max(base_row_h * 0.9),
            header_height: theme.header_height.max(base_header_h * 0.9),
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
        .header_cell(move |_s: &S, col_id: &str, hk: &rune_kit::Kit| {
            if col_id != "select" {
                return None;
            }
            let color = if all_visible_selected || some_visible_selected {
                hk.c.text_accent
            } else {
                hk.c.text_muted
            };
            Some(
                row()
                    .key("table-select-all-checkbox")
                    .role("checkbox")
                    .label(if all_visible_selected {
                        tr_key(lang, MsgKey::TableUnselectAllVisible)
                    } else {
                        tr_key(lang, MsgKey::TableSelectAllVisible)
                    })
                    .size(24.0, 22.0)
                    .center()
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleTableSelectAllVisible);
                    })
                    .child(checkbox_svg(
                        all_visible_selected,
                        some_visible_selected,
                        color,
                    )),
            )
        })
        .cell(move |_s: &S, idx: usize, col_id: &str| {
            let Some(row_data) = rows_for_cell.get(idx) else {
                return Cell::text("");
            };
            let rec = &row_data.record;
            if col_id == "select" {
                let checked = selected_uids
                    .get(rec.key.cluster_id.0.as_str())
                    .is_some_and(|set| set.contains(rec.key.uid.0.as_str()));
                let key_for_cb = rec.key.clone();
                let color = if checked {
                    theme_cloned.kit.c.text_accent
                } else {
                    theme_cloned.kit.c.text_muted
                };
                return Cell::el(
                    row()
                        .key(format!("table-row-cb-{}", rec.key.uid.0))
                        .role("checkbox")
                        .label(format!(
                            "{} {}",
                            if checked { "Deselect" } else { "Select" },
                            rec.key.name
                        ))
                        .size(24.0, 22.0)
                        .center()
                        .cursor(Cursor::Pointer)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let mods = tx.mods();
                            dispatch(
                                s,
                                tx,
                                GuiAction::ToggleTableRowSelection {
                                    key: key_for_cb.clone(),
                                    shift: mods.shift,
                                    multi: mods.ctrl || mods.cmd,
                                },
                            );
                        })
                        .child(checkbox_svg(checked, false, color)),
                );
            }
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
                    if rec.key.kind.kind == "Namespace" && row_data.hidden_matches.is_empty() {
                        let ns_target = rec.key.name.clone();
                        let pods_label = tr(lang, "shell.ns_open_pods");
                        Cell::el(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .center_y()
                                .child(
                                    text(rec.key.name.clone())
                                        .font(theme_cloned.ty_mono_num)
                                        .color(theme_cloned.kit.c.text_base)
                                        .truncate()
                                        .grow(1.0)
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(
                                    Button::new(pods_label)
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Small)
                                        .help(format!(
                                            "Load only Pods from namespace `{}` via API",
                                            rec.key.name
                                        ))
                                        .on_press(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::SelectNamespace(
                                                    clustivo_types::NamespaceScope::Named(
                                                        ns_target.clone(),
                                                    ),
                                                ),
                                            );
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::SelectResourceKind(
                                                    clustivo_types::ResourceKindRef::pod(),
                                                ),
                                            );
                                        })
                                        .build(&theme_cloned.kit)
                                        .key(format!(
                                            "table-ns-open-pods-{}-{}",
                                            rec.key.cluster_id.0, rec.key.name
                                        ))
                                        .shrink_by(0.0),
                                ),
                        )
                    } else if row_data.hidden_matches.is_empty() {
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
                    // T4-48: Clickable color-coded Namespace chip — click filters API to this NS;
                    // Cmd/Ctrl/Shift+click toggles in multi-namespace API watch scope.
                    match rec.key.namespace.as_deref() {
                        Some(ns) if !ns.is_empty() => {
                            let ns_click = ns.to_owned();
                            let is_active_ns = match &active_ns_scope_for_cell {
                                clustivo_types::NamespaceScope::Named(n) => n == ns,
                                clustivo_types::NamespaceScope::Multiple(v) => {
                                    v.iter().any(|x| x == ns)
                                }
                                clustivo_types::NamespaceScope::All => false,
                            };
                            let ns_key_id = if !rec.key.uid.0.is_empty() {
                                format!("table-cell-ns-{}", rec.key.uid.0)
                            } else {
                                format!(
                                    "table-cell-ns-{}/{ns}/{}",
                                    rec.key.cluster_id.0, rec.key.name
                                )
                            };
                            let mut chip = color_coded_scope_chip(ns, &theme_cloned)
                                .key(ns_key_id)
                                .role("button")
                                .label(format!("Filter namespace {ns}"))
                                .help(
                                    "Click: load only this namespace via API · Cmd/Ctrl+Click: multi-select namespaces · Click active single namespace to show all",
                                )
                                .cursor(Cursor::Pointer)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    let mods = tx.mods();
                                    if mods.cmd || mods.ctrl || mods.shift {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ToggleNamespaceInMultiScope(
                                                ns_click.clone(),
                                            ),
                                        );
                                    } else if s.gui().namespace_scope
                                        == clustivo_types::NamespaceScope::Named(ns_click.clone())
                                    {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::SelectNamespace(
                                                clustivo_types::NamespaceScope::All,
                                            ),
                                        );
                                    } else {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::SelectNamespace(
                                                clustivo_types::NamespaceScope::Named(
                                                    ns_click.clone(),
                                                ),
                                            ),
                                        );
                                    }
                                });
                            if is_active_ns {
                                chip = chip.fill(theme_cloned.kit.c.pressed);
                            }
                            Cell::el(theme_cloned.kit.interactive(chip))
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
                        Cell::el(dual_pill(
                            "Suspended",
                            StatusGlyph::Triangle,
                            theme_cloned.k8s.pending,
                            &theme_cloned,
                        ))
                    } else {
                        Cell::text(susp).muted()
                    }
                }
                "status" => {
                    let label = effective_status_label(rec);
                    let lower = label.to_ascii_lowercase();
                    let pill = if lower == "notvisible" || lower.contains("n/a (rbac)") {
                        rbac_not_visible_badge(
                            &label,
                            "Missing RBAC permission to inspect this resource",
                            &theme_cloned,
                        )
                    } else {
                        record_status_pill(&label, rec.health, &theme_cloned)
                    };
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
                    let ep_raw = rec
                        .extra_columns
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("endpoints"))
                        .map(|(_, v)| v.trim());
                    let parsed_ratio = rec.ready_ratio.or_else(|| {
                        ep_raw.and_then(|s| {
                            let (r, t) = s.split_once('/')?;
                            Some((r.trim().parse::<u32>().ok()?, t.trim().parse::<u32>().ok()?))
                        })
                    });
                    if let Some((r, t)) = parsed_ratio {
                        if r == 0 && t > 0 {
                            Cell::el(dual_pill(
                                &format!("{r}/{t} ready"),
                                StatusGlyph::Diamond,
                                theme_cloned.k8s.failed,
                                &theme_cloned,
                            ))
                        } else if r == 0 && t == 0 {
                            Cell::el(dual_pill(
                                "0/0 ready",
                                StatusGlyph::CircleDashed,
                                theme_cloned.k8s.pending,
                                &theme_cloned,
                            ))
                        } else {
                            Cell::el(dual_pill(
                                &format!("{r}/{t} ready"),
                                StatusGlyph::CircleFilled,
                                theme_cloned.k8s.running,
                                &theme_cloned,
                            ))
                        }
                    } else if let Some(ep) = ep_raw.filter(|v| !v.is_empty()) {
                        let is_zero = ep == "0" || ep.contains("0 ready");
                        if is_zero {
                            Cell::el(dual_pill(
                                "0 ready endpoints",
                                StatusGlyph::Diamond,
                                theme_cloned.k8s.failed,
                                &theme_cloned,
                            ))
                        } else {
                            Cell::text(ep.to_owned()).mono()
                        }
                    } else {
                        Cell::el(rbac_not_visible_badge(
                            "unknown",
                            "EndpointSlice data unavailable or RBAC-restricted",
                            &theme_cloned,
                        ))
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
                    match resolve_node_disk_summary(rec.summary_json.as_deref(), st) {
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
                    let matched = jp_values_by_uid
                        .get(rec.key.cluster_id.0.as_str())
                        .and_then(|m| m.get(rec.key.uid.0.as_str()))
                        .cloned()
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(matched).mono()
                }
                "containers" => {
                    let chips = extract_pod_containers(rec);
                    if chips.is_empty() {
                        return Cell::text("—").muted();
                    }
                    let tooltip_text = chips
                        .iter()
                        .map(|c| c.tooltip.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    let mut squares = row()
                        .gap(3.0)
                        .center_y()
                        .flex_wrap()
                        .shrink()
                        .min_w(0.0)
                        .label(tooltip_text.clone());
                    let init_count = chips.iter().filter(|c| c.is_init).count();
                    let app_count = chips.len() - init_count;
                    let mut prev_was_init = false;
                    for (ci, chip) in chips.iter().take(MAX_CONTAINER_DOTS).enumerate() {
                        if ci > 0 && prev_was_init && !chip.is_init && app_count > 0 {
                            squares = squares.child(
                                el().size(1.0, 9.0)
                                    .fill(theme_cloned.kit.c.border_strong)
                                    .a11y_hidden(),
                            );
                        }
                        prev_was_init = chip.is_init;
                        let fill = match chip.state {
                            PodContainerStateKind::RunningReady => theme_cloned.k8s.running.fg,
                            PodContainerStateKind::Warning => theme_cloned.k8s.pending.fg,
                            PodContainerStateKind::Completed => theme_cloned.k8s.creating.fg,
                            PodContainerStateKind::Error => theme_cloned.k8s.failed.fg,
                        };
                        let side = if chip.is_init { 7.0 } else { 8.5 };
                        let mut dot = el()
                            .size(side, side)
                            .radius(2.0)
                            .fill(fill)
                            .shrink_by(0.0)
                            .a11y_hidden();
                        if chip.is_init {
                            dot = dot.border(1.0, theme_cloned.kit.c.bg_base.alpha(0.65));
                        }
                        squares = squares.child(dot);
                    }
                    if chips.len() > MAX_CONTAINER_DOTS {
                        squares = squares.child(
                            text(format!("+{}", chips.len() - MAX_CONTAINER_DOTS))
                                .font(theme_cloned.ty_mono_num)
                                .color(theme_cloned.kit.c.text_faint)
                                .shrink_by(0.0),
                        );
                    }
                    let tipped = Tooltip::new(format!("tt-ct-{}", rec.key.uid.0))
                        .trigger(squares)
                        .text(&theme_cloned.kit, tooltip_text)
                        .build(
                            &theme_cloned.kit,
                            &mut cell_tooltip_layer_for_cell.borrow_mut(),
                        );
                    Cell::el(tipped)
                }
                "controlled_by" => {
                    let Some(ctrl) = extract_pod_controller(rec, &owner_index) else {
                        return Cell::text("—").muted();
                    };
                    let tooltip_text = format!("{}/{}", ctrl.kind, ctrl.name);
                    let mut pill = row()
                        .shrink()
                        .min_w(0.0)
                        .center_y()
                        .px(6.0)
                        .py(2.0)
                        .radius(4.0)
                        .fill(theme_cloned.kit.c.layer_02)
                        .border(
                            1.0,
                            if ctrl.owner_key.is_some() {
                                theme_cloned.kit.c.border_focus.alpha(0.55)
                            } else {
                                theme_cloned.kit.c.border_weak
                            },
                        )
                        .child(
                            text(&ctrl.kind)
                                .font(theme_cloned.ty_mono_num)
                                .color(if ctrl.owner_key.is_some() {
                                    theme_cloned.kit.c.text_accent
                                } else {
                                    theme_cloned.kit.c.text_muted
                                })
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        );
                    if let Some(target_key) = ctrl.owner_key {
                        pill = pill
                            .key(format!("pod-owner-{}", rec.key.uid.0))
                            .role("button")
                            .label(format!("Inspect {}", tooltip_text))
                            .cursor(Cursor::Pointer)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::OpenInspector {
                                        key: target_key.clone(),
                                        tab: InspectorTab::Overview,
                                    },
                                );
                            });
                    }
                    let tipped = Tooltip::new(format!("tt-cb-{}", rec.key.uid.0))
                        .trigger(pill)
                        .text(&theme_cloned.kit, tooltip_text)
                        .build(
                            &theme_cloned.kit,
                            &mut cell_tooltip_layer_for_cell.borrow_mut(),
                        );
                    Cell::el(tipped)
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
                "pod_last_exit" => {
                    match rec
                        .extra_columns
                        .get("LastExit")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        Some(v) => Cell::el(
                            row().w_full().min_w(0.0).center_y().child(
                                dual_pill(
                                    v,
                                    StatusGlyph::Triangle,
                                    theme_cloned.k8s.pending,
                                    &theme_cloned,
                                )
                                .shrink()
                                .min_w(0.0),
                            ),
                        ),
                        None => Cell::text("—").muted(),
                    }
                }
                "pod_ephemeral" => {
                    let val = rec
                        .extra_columns
                        .get("Ephemeral")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty() && *s != "0");
                    match val {
                        Some(v) => Cell::el(chip_pill(v, &theme_cloned)),
                        None => Cell::text("—").muted(),
                    }
                }
                "node_runtime" => {
                    let val = rec
                        .extra_columns
                        .get("Runtime")
                        .cloned()
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(val).mono()
                }
                "node_os" => {
                    let val = rec
                        .extra_columns
                        .get("OS")
                        .cloned()
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(val).muted()
                }
                "event_reason" => {
                    let reason = rec
                        .extra_columns
                        .get("Reason")
                        .or_else(|| rec.extra_columns.get("reason"))
                        .cloned()
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(reason).mono()
                }
                "event_object" => {
                    let obj = rec
                        .extra_columns
                        .get("Object")
                        .or_else(|| rec.extra_columns.get("InvolvedObject"))
                        .or_else(|| rec.extra_columns.get("object"))
                        .or_else(|| rec.extra_columns.get("involvedObject"))
                        .or_else(|| rec.extra_columns.get("regarding"))
                        .cloned()
                        .unwrap_or_else(|| "—".to_owned());
                    Cell::text(obj).mono()
                }
                "event_count" => {
                    let cnt = rec
                        .extra_columns
                        .get("Count")
                        .or_else(|| rec.extra_columns.get("count"))
                        .cloned()
                        .unwrap_or_else(|| "1".to_owned());
                    Cell::text(cnt).mono()
                }
                "event_message" => {
                    let msg = rec
                        .extra_columns
                        .get("Message")
                        .or_else(|| rec.extra_columns.get("message"))
                        .or_else(|| rec.extra_columns.get("note"))
                        .cloned()
                        .unwrap_or_default();
                    Cell::text(msg)
                }
                "event_actions" => {
                    let ev_key = rec.key.clone();
                    let row_key = if !rec.key.uid.0.is_empty() {
                        format!("table-copy-event-{}", rec.key.uid.0)
                    } else {
                        let ns = rec.key.namespace.as_deref().unwrap_or("_cluster");
                        format!("table-copy-event-{ns}/{}", rec.key.name)
                    };
                    Cell::el(
                        Button::new("Copy Event")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                let Some(found) = s.gui().find_record(&ev_key) else {
                                    return;
                                };
                                let event_md = crate::state::format_event_context_markdown(found);
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: "Event".to_owned(),
                                        text: event_md,
                                        sensitive: false,
                                    },
                                );
                            })
                            .build(&theme_cloned.kit)
                            .key(row_key)
                            .shrink()
                            .min_w(0.0),
                    )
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
                let mods = tx.mods();
                if mods.shift || mods.ctrl || mods.cmd {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ToggleTableRowSelection {
                            key,
                            shift: mods.shift,
                            multi: mods.ctrl || mods.cmd,
                        },
                    );
                } else {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key,
                            tab: s.gui().inspector.tab,
                        },
                    );
                }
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

    // Mount explicit SafetyGuard confirmation modal for bulk Delete/Restart actions
    if let Some(modal) = &gui.bulk_table_modal {
        mount_bulk_table_modal(ctx, modal, layer);
    }

    // Track vertical scroll offset for sticky-top auto-scroll without modifying rune-kit internals
    let table_wrap = col()
        .key("resources-table-scroll-watch")
        .w_full()
        .grow(1.0)
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .on_layout_tx(move |s: &mut S, _rect: [f32; 4], tx: &mut Tx| {
            if s.gui().table_pending_scroll_top {
                dispatch(s, tx, GuiAction::AckTablePendingScrollTop);
                tx.scroll_to_y(TABLE_VIEWPORT_KEY, 0.0);
                return;
            }
            tx.read_scroll_offset(TABLE_VIEWPORT_KEY, |s: &mut S, pos, _tx| {
                if let Some(pos) = pos {
                    let scroll_y = pos.offset[1].max(0.0);
                    let prev = s.gui().table_scroll_y;
                    if (scroll_y - prev).abs() >= 1.0 {
                        s.gui_mut().update_table_scroll_offset(scroll_y);
                    }
                }
            });
        })
        .child(table_el);

    container.child(table_wrap)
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
        .on_press(on_press)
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

    let (banner_bg, banner_border, pill_colors, pill_glyph) = match report {
        Some(r) if r.critical_count > 0 => (
            theme.k8s.failed.bg,
            theme.k8s.failed.border,
            theme.k8s.failed,
            StatusGlyph::Diamond,
        ),
        Some(r) if r.warning_count > 0 => (
            theme.k8s.pending.bg,
            theme.k8s.pending.border,
            theme.k8s.pending,
            StatusGlyph::Triangle,
        ),
        _ => (
            k.c.layer_01,
            k.c.border_weak,
            theme.k8s.running,
            StatusGlyph::CircleFilled,
        ),
    };

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM + 2.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(dual_pill(
            tr(lang, "webhooks.title"),
            pill_glyph,
            pill_colors,
            theme,
        ));

    if let Some(r) = report {
        if r.critical_count > 0 {
            header = header.child(dual_pill(
                &format!(
                    "{} {}",
                    r.critical_count,
                    tr_key(lang, MsgKey::WebhooksCritical)
                ),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        }
        if r.warning_count > 0 {
            header = header.child(dual_pill(
                &format!(
                    "{} {}",
                    r.warning_count,
                    tr_key(lang, MsgKey::WebhooksWarning)
                ),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }
        if r.info_count > 0 {
            header = header.child(dual_pill(
                &format!("{} {}", r.info_count, tr(lang, "webhooks.info")),
                StatusGlyph::CirclePartial,
                theme.k8s.creating,
                theme,
            ));
        }
        if r.fail_policy_count > 0 || r.ignore_policy_count > 0 {
            let policy_pill = if r.policy_fail_count > 0 {
                let wf = r.webhook_fail_count.to_string();
                let pf = r.policy_fail_count.to_string();
                let ig = r.ignore_policy_count.to_string();
                tr_key_fmt(
                    lang,
                    MsgKey::WebhooksFailPolicySplit,
                    &[("webhook_fail", &wf), ("policy_fail", &pf), ("ignore", &ig)],
                )
            } else {
                let fail = r.fail_policy_count.to_string();
                let ig = r.ignore_policy_count.to_string();
                tr_key_fmt(
                    lang,
                    MsgKey::WebhooksFailIgnoreSummary,
                    &[("fail", &fail), ("ignore", &ig)],
                )
            };
            header = header.child(chip_pill(&policy_pill, theme));
        }
        let audited = r.entries.len().to_string();
        header = header.child(chip_pill(
            &tr_key_fmt(lang, MsgKey::WebhooksAuditedCount, &[("count", &audited)]),
            theme,
        ));
    }

    header = header
        .child(spacer())
        .child(
            Button::new(tr(lang, "webhooks.inspect"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectWebhooks);
                })
                .build(k)
                .key("webhooks-inspect-refresh-btn"),
        )
        .child(
            Button::new(if gui.webhooks_panel_expanded {
                tr_key(lang, MsgKey::WebhooksCollapse)
            } else {
                tr_key(lang, MsgKey::WebhooksDetails)
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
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
        let selected_keys: Vec<String> = r
            .entries
            .iter()
            .map(crate::state::webhook_entry_key)
            .filter(|key| gui.selected_webhook_entries.contains(key))
            .collect();
        let selected_count = selected_keys.len();
        let issue_keys: Vec<String> = r
            .entries
            .iter()
            .filter(|e| e.risk.is_actionable_issue())
            .map(crate::state::webhook_entry_key)
            .collect();
        let has_issues = !issue_keys.is_empty();
        let visible_entries = r.visible_entries(gui.webhooks_verbose);
        let hidden_info_count = r.entries.len().saturating_sub(visible_entries.len());
        let sel_for_copy = selected_keys.clone();
        let sel_for_ai = selected_keys;
        let issues_for_copy = issue_keys;

        let mut bulk_bar = row()
            .key("webhooks-bulk-toolbar")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                Button::new(tr_key(lang, MsgKey::WebhooksSelectIssues))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!has_issues)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectAllWebhookIssues);
                    })
                    .build(k)
                    .key("webhooks-select-issues-btn"),
            )
            .child(
                Button::new(tr_key(lang, MsgKey::TableSelectAll))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(r.entries.is_empty())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectAllWebhooks);
                    })
                    .build(k)
                    .key("webhooks-select-all-btn"),
            )
            .child(
                Button::new(tr(lang, "table.clear"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(selected_count == 0)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ClearWebhookSelection);
                    })
                    .build(k)
                    .key("webhooks-clear-selection-btn"),
            )
            .child(
                Button::new(format!(
                    "{} ({selected_count})",
                    tr_key(lang, MsgKey::WebhooksCopySelected)
                ))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(selected_count == 0)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyWebhookIssues(sel_for_copy.clone()));
                })
                .build(k)
                .key("webhooks-copy-selected-btn"),
            )
            .child(
                Button::new(format!(
                    "{} ({selected_count})",
                    tr_key(lang, MsgKey::WebhooksSendSelectedAi)
                ))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(selected_count == 0)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SendWebhookIssuesToAi(sel_for_ai.clone()));
                })
                .build(k)
                .key("webhooks-send-selected-ai-btn"),
            )
            .child(
                Button::new(tr_key(lang, MsgKey::WebhooksCopyAllIssues))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(!has_issues)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyWebhookIssues(issues_for_copy.clone()));
                    })
                    .build(k)
                    .key("webhooks-copy-all-issues-btn"),
            );
        if hidden_info_count > 0 || gui.webhooks_verbose {
            let verbose_label = if gui.webhooks_verbose {
                tr(lang, "webhooks.hide_info").to_owned()
            } else {
                format!("{} ({hidden_info_count})", tr(lang, "webhooks.show_info"))
            };
            bulk_bar = bulk_bar.child(
                Button::new(verbose_label)
                    .variant(if gui.webhooks_verbose {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleWebhooksVerbose);
                    })
                    .build(k)
                    .key("webhooks-toggle-verbose-btn"),
            );
        }
        panel = panel.child(bulk_bar);

        if visible_entries.is_empty() && hidden_info_count > 0 {
            panel = panel.child(
                text(format!(
                    "{hidden_info_count} {} hidden — click \"{}\" to view.",
                    tr(lang, "webhooks.info"),
                    tr(lang, "webhooks.show_info")
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        }

        // Bounded scrollable list (`max_h(260.0)`) so large webhook lists never push the table off-screen
        let mut entries_list = col()
            .key("webhooks-entries-list")
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM + 2.0);

        for entry in visible_entries {
            let entry_key = crate::state::webhook_entry_key(entry);
            let is_checked = gui.selected_webhook_entries.contains(&entry_key);
            let key_toggle = entry_key.clone();
            let key_copy = entry_key.clone();
            let key_ai = entry_key.clone();
            let kind_short = match entry.kind {
                WebhookKind::MutatingWebhookConfiguration => "Mutating",
                WebhookKind::ValidatingWebhookConfiguration => "Validating",
                WebhookKind::ValidatingAdmissionPolicy => "AdmissionPolicy",
                WebhookKind::MutatingAdmissionPolicy => "MutatingPolicy",
                WebhookKind::MutatingAdmissionPolicyBinding => "MutatingBinding",
            };
            let (risk_colors, risk_glyph) = match entry.risk {
                WebhookRiskLevel::Critical => (theme.k8s.failed, StatusGlyph::Diamond),
                WebhookRiskLevel::Warning => (theme.k8s.pending, StatusGlyph::Triangle),
                WebhookRiskLevel::Info => (theme.k8s.creating, StatusGlyph::CirclePartial),
                WebhookRiskLevel::Healthy => (theme.k8s.running, StatusGlyph::CircleFilled),
            };
            let ep_badge = if entry.kind.is_in_process_policy() {
                tr_key(lang, MsgKey::WebhooksCelInProcess).to_owned()
            } else if !entry.service_exists && entry.service_name.is_some() {
                tr(lang, "webhooks.missing_service").to_owned()
            } else if entry.ready_endpoints == 0 && entry.service_name.is_some() {
                tr(lang, "webhooks.zero_endpoints").to_owned()
            } else if entry.risk == WebhookRiskLevel::Healthy {
                format!(
                    "{} ({} ep)",
                    tr(lang, "webhooks.healthy"),
                    entry.ready_endpoints
                )
            } else if entry.risk == WebhookRiskLevel::Info {
                format!(
                    "{} ({} ep)",
                    tr(lang, "webhooks.info"),
                    entry.ready_endpoints
                )
            } else {
                let cnt = entry.ready_endpoints.to_string();
                tr_key_fmt(lang, MsgKey::WebhooksReadyEpCount, &[("count", &cnt)])
            };
            let checkbox = k.interactive(
                row()
                    .key(format!("webhook-cb-{entry_key}"))
                    .role("checkbox")
                    .label(format!(
                        "{} {} / {}",
                        if is_checked { "Deselect" } else { "Select" },
                        entry.config_name,
                        entry.webhook_name
                    ))
                    .size(22.0, 22.0)
                    .center()
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleWebhookSelection(key_toggle.clone()));
                    })
                    .child(checkbox_svg(
                        is_checked,
                        false,
                        if is_checked {
                            k.c.text_accent
                        } else {
                            k.c.text_muted
                        },
                    )),
            );
            let top_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(checkbox)
                .child(dual_pill(kind_short, risk_glyph, risk_colors, theme))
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
                .child(dual_pill(&ep_badge, risk_glyph, risk_colors, theme))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "action.copy"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CopyWebhookIssues(vec![key_copy.clone()]));
                        })
                        .build(k)
                        .key(format!("webhook-copy-{entry_key}")),
                )
                .child(
                    Button::new(tr(lang, "inspector.ask_ai"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SendWebhookIssuesToAi(vec![key_ai.clone()]),
                            );
                        })
                        .build(k)
                        .key(format!("webhook-ask-ai-{entry_key}")),
                );

            let mut row_el = col()
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(5.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.layer_01)
                .border(1.0, risk_colors.border)
                .child(top_row);

            if !entry.scope_summary.trim().is_empty() {
                row_el = row_el.child(
                    text(format!(
                        "{}: {}",
                        tr(lang, "webhooks.scope_label"),
                        entry.scope_summary.trim()
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(ns_sel) = entry
                .namespace_selector_summary
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                row_el = row_el.child(
                    text(format!(
                        "{}: {ns_sel}",
                        tr_key(lang, MsgKey::WebhooksNamespaceSelector)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(obj_sel) = entry
                .object_selector_summary
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                row_el = row_el.child(
                    text(format!(
                        "{}: {obj_sel}",
                        tr(lang, "webhooks.object_selector")
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(b_sel) = entry
                .binding_selector_summary
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                row_el = row_el.child(
                    text(format!(
                        "{}: {b_sel}",
                        tr_key(lang, MsgKey::WebhooksBindingSelector)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(mc) = entry
                .match_conditions_summary
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                row_el = row_el.child(
                    text(format!(
                        "{}: {mc}",
                        tr_key(lang, MsgKey::WebhooksMatchConditions)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(va) = entry
                .validation_actions_summary
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                row_el = row_el.child(
                    text(format!(
                        "{}: {va}",
                        tr_key(lang, MsgKey::WebhooksValidationActions)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(probe) = &entry.existing_objects_in_kube_system {
                row_el = row_el.child(
                    text(format!(
                        "{}: {}",
                        tr(lang, "webhooks.existing_in_kube_system"),
                        probe.display_summary()
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(note) = entry
                .cluster_scoped_note
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                row_el = row_el.child(
                    text(format!(
                        "{}: {note}",
                        tr(lang, "webhooks.cluster_scoped_note")
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            if let Some(managed) = entry
                .managed_by_hint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                row_el = row_el.child(
                    text(format!(
                        "{}: {managed}",
                        tr_key(lang, MsgKey::WebhooksManagedBy)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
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
            if !entry.remediation.trim().is_empty() {
                row_el = row_el.child(
                    text(format!(
                        "{}: {}",
                        tr_key(lang, MsgKey::WebhooksRemediation),
                        entry.remediation.trim()
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            }
            entries_list = entries_list.child(row_el);
        }

        let bounded_entries = col()
            .key("webhooks-entries-scroll")
            .w_full()
            .min_w(0.0)
            .max_h(260.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(entries_list)
            .scroll_bar(k);
        panel = panel.child(bounded_entries);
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

    if !gui.operators_panel_expanded {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectOperatorMicroView(Some(op)));
                })
                .build(k)
                .key(format!("operator-pill-{op:?}")),
        );
    }

    strip = strip
        .child(spacer())
        .child(
            Button::new(tr(lang, "operators.inspect"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectOperators);
                })
                .build(k)
                .key("operators-rescan-btn"),
        )
        .child(
            Button::new(tr(lang, "action.close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleOperatorsPanel);
                })
                .build(k)
                .key("operators-close-btn"),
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

    if summaries.is_empty() {
        wrapper = wrapper.child(
            text(tr_key(lang, MsgKey::OperatorsEmptyScanHint))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
        return Some(wrapper);
    }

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
                .child(record_status_pill(&op_row.status, op_row.health, theme))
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
        .shrink()
        .min_w(0.0)
        .max_w(180.0)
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

/// Interactive removable Namespace scope chip used inline in the Workloads filter bar.
fn removable_ns_scope_chip<S: GuiHost>(
    key: &str,
    ns: &str,
    theme: &ClustivoTheme,
    on_remove: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let k = &theme.kit;
    let chip = color_coded_scope_chip(ns, theme)
        .key(key)
        .role("button")
        .label(format!("Remove namespace {ns} filter"))
        .help(format!(
            "Click to remove `{ns}` from active namespace API filter"
        ))
        .cursor(Cursor::Pointer)
        .on_press(on_remove)
        .child(
            text("×")
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .a11y_hidden(),
        );
    k.interactive(chip)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PodContainerStateKind {
    RunningReady,
    Warning,
    Completed,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PodContainerChip {
    name: String,
    is_init: bool,
    state: PodContainerStateKind,
    tooltip: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PodControllerRef {
    kind: String,
    name: String,
    owner_key: Option<ObjectKey>,
}

fn is_error_waiting_reason(reason: &str) -> bool {
    matches!(
        reason,
        "CrashLoopBackOff"
            | "ImagePullBackOff"
            | "ErrImagePull"
            | "CreateContainerConfigError"
            | "CreateContainerError"
            | "InvalidImageName"
            | "RunContainerError"
            | "OOMKilled"
            | "Error"
            | "StartError"
    )
}

fn classify_container_status(obj: &serde_json::Value, is_init: bool) -> Option<PodContainerChip> {
    let name = obj.get("name").and_then(serde_json::Value::as_str)?;
    let ready = obj
        .get("ready")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let prefix = if is_init { "[init] " } else { "" };

    let (state, detail) = if let Some(waiting) = obj.pointer("/state/waiting") {
        let reason = waiting
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Waiting");
        let kind = if is_error_waiting_reason(reason) {
            PodContainerStateKind::Error
        } else {
            PodContainerStateKind::Warning
        };
        (kind, format!("Waiting ({reason})"))
    } else if let Some(term) = obj.pointer("/state/terminated") {
        let exit_code = term.get("exitCode").and_then(serde_json::Value::as_i64);
        let reason = term
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Terminated");
        if exit_code == Some(0) {
            (
                PodContainerStateKind::Completed,
                format!("{reason} (exit 0)"),
            )
        } else {
            let code_txt = exit_code.map_or_else(String::new, |c| format!(" (exit {c})"));
            (PodContainerStateKind::Error, format!("{reason}{code_txt}"))
        }
    } else if obj.pointer("/state/running").is_some() {
        if ready {
            (
                PodContainerStateKind::RunningReady,
                "Running (ready)".to_owned(),
            )
        } else {
            (
                PodContainerStateKind::Warning,
                "Running (not ready)".to_owned(),
            )
        }
    } else if ready {
        (PodContainerStateKind::RunningReady, "Ready".to_owned())
    } else {
        (PodContainerStateKind::Warning, "Pending".to_owned())
    };

    Some(PodContainerChip {
        name: name.to_owned(),
        is_init,
        state,
        tooltip: format!("{prefix}{name}: {detail}"),
    })
}

/// Extracts Lens-style container status squares from `status.initContainerStatuses` and
/// `status.containerStatuses`, falling back cleanly to `ready_ratio` + `status_phase` when
/// live container statuses are absent.
fn extract_pod_containers(rec: &ResourceRecord) -> Vec<PodContainerChip> {
    let mut chips = Vec::new();
    if let Some(summary) = &rec.summary_json {
        if let Some(inits) = summary
            .pointer("/status/initContainerStatuses")
            .and_then(serde_json::Value::as_array)
        {
            for item in inits {
                if let Some(c) = classify_container_status(item, true) {
                    chips.push(c);
                }
            }
        }
        if let Some(apps) = summary
            .pointer("/status/containerStatuses")
            .and_then(serde_json::Value::as_array)
        {
            for item in apps {
                if let Some(c) = classify_container_status(item, false) {
                    chips.push(c);
                }
            }
        }
    }
    if !chips.is_empty() {
        return chips;
    }

    // Fallback from `ready_ratio`, `spec.containers`, and `status_phase`/`health`
    let spec_names: Vec<&str> = rec
        .summary_json
        .as_ref()
        .and_then(|s| s.pointer("/spec/containers"))
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.get("name").and_then(serde_json::Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let (ready, ratio_total) = rec.ready_ratio.unwrap_or((0, 0));
    let total = ratio_total.max(spec_names.len() as u32).min(24);
    if total == 0 {
        return chips;
    }
    let phase = rec.status_phase.as_str();
    let is_completed = matches!(phase, "Completed" | "Succeeded");
    let is_error = is_error_waiting_reason(phase)
        || matches!(phase, "Failed" | "Evicted")
        || rec.health == clustivo_types::HealthLevel::Error;
    let fallback_name = rec
        .extra_columns
        .get("CONTAINER")
        .map(String::as_str)
        .unwrap_or("container");

    for idx in 0..total {
        let name = spec_names
            .get(idx as usize)
            .copied()
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if total == 1 {
                    fallback_name.to_owned()
                } else {
                    format!("{fallback_name}-{}", idx + 1)
                }
            });
        let (state, detail) = if is_completed {
            (PodContainerStateKind::Completed, phase.to_owned())
        } else if idx < ready {
            (
                PodContainerStateKind::RunningReady,
                "Running (ready)".to_owned(),
            )
        } else if is_error {
            (PodContainerStateKind::Error, phase.to_owned())
        } else {
            (PodContainerStateKind::Warning, phase.to_owned())
        };
        chips.push(PodContainerChip {
            tooltip: format!("{name}: {detail}"),
            name,
            is_init: false,
            state,
        });
    }
    chips
}

fn cached_node_kubelet_stats(gui: &crate::state::GuiState) -> Rc<NodeKubeletStatsMap> {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    gui.clusters.len().hash(&mut h);
    for (cid, cs) in &gui.clusters {
        cid.0.hash(&mut h);
        cs.resources_revision.hash(&mut h);
        cs.kubelet_stats.len().hash(&mut h);
    }
    let fp = h.finish();
    NODE_KUBELET_STATS_CACHE.with(|cache| {
        let mut slot = cache.borrow_mut();
        if let Some((cached_fp, ref map)) = *slot
            && cached_fp == fp
        {
            return Rc::clone(map);
        }
        let built: Rc<NodeKubeletStatsMap> = Rc::new(
            gui.clusters
                .iter()
                .flat_map(|(cid, cs)| {
                    cs.kubelet_stats
                        .iter()
                        .map(|st| ((cid.clone(), st.node_name.clone()), st.clone()))
                })
                .collect(),
        );
        *slot = Some((fp, Rc::clone(&built)));
        built
    })
}

fn cached_selected_uids(selected_keys: &[ObjectKey]) -> Rc<SelectedUidsMap> {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for sel in selected_keys {
        sel.cluster_id.0.hash(&mut h);
        sel.uid.0.hash(&mut h);
    }
    let cache_key = (selected_keys.len(), h.finish());
    SELECTED_UIDS_CACHE.with(|cache| {
        let mut slot = cache.borrow_mut();
        if let Some((ref cached_key, ref map)) = *slot
            && *cached_key == cache_key
        {
            return Rc::clone(map);
        }
        let mut selected_by_cluster: SelectedUidsMap = BTreeMap::new();
        for sel in selected_keys {
            selected_by_cluster
                .entry(sel.cluster_id.0.clone())
                .or_default()
                .insert(sel.uid.0.clone());
        }
        let built = Rc::new(selected_by_cluster);
        *slot = Some((cache_key, Rc::clone(&built)));
        built
    })
}

/// Computes a lightweight fingerprint across active table clusters keyed on each cluster's
/// monotonic `non_event_resources_revision` so `owner_index` ignores high-frequency Event ticks.
fn owner_index_fingerprint(gui: &crate::state::GuiState) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let active = gui.active_table_clusters();
    active.len().hash(&mut h);
    for cid in active {
        cid.0.hash(&mut h);
        let Some(cs) = gui.clusters.get(&cid) else {
            0u64.hash(&mut h);
            continue;
        };
        cs.non_event_resources_revision.hash(&mut h);
        cs.resources_by_kind.len().hash(&mut h);
    }
    h.finish()
}

fn cached_owner_index(gui: &crate::state::GuiState) -> Rc<OwnerIndexMap> {
    let fp = owner_index_fingerprint(gui);
    OWNER_INDEX_CACHE.with(|cache| {
        let mut slot = cache.borrow_mut();
        if let Some((cached_fp, ref map)) = *slot
            && cached_fp == fp
        {
            return Rc::clone(map);
        }
        let built = Rc::new(build_owner_index(gui));
        *slot = Some((fp, Rc::clone(&built)));
        built
    })
}

/// Builds a `(cluster_id, uid) -> (ObjectKey, kind)` map for resolving Pod controlling owners.
fn build_owner_index(gui: &crate::state::GuiState) -> OwnerIndexMap {
    let mut map = BTreeMap::new();
    for cid in gui.active_table_clusters() {
        let Some(cs) = gui.clusters.get(&cid) else {
            continue;
        };
        for (kind_key, records) in &cs.resources_by_kind {
            if kind_key.ends_with("/Event") {
                continue;
            }
            for r in records {
                if r.key.uid.0.is_empty() {
                    continue;
                }
                map.insert(
                    (cid.0.clone(), r.key.uid.0.clone()),
                    (r.key.clone(), r.key.kind.kind.clone()),
                );
            }
        }
    }
    map
}

/// Extracts a Pod's controlling owner (`controller: true` preferred, else first ownerRef, else
/// UID lookup in `owner_index`).
fn extract_pod_controller(
    rec: &ResourceRecord,
    owner_index: &BTreeMap<(String, String), (ObjectKey, String)>,
) -> Option<PodControllerRef> {
    if let Some(refs) = rec
        .summary_json
        .as_ref()
        .and_then(|s| s.pointer("/metadata/ownerReferences"))
        .and_then(serde_json::Value::as_array)
    {
        let chosen = refs
            .iter()
            .find(|r| r.get("controller").and_then(serde_json::Value::as_bool) == Some(true))
            .or_else(|| refs.first());
        if let Some(owner) = chosen {
            let kind = owner
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            let name = owner
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            if !kind.is_empty() && !name.is_empty() {
                let uid = owner
                    .get("uid")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let owner_key = (!uid.is_empty())
                    .then(|| {
                        owner_index
                            .get(&(rec.key.cluster_id.0.clone(), uid.to_owned()))
                            .map(|(k, _)| k.clone())
                    })
                    .flatten();
                return Some(PodControllerRef {
                    kind: kind.to_owned(),
                    name: name.to_owned(),
                    owner_key,
                });
            }
        }
    }

    for uid in &rec.owner_uids {
        if let Some((owner_key, kind)) =
            owner_index.get(&(rec.key.cluster_id.0.clone(), uid.0.clone()))
        {
            return Some(PodControllerRef {
                kind: kind.clone(),
                name: owner_key.name.clone(),
                owner_key: Some(owner_key.clone()),
            });
        }
    }
    None
}

/// Renders the explicit `SafetyGuard` confirmation modal for bulk Delete/Restart actions
/// using the unified [`ModalFrame`] (fixes `BUG-UI-01` focus trap & `BUG-UI-02` Light scrim)
/// and listing every targeted Production cluster when deleting across multiple clusters (`BUG-07`).
fn mount_bulk_table_modal<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    modal: &crate::state::BulkTableModalState,
    layer: &mut Vec<El>,
) {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let count = modal.keys.len();
    let verb = modal.action.label();
    let title = if modal.is_production {
        format!("Production Bulk {verb}: {count} {}", modal.kind_label)
    } else {
        format!("Confirm Bulk {verb}: {count} {}", modal.kind_label)
    };

    let mut target_list = col()
        .w_full()
        .min_w(0.0)
        .padding(spacing::MD)
        .gap(spacing::SM)
        .radius(radius::MD)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak);
    for key in modal.keys.iter().take(6) {
        let cluster_name = gui.cluster_display_name(&key.cluster_id);
        let ns_txt = key.namespace.as_deref().unwrap_or("cluster");
        target_list = target_list.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::SM + 2.0)
                .center_y()
                .child(chip_pill(ns_txt, theme))
                .child(
                    text(&key.name)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    text(cluster_name)
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .shrink_by(0.0),
                ),
        );
    }
    if count > 6 {
        let rem = (count - 6).to_string();
        target_list = target_list.child(
            text(tr_key_fmt(
                lang,
                MsgKey::TableBulkAndMore,
                &[("count", &rem)],
            ))
            .font(k.ty.small)
            .color(k.c.text_muted),
        );
    }

    let multi_prod = modal.required_prod_confirmations.len() > 1;
    let single_expected = if modal.required_prod_confirmations.len() == 1 {
        modal.required_prod_confirmations.first()
    } else {
        modal.requires_typed_confirmation.as_ref()
    };
    let needs_typed_confirm = multi_prod || single_expected.is_some();

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .px(spacing::XL)
        .py(spacing::LG)
        .gap(spacing::LG)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::MD)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(if modal.is_production {
                    dual_pill(
                        tr(lang, "shell.prod_badge"),
                        StatusGlyph::Diamond,
                        theme.k8s.prod_lock,
                        theme,
                    )
                } else {
                    chip_pill(verb, theme)
                })
                .child(
                    text(if multi_prod {
                        format!(
                            "This will permanently {verb} {count} {} across {} PRODUCTION clusters. Verify every target below before continuing.",
                            modal.kind_label,
                            modal.required_prod_confirmations.len()
                        )
                    } else if modal.is_production {
                        format!(
                            "This will permanently {verb} {count} {} on a PRODUCTION cluster. Verify every target below before continuing.",
                            modal.kind_label
                        )
                    } else {
                        format!(
                            "{verb} {count} selected {}? This action will be submitted individually and reported with per-resource results.",
                            modal.kind_label
                        )
                    })
                    .font(k.ty.small)
                    .color(if modal.is_production {
                        theme.k8s.prod_lock.fg
                    } else {
                        k.c.text_muted
                    })
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                ),
        )
        .child(target_list);

    if multi_prod {
        let mut prod_pills = row()
            .key("bulk-prod-clusters-list")
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM + 2.0)
            .flex_wrap()
            .shrink()
            .center_y();
        for cluster_name in &modal.required_prod_confirmations {
            prod_pills = prod_pills.child(dual_pill(
                cluster_name,
                StatusGlyph::Diamond,
                theme.k8s.prod_lock,
                theme,
            ));
        }
        let placeholder = modal.required_prod_confirmations.join(", ");
        body = body
            .child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::SM)
                    .child(
                        text(tr_key(lang, MsgKey::BulkProdConfirmMultiHint))
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    )
                    .child(prod_pills),
            )
            .child(
                TextInput::new(&gui.widgets.bulk_confirm_input_edit)
                    .placeholder(placeholder)
                    .label(tr_key(lang, MsgKey::BulkProdConfirmLabel))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.bulk_confirm_input_edit)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().widgets.bulk_confirm_input_edit.text.clone();
                        dispatch(s, tx, GuiAction::SetBulkTableConfirmInput(val));
                    })
                    .build(k)
                    .key("bulk-table-confirm-input")
                    .w_full(),
            );
    } else if let Some(expected) = single_expected {
        body = body
            .child(
                text(tr_key_fmt(
                    lang,
                    MsgKey::TableBulkTypeToConfirm,
                    &[("expected", expected)],
                ))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
            )
            .child(
                TextInput::new(&gui.widgets.bulk_confirm_input_edit)
                    .placeholder(expected.clone())
                    .label("Production confirmation")
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.bulk_confirm_input_edit)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().widgets.bulk_confirm_input_edit.text.clone();
                        dispatch(s, tx, GuiAction::SetBulkTableConfirmInput(val));
                    })
                    .build(k)
                    .key("bulk-table-confirm-input")
                    .w_full(),
            );
    }

    let can_submit = modal.can_confirm();
    let footer = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(spacer())
        .child(
            Button::new(tr(lang, "action.cancel"))
                .variant(ButtonVariant::Outline)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DismissBulkTableModal);
                })
                .build(k)
                .key("bulk-table-cancel-btn"),
        )
        .child(
            Button::new(format!("{verb} {count} {}", modal.kind_label))
                .variant(if modal.action == BulkTableActionKind::Delete {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Submit
                })
                .disabled(!can_submit)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SubmitBulkTableModal);
                })
                .build(k)
                .key("bulk-table-submit-btn"),
        );

    let root_size_est = [
        (ctx.topology_pane_size[0] + 280.0).max(640.0),
        (ctx.topology_pane_size[1] + 200.0).max(480.0),
    ];
    let preferred_h = if multi_prod {
        510.0
    } else if needs_typed_confirm {
        460.0
    } else {
        360.0
    };

    let mut frame = ModalFrame::new(
        "bulk-table-confirm-modal",
        title,
        tr(lang, "action.close"),
        500.0,
        preferred_h,
        root_size_est,
        theme,
        body,
    )
    .footer(footer);
    if modal.is_production {
        frame = frame.header_tint(theme.k8s.prod_lock.bg);
    }
    frame.mount(
        layer,
        move |s: &mut S| {
            let gui = s.gui_mut();
            gui.bulk_table_modal = None;
            gui.bump_revision();
            gui.maybe_flush_pending_update_modal();
        },
        move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::DismissBulkTableModal);
        },
    );
}

/// Builds the ordered [`TableColumn`] specification for any Kubernetes resource kind using the
/// uniform auto-expand policy (`components::auto_flex_col` for content columns;
/// `components::compact_fixed_col` strictly for atomic checkboxes, counters, durations, and
/// compact action strips).
#[allow(clippy::too_many_arguments)]
fn resource_table_columns(
    lang: clustivo_types::Language,
    kind_name: &str,
    sweep_mode: bool,
    multi_cluster: bool,
    namespaced: bool,
    has_ephemeral: bool,
    dynamic_extra_cols: &[String],
    custom_label_cols: &[String],
    jp_open: bool,
) -> Vec<TableColumn> {
    use crate::components::{auto_flex_col, compact_fixed_col};

    let mut cols = vec![
        compact_fixed_col("select", "", 34.0, 34.0).align(Align::Center),
        auto_flex_col("name", tr(lang, "col.name"), 2.0, 120.0).sortable(),
    ];

    if sweep_mode {
        cols.push(auto_flex_col("kind", tr_key(lang, MsgKey::ColKind), 1.0, 84.0).sortable());
    }
    if multi_cluster {
        cols.push(auto_flex_col("cluster", tr(lang, "col.cluster"), 1.0, 84.0).sortable());
    }
    if namespaced {
        cols.push(
            auto_flex_col("namespace", tr(lang, "col.namespace"), 0.9, 72.0)
                .max(220.0)
                .sortable(),
        );
    }

    if !sweep_mode {
        match kind_name {
            "Pod" => {
                cols.push(auto_flex_col(
                    "containers",
                    tr(lang, "col.containers"),
                    0.9,
                    72.0,
                ));
                cols.push(
                    compact_fixed_col("ready", tr(lang, "col.ready"), 60.0, 48.0).align(Align::End),
                );
                cols.push(
                    compact_fixed_col("restarts", tr(lang, "col.restarts"), 72.0, 56.0)
                        .align(Align::End)
                        .sortable(),
                );
                cols.push(
                    compact_fixed_col("cpu", tr(lang, "col.cpu"), 64.0, 50.0)
                        .align(Align::End)
                        .sortable(),
                );
                cols.push(
                    compact_fixed_col("memory", tr(lang, "col.memory"), 74.0, 56.0)
                        .align(Align::End)
                        .sortable(),
                );
                cols.push(auto_flex_col(
                    "controlled_by",
                    tr(lang, "col.controlled_by"),
                    1.0,
                    88.0,
                ));
                cols.push(auto_flex_col("node", tr(lang, "col.node"), 1.2, 100.0).sortable());
                cols.push(auto_flex_col(
                    "pod_last_exit",
                    tr_key(lang, MsgKey::ColLastExit),
                    1.0,
                    84.0,
                ));
                if has_ephemeral {
                    cols.push(
                        compact_fixed_col(
                            "pod_ephemeral",
                            tr_key(lang, MsgKey::ColEphemeral),
                            82.0,
                            64.0,
                        )
                        .align(Align::End),
                    );
                }
            }
            "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => {
                cols.push(
                    compact_fixed_col("ready", tr(lang, "col.ready"), 76.0, 58.0).align(Align::End),
                );
                cols.push(
                    compact_fixed_col("restarts", tr(lang, "col.restarts"), 82.0, 62.0)
                        .align(Align::End)
                        .sortable(),
                );
            }
            "CronJob" => {
                cols.push(auto_flex_col(
                    "cj_schedule",
                    tr_key(lang, MsgKey::ColSchedule),
                    1.1,
                    90.0,
                ));
                cols.push(compact_fixed_col(
                    "cj_suspend",
                    tr(lang, "action.suspend"),
                    78.0,
                    60.0,
                ));
                cols.push(
                    compact_fixed_col("ready", tr(lang, "col.ready"), 76.0, 58.0).align(Align::End),
                );
                cols.push(
                    compact_fixed_col("restarts", tr(lang, "col.restarts"), 82.0, 62.0)
                        .align(Align::End)
                        .sortable(),
                );
            }
            "Node" => {
                cols.push(
                    auto_flex_col(
                        "node_cpu_bar",
                        tr_key(lang, MsgKey::ColCpuAlloc),
                        1.1,
                        108.0,
                    )
                    .sortable(),
                );
                cols.push(
                    auto_flex_col(
                        "node_mem_bar",
                        tr_key(lang, MsgKey::ColMemAlloc),
                        1.1,
                        108.0,
                    )
                    .sortable(),
                );
                cols.push(
                    auto_flex_col("node_disk_bar", tr_key(lang, MsgKey::ColDisk), 1.15, 112.0)
                        .sortable(),
                );
                cols.push(auto_flex_col(
                    "node_runtime",
                    tr_key(lang, MsgKey::ColRuntime),
                    1.0,
                    92.0,
                ));
                cols.push(auto_flex_col(
                    "node_os",
                    tr_key(lang, MsgKey::ColOs),
                    1.0,
                    92.0,
                ));
            }
            "Service" => {
                cols.push(auto_flex_col("ip", tr(lang, "col.ip"), 1.0, 84.0));
                cols.push(auto_flex_col(
                    "svc_endpoints",
                    tr_key(lang, MsgKey::ColEndpoints),
                    1.0,
                    96.0,
                ));
            }
            "Event" => {
                cols.push(auto_flex_col(
                    "event_reason",
                    tr_key(lang, MsgKey::ColReason),
                    1.0,
                    88.0,
                ));
                cols.push(auto_flex_col(
                    "event_object",
                    tr_key(lang, MsgKey::ColObject),
                    1.3,
                    100.0,
                ));
                cols.push(
                    compact_fixed_col("event_count", tr_key(lang, MsgKey::ColCount), 62.0, 48.0)
                        .align(Align::End),
                );
                cols.push(auto_flex_col(
                    "event_message",
                    tr_key(lang, MsgKey::ColMessage),
                    2.5,
                    180.0,
                ));
            }
            _ => {}
        }

        // Dynamic CRD `additionalPrinterColumns` (`F-05.5`)
        for extra_col in dynamic_extra_cols {
            let col_id = format!("extra:{extra_col}");
            cols.push(auto_flex_col(col_id, extra_col.clone(), 1.0, 72.0));
        }

        // Custom Promoted Label / Annotation Columns (`F-03.5`, `T4-60`)
        for lbl_key in custom_label_cols {
            let col_id = format!("label:{lbl_key}");
            let header_label = if let Some(ann) = lbl_key
                .strip_prefix("ann:")
                .or_else(|| lbl_key.strip_prefix("annotation:"))
            {
                format!("ann:{ann}")
            } else {
                format!("lbl:{lbl_key}")
            };
            cols.push(auto_flex_col(col_id, header_label, 1.0, 78.0).sortable());
        }
    }

    if jp_open {
        cols.push(auto_flex_col("jsonpath_val", "JSONPath", 1.3, 100.0));
    }

    cols.push(
        auto_flex_col("status", tr(lang, "col.status"), 0.95, 96.0)
            .max(220.0)
            .sortable(),
    );
    cols.push(
        compact_fixed_col("age", tr(lang, "col.age"), 70.0, 52.0)
            .align(Align::End)
            .sortable(),
    );
    if !sweep_mode && kind_name == "Event" {
        cols.push(compact_fixed_col("event_actions", "", 124.0, 108.0).align(Align::End));
    }

    cols
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{
        AppConfig, ClusterId, CoreCommand, CoreEvent, HealthLevel, NamespaceScope, PlatformProfile,
        ResourceKindRef, ResourceUid,
    };
    use serde_json::json;

    fn mk_pod(name: &str, uid: &str, summary: Option<serde_json::Value>) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::from("dev"),
                kind: ResourceKindRef::pod(),
                namespace: Some("default".to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::from(uid),
            },
            resource_version: "1".to_owned(),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((1, 1)),
            summary_json: summary.map(std::sync::Arc::new),
            ..Default::default()
        }
    }

    #[test]
    fn extract_pod_containers_classifies_all_states_and_init_containers() {
        let pod = mk_pod(
            "api-0",
            "p0",
            Some(json!({
                "status": {
                    "initContainerStatuses": [
                        { "name": "migrate", "ready": true, "state": { "terminated": { "exitCode": 0, "reason": "Completed" } } },
                        { "name": "wait-db", "ready": false, "state": { "waiting": { "reason": "PodInitializing" } } }
                    ],
                    "containerStatuses": [
                        { "name": "app", "ready": true, "state": { "running": {} } },
                        { "name": "sidecar", "ready": false, "state": { "running": {} } },
                        { "name": "broken", "ready": false, "state": { "waiting": { "reason": "CrashLoopBackOff" } } },
                        { "name": "bad-exit", "ready": false, "state": { "terminated": { "exitCode": 137, "reason": "OOMKilled" } } }
                    ]
                }
            })),
        );
        let chips = extract_pod_containers(&pod);
        assert_eq!(chips.len(), 6);
        assert!(chips[0].is_init);
        assert_eq!(chips[0].state, PodContainerStateKind::Completed);
        assert!(
            chips[0]
                .tooltip
                .contains("[init] migrate: Completed (exit 0)")
        );
        assert!(chips[1].is_init);
        assert_eq!(chips[1].state, PodContainerStateKind::Warning);
        assert_eq!(chips[2].state, PodContainerStateKind::RunningReady);
        assert_eq!(chips[3].state, PodContainerStateKind::Warning);
        assert_eq!(chips[4].state, PodContainerStateKind::Error);
        assert!(chips[4].tooltip.contains("CrashLoopBackOff"));
        assert_eq!(chips[5].state, PodContainerStateKind::Error);
        assert!(chips[5].tooltip.contains("exit 137"));
    }

    #[test]
    fn extract_pod_containers_falls_back_to_ready_ratio_and_phase() {
        let mut pod = mk_pod("worker", "p1", None);
        pod.ready_ratio = Some((1, 2));
        pod.status_phase = "CrashLoopBackOff".to_owned();
        pod.health = HealthLevel::Error;
        let chips = extract_pod_containers(&pod);
        assert_eq!(chips.len(), 2);
        assert_eq!(chips[0].state, PodContainerStateKind::RunningReady);
        assert_eq!(chips[1].state, PodContainerStateKind::Error);

        let mut done = mk_pod("job-pod", "p2", None);
        done.ready_ratio = Some((0, 1));
        done.status_phase = "Completed".to_owned();
        let done_chips = extract_pod_containers(&done);
        assert_eq!(done_chips.len(), 1);
        assert_eq!(done_chips[0].state, PodContainerStateKind::Completed);
    }

    #[test]
    fn extract_pod_controller_prefers_controller_true_and_resolves_owner_uids() {
        let rs_key = ObjectKey {
            cluster_id: ClusterId::from("dev"),
            kind: ResourceKindRef {
                group: "apps".to_owned(),
                version: "v1".to_owned(),
                kind: "ReplicaSet".to_owned(),
                plural: "replicasets".to_owned(),
                namespaced: true,
                short_names: vec!["rs".to_owned()],
                category: clustivo_types::ResourceCategory::Workloads,
            },
            namespace: Some("default".to_owned()),
            name: "api-7d9f".to_owned(),
            uid: ResourceUid::from("rs-uid"),
        };
        let mut idx = BTreeMap::new();
        idx.insert(
            ("dev".to_owned(), "rs-uid".to_owned()),
            (rs_key.clone(), "ReplicaSet".to_owned()),
        );

        let pod = mk_pod(
            "api-7d9f-abc",
            "p1",
            Some(json!({
                "metadata": {
                    "ownerReferences": [
                        { "kind": "ConfigMap", "name": "cfg", "uid": "cfg-uid", "controller": false },
                        { "kind": "ReplicaSet", "name": "api-7d9f", "uid": "rs-uid", "controller": true }
                    ]
                }
            })),
        );
        let ctrl = extract_pod_controller(&pod, &idx).expect("controller");
        assert_eq!(ctrl.kind, "ReplicaSet");
        assert_eq!(ctrl.name, "api-7d9f");
        assert_eq!(ctrl.owner_key, Some(rs_key.clone()));

        // Fallback via owner_uids when summary_json omits ownerReferences
        let mut fallback = mk_pod("api-7d9f-def", "p2", None);
        fallback.owner_uids = vec![ResourceUid::from("rs-uid")];
        let fb = extract_pod_controller(&fallback, &idx).expect("owner_uid fallback");
        assert_eq!(fb.kind, "ReplicaSet");
        assert_eq!(fb.owner_key, Some(rs_key));

        // Standalone pod has no controller
        let naked = mk_pod("manual-debug", "p3", None);
        assert!(extract_pod_controller(&naked, &idx).is_none());
    }

    #[test]
    fn bulk_multiselect_works_across_pods_deployments_and_configmaps_with_safety_guard() {
        let cfg = AppConfig {
            global_read_only: false,
            ..Default::default()
        };
        let mut gui = crate::state::GuiState::new(PlatformProfile::default(), cfg);
        let dev = ClusterId::from("dev");
        let prod = ClusterId::from("prod");
        gui.select_cluster_local(dev.clone());

        let mk_key =
            |cid: &ClusterId, kind: ResourceKindRef, ns: &str, name: &str, uid: &str| ObjectKey {
                cluster_id: cid.clone(),
                kind,
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::from(uid),
            };
        let cm_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            plural: "configmaps".to_owned(),
            namespaced: true,
            short_names: vec!["cm".to_owned()],
            category: clustivo_types::ResourceCategory::Config,
        };
        let pods = vec![
            mk_key(&dev, ResourceKindRef::pod(), "default", "p1", "u1"),
            mk_key(&dev, ResourceKindRef::pod(), "default", "p2", "u2"),
            mk_key(&dev, ResourceKindRef::pod(), "default", "p3", "u3"),
        ];

        // Single toggle + Shift-range + select-all toggle
        gui.toggle_table_row_selection(pods[0].clone(), false, false, &pods);
        assert_eq!(gui.table_selected_keys.len(), 1);
        gui.toggle_table_row_selection(pods[2].clone(), true, false, &pods);
        assert_eq!(gui.table_selected_keys.len(), 3);
        gui.toggle_select_all_visible(&pods);
        assert!(gui.table_selected_keys.is_empty());
        gui.toggle_select_all_visible(&pods);
        assert_eq!(gui.table_selected_keys.len(), 3);

        // Namespace change clears selection
        gui.set_namespace_scope(NamespaceScope::Named("payments".to_owned()));
        assert!(gui.table_selected_keys.is_empty());

        // Deployments support both Restart and Delete; ConfigMaps only Delete
        let deps = vec![mk_key(
            &dev,
            ResourceKindRef::deployment(),
            "default",
            "api",
            "d1",
        )];
        gui.toggle_table_row_selection(deps[0].clone(), false, false, &deps);
        assert!(gui.bulk_selection_all_restartable());
        gui.clear_table_selection();

        let cms = vec![mk_key(&dev, cm_kind, "default", "app-cfg", "c1")];
        gui.toggle_table_row_selection(cms[0].clone(), false, false, &cms);
        assert!(!gui.bulk_selection_all_restartable());
        assert!(
            gui.request_bulk_table_action(BulkTableActionKind::Restart)
                .is_err()
        );
        gui.request_bulk_table_action(BulkTableActionKind::Delete)
            .expect("configmap bulk delete modal opens");
        let cmds = gui
            .submit_bulk_table_modal()
            .expect("non-prod submit succeeds");
        assert_eq!(cmds.len(), 1);
        assert!(matches!(cmds[0], CoreCommand::DeleteResource { .. }));

        // Read-only mode blocks bulk delete
        gui.config.global_read_only = true;
        gui.toggle_table_row_selection(pods[0].clone(), false, false, &pods);
        assert!(
            gui.request_bulk_table_action(BulkTableActionKind::Delete)
                .is_err()
        );
        assert!(gui.bulk_table_modal.is_none());

        // Production cluster requires explicit typed cluster confirmation
        gui.config.global_read_only = false;
        gui.config.cluster_overrides.insert(
            prod.clone(),
            clustivo_types::ClusterUserSettings {
                environment: clustivo_types::ClusterEnvironment::Production,
                ..Default::default()
            },
        );
        gui.select_cluster_local(prod.clone());
        let prod_pods = vec![
            mk_key(&prod, ResourceKindRef::pod(), "payments", "pay-1", "pp1"),
            mk_key(&prod, ResourceKindRef::pod(), "payments", "pay-2", "pp2"),
        ];
        gui.toggle_select_all_visible(&prod_pods);
        gui.request_bulk_table_action(BulkTableActionKind::Delete)
            .expect("prod bulk delete opens modal");
        assert!(gui.submit_bulk_table_modal().is_err());
        let expected = gui
            .bulk_table_modal
            .as_ref()
            .unwrap()
            .requires_typed_confirmation
            .clone()
            .expect("prod requires typed confirmation");
        gui.bulk_table_modal.as_mut().unwrap().typed_input = expected;
        let prod_cmds = gui
            .submit_bulk_table_modal()
            .expect("confirmed prod bulk delete passes SafetyGuard");
        assert_eq!(prod_cmds.len(), 2);

        // Partial failure reporting toast
        gui.apply_core_event(CoreEvent::MutationCompleted {
            action: "delete".to_owned(),
            summary: "deleted pay-1".to_owned(),
        });
        gui.apply_core_event(CoreEvent::Error(clustivo_types::AppError::internal(
            "pay-2 conflict",
        )));
        let toast = gui.toasts.last().expect("summary toast");
        assert!(toast.message.contains("1 succeeded, 1 failed"));
    }

    #[test]
    fn sticky_top_tracks_scroll_and_preserves_manual_scroll_down() {
        let mut gui = crate::state::GuiState::new(PlatformProfile::default(), AppConfig::default());
        let cid = ClusterId::from("dev");
        gui.select_cluster_local(cid.clone());
        gui.active_view = crate::state::ActiveView::Workloads;
        gui.active_kind = ResourceKindRef::pod();
        gui.table_pending_scroll_top = false;
        assert!(gui.table_pinned_top);

        // Pod batch while pinned requests scroll-to-top
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            is_reset: false,
            upserts: vec![mk_pod("new-pod", "np1", None)],
            deletes: Vec::new(),
        });
        assert!(gui.table_pending_scroll_top);

        // User scrolls down -> sticky-top pauses
        gui.table_pending_scroll_top = false;
        gui.update_table_scroll_offset(120.0);
        assert!(!gui.table_pinned_top);

        // Subsequent Pod batch MUST NOT yank user back to top
        gui.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid,
            kind: ResourceKindRef::pod(),
            is_reset: false,
            upserts: vec![mk_pod("newer-pod", "np2", None)],
            deletes: Vec::new(),
        });
        assert!(!gui.table_pending_scroll_top);

        // Scrolling manually back near top re-engages sticky-top
        gui.update_table_scroll_offset(2.0);
        assert!(gui.table_pinned_top);
    }

    #[test]
    fn resource_table_columns_enforce_auto_flex_across_all_kinds() {
        const COMPACT_FIXED_IDS: &[&str] = &[
            "select",
            "ready",
            "restarts",
            "cpu",
            "memory",
            "pod_ephemeral",
            "cj_suspend",
            "event_count",
            "age",
            "event_actions",
        ];

        for (kind, namespaced, extras, labels, jp_open) in [
            ("Pod", true, vec![], vec![], false),
            ("Node", false, vec![], vec![], false),
            (
                "Deployment",
                true,
                vec!["REPLICAS".to_owned(), "STRATEGY".to_owned()],
                vec![],
                false,
            ),
            ("StatefulSet", true, vec![], vec![], false),
            ("DaemonSet", true, vec![], vec![], false),
            ("ReplicaSet", true, vec![], vec![], false),
            ("Job", true, vec![], vec![], false),
            ("CronJob", true, vec![], vec![], false),
            ("Service", true, vec![], vec![], false),
            ("Event", true, vec![], vec![], false),
            ("ConfigMap", true, vec![], vec![], false),
            ("Secret", true, vec![], vec![], false),
            ("PersistentVolumeClaim", true, vec![], vec![], false),
            (
                "Widget",
                true,
                vec!["Phase".to_owned(), "Endpoint".to_owned()],
                vec!["app".to_owned()],
                true,
            ),
        ] {
            let cols = resource_table_columns(
                clustivo_types::Language::En,
                kind,
                false,
                false,
                namespaced,
                kind == "Pod",
                &extras,
                &labels,
                jp_open,
            );
            let flex_count = cols.iter().filter(|c| c.flex_weight().is_some()).count();
            assert!(
                flex_count >= 2,
                "kind {kind} must auto-expand at least 2 content columns, got {flex_count}"
            );
            for col in &cols {
                if !COMPACT_FIXED_IDS.contains(&col.id()) {
                    assert!(
                        col.flex_weight().is_some(),
                        "content column `{}` on kind `{kind}` must use auto_flex_col()",
                        col.id()
                    );
                }
            }
        }
    }
}

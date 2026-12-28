//! Complete Round 1 Right Inspector Drawer:
//! - Overview (Triage, Derived Worst-Pod, TLS Cert Expiry card, click-to-copy fields, External Deep Links, Used-By)
//! - Live YAML (`CodeView`/`CodeEditor`, `FindBar`, `Ctrl+s` Save YAML, Side-by-Side OpenAPI v3 Field Docs, 36 YAML Templates `+` launcher)
//! - Diff (`DiffView` + Cross-Resource Drift Diff picker)
//! - Events, Embedded 1/2-Hop Object Ego Map (`F-11.3`), Opt-In Container File Browser (`F-05.7`)
//! - In-Place Secret Editor (UTF-8/Base64 toggle, per-key trash+undo, Copy w/ 30s auto-clear, `PatchSecretData`)
//! - RBAC-gated Actions (Node Cordon/Uncordon/Drain w/ PDB preview, PVC Resize, Rollout Pause/Resume/Rollback,
//!   CronJob Trigger/Suspend, Pod Evict, Set Default IngressClass, SA Kubeconfig Export)
//! - Minimize-to-Dock-Tab (`F-06.2`)

use clustivo_i18n::{MsgKey, format_bytes, format_millicores, tr, tr_fmt, tr_key, tr_key_fmt};
use clustivo_types::{
    CpuMillicores, HealthLevel, ImageFsChangeKind, ImageFsNode, ImageInspectSource,
    KubectlCommandKind, KubectlCommandSpec, LocalDriftStatus, MemoryBytes, ObjectKey,
    OpenApiFieldDoc, OpenApiFormFieldKind, OpenApiFormFieldNode, OpenApiSchemaDoc, PodTriageCause,
    PolicyReportResult, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    TlsCertInfo, TlsCertStatus, YamlTemplateCategory, build_kubectl_command_for_object,
    format_kubectl_command, resolve_node_disk_summary,
};
use rune::{Color, El, Icon, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::diff::DiffView;
use rune_kit::{
    Button, ButtonVariant, CodeEditor, CodeView, Collapsible, ControlSize, ScrollBar,
    SegmentedControl, StateColors, TextInput,
};

use crate::components::{
    IconChromeButton, IconChromeVariant, KpiItem, SafetyPillKind, StatusGlyph,
    classify_status_glyph, empty_state_with_action, kpi_strip, safety_pill, skeleton_bar,
    skeleton_card, status_pill as dual_status_pill,
};
use crate::host::GuiHost;
use crate::state::{
    ActiveView, ConfirmActionKind, DiffSubMode, GuiAction, InspectorPresentationMode, InspectorTab,
    InspectorYamlSubMode, LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES, MinimizedDrawerTab, RbacPerm,
    StructuredResourceForm, derive_workload_name_from_raw_json, effective_status_label,
    expand_external_link_template_full, extract_node_taints, extract_pod_containers,
    extract_yaml_cross_refs, format_utc_hms,
};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, format_record_age, h_divider, kv_row, status_pill,
};

/// Crisp `16x16` monochrome SVG icons local to Inspector (zero emoji / zero font tofu).
static ICON_CLOSE: Icon = Icon {
    name: "clustivo-inspector-close",
    view: 16.0,
    body: r#"<path d="M4 4L12 12M12 4L4 12" stroke="currentColor" stroke-width="1.45" stroke-linecap="round"/>"#,
};
static ICON_BACK: Icon = Icon {
    name: "clustivo-inspector-back",
    view: 16.0,
    body: r#"<path d="M10.2 3.4L5.6 8L10.2 12.6" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_STAR_FILLED: Icon = Icon {
    name: "clustivo-inspector-star-filled",
    view: 16.0,
    body: r#"<path d="M8 2.2L9.8 5.9L13.8 6.5L10.9 9.3L11.6 13.3L8 11.4L4.4 13.3L5.1 9.3L2.2 6.5L6.2 5.9L8 2.2Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" fill="currentColor"/>"#,
};
static ICON_TRASH: Icon = Icon {
    name: "clustivo-inspector-trash",
    view: 16.0,
    body: r#"<path d="M3 4.6H13M6.2 4.6V3.2A1 1 0 0 1 7.2 2.2H8.8A1 1 0 0 1 9.8 3.2V4.6M4.6 4.6L5.2 12.8A1 1 0 0 0 6.2 13.8H9.8A1 1 0 0 0 10.8 12.8L11.4 4.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_EYE_OFF: Icon = Icon {
    name: "clustivo-inspector-eye-off",
    view: 16.0,
    body: r#"<path d="M2.2 8C3.8 5 5.8 3.6 8 3.6C10.2 3.6 12.2 5 13.8 8C12.2 11 10.2 12.4 8 12.4C5.8 12.4 3.8 11 2.2 8Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" fill="none"/><path d="M3 13L13 3" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/>"#,
};
static ICON_FOLDER: Icon = Icon {
    name: "clustivo-inspector-folder",
    view: 16.0,
    body: r#"<path d="M2.2 4.2A1.2 1.2 0 0 1 3.4 3H6.5L7.9 4.7H12.6A1.2 1.2 0 0 1 13.8 5.9V11.8A1.2 1.2 0 0 1 12.6 13H3.4A1.2 1.2 0 0 1 2.2 11.8V4.2Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_FILE: Icon = Icon {
    name: "clustivo-inspector-file",
    view: 16.0,
    body: r#"<path d="M4.2 2.2H9.6L12.6 5.2V12.8A1 1 0 0 1 11.6 13.8H4.2A1 1 0 0 1 3.2 12.8V3.2A1 1 0 0 1 4.2 2.2Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" fill="none"/><path d="M9.4 2.2V5.4H12.6" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_EMPTY_INSPECT: Icon = Icon {
    name: "clustivo-inspector-empty",
    view: 16.0,
    body: r#"<rect x="2.2" y="2.6" width="11.6" height="10.8" rx="1.6" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M9.2 2.6V13.4M4.4 5.8H7.2M4.4 8.2H7.2M4.4 10.6H6.2" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>"#,
};
static ICON_MAP: Icon = Icon {
    name: "clustivo-inspector-map",
    view: 16.0,
    body: r#"<circle cx="8" cy="3.5" r="1.7" stroke="currentColor" stroke-width="1.3" fill="none"/><circle cx="3.5" cy="12" r="1.7" stroke="currentColor" stroke-width="1.3" fill="none"/><circle cx="12.5" cy="12" r="1.7" stroke="currentColor" stroke-width="1.3" fill="none"/><path d="M7.1 5L4.4 10.5M8.9 5L11.6 10.5M5.2 12H10.8" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>"#,
};

/// Compact dual-coded tab strip shared by active resource & draft manifest headers.
fn render_inspector_tab_strip<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key_id: &'static str,
    tabs: &[InspectorTab],
    active_tab: InspectorTab,
    event_count: usize,
    has_warn_events: bool,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut track = row()
        .w_full()
        .min_w(0.0)
        .gap(2.0)
        .padding(2.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .radius(crate::theme::radius::MD)
        .fill(k.c.layer_02)
        .border(
            if theme.high_contrast { 1.5 } else { 1.0 },
            k.c.border_muted,
        );

    for &tab in tabs {
        let active = if tab == InspectorTab::Yaml {
            matches!(
                active_tab,
                InspectorTab::Yaml | InspectorTab::Form | InspectorTab::Diff
            )
        } else {
            active_tab == tab
        };
        let label = match tab {
            InspectorTab::Overview => tr_key(lang, MsgKey::InspectorOverview),
            InspectorTab::Secrets => tr_key(lang, MsgKey::InspectorTabData),
            InspectorTab::Yaml => tr_key(lang, MsgKey::InspectorYaml),
            InspectorTab::Events => tr_key(lang, MsgKey::InspectorEvents),
            InspectorTab::Files => tr_key(lang, MsgKey::InspectorFiles),
            InspectorTab::Layers => tr_key(lang, MsgKey::LayersTabTitle),
            InspectorTab::Actions => tr_key(lang, MsgKey::InspectorActions),
            InspectorTab::Form => tr_key(lang, MsgKey::InspectorForm),
            InspectorTab::Diff => tr_key(lang, MsgKey::InspectorDiff),
            InspectorTab::EgoMap => tr_key(lang, MsgKey::InspectorEgoMap),
        };

        let mut tab_label_row = row()
            .shrink_by(0.0)
            .center_y()
            .gap(4.0)
            .px(8.0)
            .py(4.0)
            .child(
                text(label)
                    .font(if active {
                        k.ty.small_medium
                    } else {
                        k.ty.small
                    })
                    .color(if active {
                        k.c.text_base
                    } else {
                        k.c.text_muted
                    }),
            );
        if tab == InspectorTab::Events && event_count > 0 {
            let badge_cols = if has_warn_events {
                theme.k8s.pending
            } else {
                theme.k8s.neutral
            };
            tab_label_row = tab_label_row.child(
                row()
                    .shrink_by(0.0)
                    .center_y()
                    .px(4.0)
                    .py(1.0)
                    .radius(crate::theme::radius::PILL)
                    .fill(badge_cols.bg)
                    .border(1.0, badge_cols.border)
                    .child(
                        text(event_count.to_string())
                            .font(theme.ty_overline)
                            .color(badge_cols.fg),
                    ),
            );
        }

        let tab_el = col()
            .key(format!("inspector-tab-{tab:?}"))
            .role("tab")
            .label(label)
            .shrink_by(0.0)
            .radius(crate::theme::radius::SM)
            .fill(if active {
                k.c.layer_01
            } else {
                Color::TRANSPARENT
            })
            .border(
                if active { 1.0 } else { 0.0 },
                if active {
                    if theme.high_contrast {
                        k.c.border_strong
                    } else {
                        k.c.border_weak
                    }
                } else {
                    Color::TRANSPARENT
                },
            )
            .focus_ring(2.0, 1.0, k.c.border_focus)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetInspectorTab(tab));
            })
            .child(tab_label_row)
            .child(
                el().w_full()
                    .h(2.0)
                    .radius(1.0)
                    .fill(if active {
                        k.c.text_accent
                    } else {
                        Color::TRANSPARENT
                    })
                    .a11y_hidden(),
            );
        track = track.child(tab_el);
    }

    row()
        .key(key_id)
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .fill(k.c.layer_01)
        .child(track)
}

/// Renders the slim read-only/prod safety indicator badge when locked.
fn render_header_safety_badges<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    cluster_id: Option<&clustivo_types::ClusterId>,
) -> Option<El> {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let lang = ctx.lang;
    let is_prod = gui.is_production(cluster_id);
    let global_ro = gui.config.global_read_only;
    let ro = gui.is_read_only(cluster_id);
    if !is_prod && !ro {
        return None;
    }
    let mut badges = row().gap(4.0).flex_wrap().shrink().min_w(0.0).center_y();
    if is_prod {
        badges = badges.child(safety_pill(
            SafetyPillKind::ProdLocked,
            tr_key(lang, MsgKey::ShellProdBadge),
            theme,
        ));
    }
    if global_ro {
        badges = badges.child(safety_pill(
            SafetyPillKind::GlobalReadOnly,
            tr_key(lang, MsgKey::ShellReadOnlyBadge),
            theme,
        ));
    } else if ro {
        badges = badges.child(safety_pill(
            SafetyPillKind::ClusterReadOnly,
            tr_key(lang, MsgKey::ShellReadOnlyBadge),
            theme,
        ));
    }
    Some(badges)
}

/// Renders a crisp loading skeleton inside the inspector content area.
fn render_loading_skeleton(
    label: &str,
    cards: usize,
    reduced_motion: bool,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let mut box_el = col().w_full().min_w(0.0).gap(crate::theme::spacing::MD);
    for _ in 0..cards {
        box_el = box_el.child(skeleton_card(reduced_motion, theme, label));
    }
    box_el
}

/// Compact inline label paired with a monochrome SVG icon (never emoji).
fn icon_label_row(
    svg: &'static Icon,
    label: impl rune::IntoTextStr,
    color: Color,
    font: rune::TextStyle,
) -> El {
    row()
        .shrink()
        .min_w(0.0)
        .gap(5.0)
        .center_y()
        .child(icon(svg, 13.0).color(color).shrink_by(0.0).a11y_hidden())
        .child(
            text(label)
                .font(font)
                .color(color)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

/// Renders the Right Inspector Drawer body (mounted inside `SplitView::inspector`).
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let Some(key) = gui.inspector.key.clone() else {
        // DR-18: Support Draft-Manifest mode when `+ New Manifest` (StartBlankManifest or
        // InsertYamlTemplate) opens the YAML editor without an existing cluster resource key.
        if gui.inspector.open
            && (gui.inspector.yaml_editing || !gui.inspector.yaml_draft.is_empty())
        {
            let draft_cid = gui
                .active_cluster
                .clone()
                .unwrap_or_else(|| clustivo_types::ClusterId::from("default"));
            let draft_key = ObjectKey {
                cluster_id: draft_cid.clone(),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    plural: "configmaps".to_owned(),
                    namespaced: true,
                    short_names: vec!["cm".to_owned()],
                    category: ResourceCategory::Config,
                },
                namespace: gui
                    .selected_single_namespace()
                    .or_else(|| Some("default".to_owned())),
                name: "new-manifest-draft".to_owned(),
                uid: ResourceUid::new("draft-manifest"),
            };
            let ro = gui.is_read_only(gui.active_cluster.as_ref());
            let is_wide = gui.inspector.presentation == InspectorPresentationMode::WideModal;
            let draft_title = tr_key(lang, MsgKey::InspectorNewManifestDraft);
            let mut draft_row1 = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(draft_title)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(88.0),
                )
                .child(dual_status_pill(
                    draft_title,
                    classify_status_glyph("Pending", HealthLevel::Pending),
                    theme.k8s.pending,
                    theme,
                ));
            if let Some(sb) = render_header_safety_badges(ctx, gui.active_cluster.as_ref()) {
                draft_row1 = draft_row1.child(sb);
            }
            draft_row1 = draft_row1.child(
                row()
                    .gap(2.0)
                    .shrink_by(0.0)
                    .center_y()
                    .child(
                        IconChromeButton::new(
                            "inspector-wide-toggle-btn",
                            if is_wide {
                                &crate::sidebar_icons::ICON_COLLAPSE_MODAL
                            } else {
                                &crate::sidebar_icons::ICON_EXPAND_MODAL
                            },
                            if is_wide {
                                tr_key(lang, MsgKey::InspectorDockSide)
                            } else {
                                tr_key(lang, MsgKey::InspectorExpandModal)
                            },
                            theme,
                        )
                        .box_size(24.0)
                        .icon_size(14.0)
                        .build(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleInspectorWideModal);
                        }),
                    )
                    .child(
                        IconChromeButton::new(
                            "inspector-close-btn",
                            &ICON_CLOSE,
                            tr_key(lang, MsgKey::A11yCloseInspector),
                            theme,
                        )
                        .box_size(24.0)
                        .icon_size(14.0)
                        .build(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CloseInspector);
                        }),
                    ),
            );
            let draft_header = col()
                .key("inspector-draft-header")
                .w_full()
                .min_w(0.0)
                .fill(k.c.layer_01)
                .child(
                    el().w_full()
                        .h(2.0)
                        .fill(theme.k8s.pending.fg)
                        .a11y_hidden(),
                )
                .child(
                    col()
                        .w_full()
                        .min_w(0.0)
                        .px(12.0)
                        .py(7.0)
                        .gap(4.0)
                        .child(draft_row1),
                );
            let draft_tabs = render_inspector_tab_strip(
                ctx,
                "inspector-draft-tabs",
                &[InspectorTab::Yaml, InspectorTab::Diff],
                if gui.inspector.tab == InspectorTab::Diff {
                    InspectorTab::Diff
                } else {
                    InspectorTab::Yaml
                },
                0,
                false,
            );
            let draft_body = if gui.inspector.tab == InspectorTab::Diff {
                render_diff(ctx, &draft_key)
            } else {
                render_yaml(ctx, &draft_key, ro)
            };
            return col()
                .key("inspector-draft-manifest")
                .w_full()
                .h_full()
                .min_w(0.0)
                .min_h(0.0)
                .fill(k.c.bg_deep)
                .child(draft_header)
                .child(draft_tabs)
                .child(h_divider(k.c.border_weak))
                .child(
                    col()
                        .w_full()
                        .grow(1.0)
                        .min_w(0.0)
                        .min_h(0.0)
                        .child(draft_body),
                );
        }
        return col()
            .key("inspector-empty")
            .w_full()
            .h_full()
            .fill(k.c.bg_deep)
            .child(empty_state_with_action(
                Some(&ICON_EMPTY_INSPECT),
                tr_key(lang, MsgKey::InspectorNoSelectionTitle),
                tr_key(lang, MsgKey::InspectorNoSelectionHint),
                Some(tr_key(lang, MsgKey::InspectorNewManifestTitle)),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenNewManifestLauncher);
                }),
            ));
    };

    let record = gui.find_record(&key);
    let status_label = record
        .map(effective_status_label)
        .unwrap_or_else(|| "Loaded".to_owned());
    let status_health = record.map(|r| r.health).unwrap_or(HealthLevel::Unknown);
    let status_glyph = classify_status_glyph(&status_label, status_health);
    let status_colors = record
        .map(|r| theme.status_colors(&status_label, r.health))
        .unwrap_or(theme.k8s.neutral);
    let ro = gui.is_read_only(Some(&key.cluster_id));
    let is_wide = gui.inspector.presentation == InspectorPresentationMode::WideModal;
    let is_pinned = !gui.inspector_click_outside_close;

    // 2-Row Compact Status-Anchored Header:
    // Top 2px semantic status accent bar + Row 1 (Kind + Title + Dual-coded Status Pill + SVG IconChromeButtons)
    // + Row 2 (Compact wrapping segmented tab strip).
    let mut row1 = row()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y();

    if !gui.inspector.back_stack.is_empty() {
        row1 = row1.child(
            IconChromeButton::new(
                "inspector-back-btn",
                &ICON_BACK,
                tr_key(lang, MsgKey::InspectorBack),
                theme,
            )
            .box_size(22.0)
            .icon_size(13.0)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectorNavigateBack);
            }),
        );
    }

    let copy_name = key.name.clone();
    let full_name_help = format!("{} (click to copy)", key.name);
    let is_fav = gui.is_favorite(&key);
    let fav_key = key.clone();
    let mut win_controls = row().gap(1.0).shrink_by(0.0).center_y().child(
        IconChromeButton::new(
            "inspector-favorite-btn",
            if is_fav {
                &ICON_STAR_FILLED
            } else {
                &crate::sidebar_icons::ICON_STAR
            },
            if is_fav {
                tr_key(lang, MsgKey::InspectorFavRemove)
            } else {
                tr_key(lang, MsgKey::InspectorFavAdd)
            },
            theme,
        )
        .box_size(22.0)
        .icon_size(13.0)
        .active(is_fav)
        .build(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleFavoriteResource(fav_key.clone()));
        }),
    );
    if !is_wide {
        win_controls = win_controls.child(
            IconChromeButton::new(
                "inspector-wide-toggle-btn",
                &crate::sidebar_icons::ICON_EXPAND_MODAL,
                tr_key(lang, MsgKey::InspectorExpandModal),
                theme,
            )
            .box_size(22.0)
            .icon_size(13.0)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleInspectorWideModal);
            }),
        );
    }
    win_controls = win_controls
        .child(
            Button::new(tr(lang, "kubectl.copy_as_kubectl"))
                .variant(if gui.inspector.overflow_menu_open {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().inspector.overflow_menu_open =
                        !s.gui().inspector.overflow_menu_open;
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key("inspector-copy-kubectl-btn"),
        )
        .child(
            IconChromeButton::new(
                "inspector-minimize-btn",
                &crate::sidebar_icons::ICON_DOCK_BOTTOM,
                tr_key(lang, MsgKey::A11yMinimizeInspector),
                theme,
            )
            .box_size(22.0)
            .icon_size(13.0)
            .tooltip(tr_key(lang, MsgKey::InspectorMinimizeToDock))
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::MinimizeInspectorToDock);
            }),
        )
        .child(
            IconChromeButton::new(
                "inspector-pin-btn",
                if is_pinned {
                    &crate::sidebar_icons::ICON_PIN_FILLED
                } else {
                    &crate::sidebar_icons::ICON_PIN
                },
                if is_pinned {
                    tr_key(lang, MsgKey::InspectorUnpinDrawer)
                } else {
                    tr_key(lang, MsgKey::InspectorPinDrawer)
                },
                theme,
            )
            .box_size(22.0)
            .icon_size(13.0)
            .variant(if is_pinned {
                IconChromeVariant::Outline
            } else {
                IconChromeVariant::Ghost
            })
            .active(is_pinned)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleInspectorPin);
            }),
        )
        .child(
            IconChromeButton::new(
                "inspector-tear-out-btn",
                &crate::sidebar_icons::ICON_TEAR_OUT,
                tr_key(lang, MsgKey::InspectorTearOut),
                theme,
            )
            .box_size(22.0)
            .icon_size(13.0)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::TearOutCurrentTabToWindow);
            }),
        );
    if !is_wide {
        win_controls = win_controls.child(
            IconChromeButton::new(
                "inspector-close-btn",
                &ICON_CLOSE,
                tr_key(lang, MsgKey::A11yCloseInspector),
                theme,
            )
            .box_size(22.0)
            .icon_size(13.0)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseInspector);
            }),
        );
    }

    row1 = row1
        .child(kind_accent_pill(short_kind_label(&key.kind.kind), theme))
        .child(
            row()
                .role("button")
                .label(format!("{} {}", key.kind.kind, key.name))
                .help(full_name_help)
                .grow(1.0)
                .min_w(64.0)
                .center_y()
                .focus_ring(2.0, 1.0, k.c.border_focus)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: "Name".to_owned(),
                            text: copy_name.clone(),
                            sensitive: false,
                        },
                    );
                })
                .child(
                    text(key.name.clone())
                        .font(if is_wide {
                            theme.ty_page_title
                        } else {
                            theme.ty_section
                        })
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        )
        .child(dual_status_pill(
            &status_label,
            status_glyph,
            status_colors,
            theme,
        ))
        .child(win_controls);

    let mut header = col()
        .key("inspector-header")
        .w_full()
        .min_w(0.0)
        .fill(k.c.layer_01)
        .child(el().w_full().h(2.0).fill(status_colors.fg).a11y_hidden())
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .pt(7.0)
                .pb(5.0)
                .child(row1),
        );
    if gui.inspector.overflow_menu_open {
        header = header
            .child(h_divider(k.c.border_muted))
            .child(render_copy_kubectl_menu(ctx, &key));
    }

    let (event_count, has_warn_events) = count_matching_events(gui, &key);
    let visible_tabs = visible_inspector_tabs(&key.kind.kind);
    let tab_bar = render_inspector_tab_strip(
        ctx,
        "inspector-tabs",
        &visible_tabs,
        gui.inspector.tab,
        event_count,
        has_warn_events,
    );

    let body = match gui.inspector.tab {
        InspectorTab::Overview => render_overview(ctx, &key),
        InspectorTab::Form => render_form(ctx, &key, ro),
        InspectorTab::Yaml => render_yaml(ctx, &key, ro),
        InspectorTab::Diff => render_diff(ctx, &key),
        InspectorTab::Events => render_events(ctx, &key),
        InspectorTab::EgoMap => render_ego_map(ctx, &key),
        InspectorTab::Files => render_file_browser(ctx, &key),
        InspectorTab::Layers => render_layers(ctx, &key),
        InspectorTab::Secrets => render_secrets(ctx, &key, ro),
        InspectorTab::Actions => render_actions(ctx, &key, ro),
    };

    col()
        .key("inspector-drawer")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(header)
        .child(tab_bar)
        .child(h_divider(k.c.border_weak))
        .child(col().w_full().grow(1.0).min_w(0.0).min_h(0.0).child(body))
}

/// Short readable Kind pill label for the compact Inspector header.
#[must_use]
fn short_kind_label(kind: &str) -> &str {
    match kind {
        "Deployment" => "Deploy",
        "StatefulSet" => "Sts",
        "DaemonSet" => "DS",
        "ReplicaSet" => "RS",
        "Service" => "Svc",
        "Ingress" => "Ing",
        "PersistentVolumeClaim" => "PVC",
        "PersistentVolume" => "PV",
        "ConfigMap" => "CM",
        "ServiceAccount" => "SA",
        "HorizontalPodAutoscaler" => "HPA",
        "NetworkPolicy" => "NetPol",
        other => other,
    }
}

/// Crisp tinted Kind badge used in the Inspector header so the resource kind stands out cleanly.
fn kind_accent_pill(label: &str, theme: &crate::theme::ClustivoTheme) -> El {
    let info = theme.kit.c.info;
    row()
        .shrink_by(0.0)
        .center_y()
        .px(7.0)
        .py(2.0)
        .radius(5.0)
        .fill(info.bg)
        .border(1.0, info.border)
        .child(text(label).font(theme.ty_overline).color(info.fg))
}

/// Compact inline clickable reference chip (Node, ServiceAccount, Owner, Image) without Ghost padding shift.
fn inline_link_chip<S: GuiHost>(
    label: &str,
    help: &str,
    accent: bool,
    theme: &crate::theme::ClustivoTheme,
    on_press: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let k = &theme.kit;
    let (bg, border, fg) = if accent {
        (k.c.info.bg, k.c.info.border, k.c.info.fg)
    } else {
        (k.c.layer_02, k.c.border_weak, k.c.text_base)
    };
    row()
        .role("button")
        .label(label)
        .help(help)
        .shrink()
        .min_w(0.0)
        .center_y()
        .gap(4.0)
        .px(7.0)
        .py(2.0)
        .radius(5.0)
        .fill(bg)
        .border(1.0, border)
        .on_press(on_press)
        .child(
            text(label)
                .font(theme.ty_mono_num)
                .color(fg)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

/// Compact metric tile for the Inspector Hero KPI Strip (supports optional micro progress bar).
fn kpi_metric_tile(
    label: &str,
    value: &str,
    sublabel: Option<&str>,
    value_color: Color,
    bar: Option<(f32, Color)>,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let mut tile = col()
        .grow(1.0)
        .min_w(116.0)
        .px(10.0)
        .py(8.0)
        .gap(4.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
        .child(
            text(label)
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(
            text(value)
                .font(theme.ty_section)
                .color(value_color)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    if let Some((frac, bar_col)) = bar {
        let clamped = frac.clamp(0.0, 1.0);
        tile = tile.child(
            row()
                .w_full()
                .h(4.0)
                .radius(2.0)
                .fill(k.c.layer_03)
                .child(
                    el().grow(clamped.max(0.02))
                        .h_full()
                        .radius(2.0)
                        .fill(bar_col)
                        .a11y_hidden(),
                )
                .child(el().grow((1.0 - clamped).max(0.0)).h_full().a11y_hidden()),
        );
    }
    if let Some(sub) = sublabel.filter(|s| !s.is_empty()) {
        tile = tile.child(
            text(sub)
                .font(k.ty.small)
                .color(k.c.text_faint)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    }
    tile
}

/// Clean section container card (`layer_01` + hairline border, zero box-in-box clutter).
fn inspector_section_card(theme: &crate::theme::ClustivoTheme) -> El {
    let k = &theme.kit;
    col()
        .w_full()
        .min_w(0.0)
        .padding(11.0)
        .gap(8.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
}

/// Aligned metadata row inside an Inspector section card supporting arbitrary value elements.
fn meta_kv_el(label: &str, value_el: El, theme: &crate::theme::ClustivoTheme) -> El {
    let k = &theme.kit;
    row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .center_y()
        .py(2.0)
        .child(
            text(label)
                .w(102.0)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink_by(0.0),
        )
        .child(row().grow(1.0).min_w(0.0).center_y().child(value_el))
}

/// Compact monospaced metadata row inside an Inspector section card.
fn meta_kv_mono(label: &str, value: &str, theme: &crate::theme::ClustivoTheme) -> El {
    let k = &theme.kit;
    meta_kv_el(
        label,
        text(value)
            .font(theme.ty_mono_num)
            .color(k.c.text_base)
            .selectable(true)
            .wrap()
            .w_full()
            .min_w(0.0),
        theme,
    )
}

/// UTF-8-safe character-boundary truncation adding `…` when `s` exceeds `max_chars` Unicode scalar values.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => format!("{}…", &s[..byte_idx]),
        None => s.to_owned(),
    }
}

/// Formats an ISO-8601 timestamp (`2026-12-23T08:21:08Z`) into a compact readable UTC stamp.
fn compact_iso_timestamp(ts: &str) -> String {
    let trimmed = ts.trim();
    if let Some((date, time_part)) = trimmed.split_once('T') {
        let hhmmss = time_part
            .trim_end_matches('Z')
            .split('.')
            .next()
            .unwrap_or(time_part);
        if date.len() >= 10 {
            return format!("{} {}Z", &date[5..10], hhmmss);
        }
        return format!("{hhmmss}Z");
    }
    trimmed.to_owned()
}

/// Semantic utilization bar color (accent <70%, pending 70–89%, failed >=90%).
fn util_bar_color(frac: f32, theme: &crate::theme::ClustivoTheme) -> Color {
    if frac >= 0.90 {
        theme.k8s.failed.fg
    } else if frac >= 0.70 {
        theme.k8s.pending.fg
    } else {
        theme.kit.c.text_accent
    }
}

/// Semantic disk utilization bar color (healthy <80%, warning 80–89%, critical >=90%).
fn disk_util_bar_color(frac: f32, theme: &crate::theme::ClustivoTheme) -> Color {
    if frac >= 0.90 {
        theme.k8s.failed.fg
    } else if frac >= 0.80 {
        theme.k8s.pending.fg
    } else {
        theme.k8s.running.fg
    }
}

/// Semantic QoS pill colors for Kubernetes Pod QoS classes.
fn qos_colors(qos: &str, theme: &crate::theme::ClustivoTheme) -> StateColors {
    if qos.eq_ignore_ascii_case("Guaranteed") {
        theme.k8s.running
    } else if qos.eq_ignore_ascii_case("Burstable") {
        theme.kit.c.info
    } else {
        theme.k8s.pending
    }
}

/// Returns the 4–5 smart contextual top-level tabs for `kind` with zero dead-end tabs.
#[must_use]
fn visible_inspector_tabs(kind: &str) -> Vec<InspectorTab> {
    let mut tabs = Vec::with_capacity(5);
    tabs.push(InspectorTab::Overview);
    if kind == "Secret" {
        tabs.push(InspectorTab::Secrets);
    }
    tabs.push(InspectorTab::Yaml);
    tabs.push(InspectorTab::Events);
    if matches!(kind, "Pod" | "PersistentVolumeClaim") {
        tabs.push(InspectorTab::Files);
    }
    if matches!(
        kind,
        "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob"
    ) {
        tabs.push(InspectorTab::Layers);
    }
    tabs.push(InspectorTab::Actions);
    tabs
}

/// Returns `true` when `kind` supports the structured bidirectional Form sub-mode.
#[must_use]
fn supports_structured_form(kind: &str) -> bool {
    matches!(kind, "Deployment" | "Service" | "Ingress" | "ConfigMap")
}

/// Returns `true` when a non-`Secret` resource has an OpenAPI v3 schema bundle for `P1-2`.
#[must_use]
fn supports_openapi_form_sub_mode(kind: &str, openapi_doc: Option<&OpenApiSchemaDoc>) -> bool {
    if clustivo_core::is_excluded_form_kind(kind) {
        return false;
    }
    openapi_doc
        .and_then(|doc| doc.raw_schema_json.as_ref())
        .is_some()
}

/// Renders the `P1-1` `Copy as kubectl` overflow action menu in the Inspector header.
/// Automatically injects active impersonation (`--as=`, `--as-group=`, `--as-uid=`).
fn render_copy_kubectl_menu<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let ctx_name = gui
        .clusters
        .get(&key.cluster_id)
        .map(|cs| cs.entry.context_name.as_str())
        .filter(|s| !s.is_empty());
    let imp_spec = gui.active_impersonation().and_then(|st| st.spec.as_ref());
    let toast_label = tr(lang, "kubectl.copied_toast");

    let mut menu = row()
        .key("inspector-copy-kubectl-menu")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(6.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep);

    if imp_spec.is_some() {
        menu = menu.child(dual_status_pill(
            tr(lang, "kubectl.impersonation_active"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    }

    let entries: [(KubectlCommandKind, bool, &str, &str); 10] = [
        (KubectlCommandKind::Get, false, "kubectl.copy_get", "get"),
        (
            KubectlCommandKind::Get,
            true,
            "kubectl.copy_get_yaml",
            "get-yaml",
        ),
        (
            KubectlCommandKind::Describe,
            false,
            "kubectl.copy_describe",
            "describe",
        ),
        (KubectlCommandKind::Logs, false, "kubectl.copy_logs", "logs"),
        (KubectlCommandKind::Exec, false, "kubectl.copy_exec", "exec"),
        (
            KubectlCommandKind::PortForward,
            false,
            "kubectl.copy_port_forward",
            "port-forward",
        ),
        (
            KubectlCommandKind::Scale,
            false,
            "kubectl.copy_scale",
            "scale",
        ),
        (
            KubectlCommandKind::RolloutRestart,
            false,
            "kubectl.copy_rollout_restart",
            "rollout-restart",
        ),
        (
            KubectlCommandKind::Delete,
            false,
            "kubectl.copy_delete",
            "delete",
        ),
        (KubectlCommandKind::Diff, false, "kubectl.copy_diff", "diff"),
    ];

    for (cmd_kind, is_yaml, label_key, key_suffix) in entries {
        let cmd_text = if is_yaml {
            let resource_kind = if key.kind.plural.trim().is_empty() {
                key.kind.kind.to_ascii_lowercase()
            } else {
                key.kind.plural.to_ascii_lowercase()
            };
            format_kubectl_command(&KubectlCommandSpec {
                kind: KubectlCommandKind::Get,
                context_name: ctx_name.map(str::to_owned),
                resource_kind: Some(resource_kind),
                resource_name: Some(key.name.clone()),
                namespace: key.namespace.clone(),
                output_format: Some("yaml".to_owned()),
                impersonation: imp_spec.cloned(),
                ..KubectlCommandSpec::default()
            })
        } else {
            build_kubectl_command_for_object(cmd_kind, key, ctx_name, imp_spec)
        };
        let label_owned = toast_label.to_owned();
        menu = menu.child(
            Button::new(tr(lang, label_key))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    s.gui_mut().inspector.overflow_menu_open = false;
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: label_owned.clone(),
                            text: cmd_text.clone(),
                            sensitive: false,
                        },
                    );
                })
                .build(k)
                .key(format!("inspector-kubectl-{key_suffix}-btn")),
        );
    }

    menu
}

/// Contextual primary quick actions in Row 2 of the sticky Inspector header (<=4 buttons).
fn render_header_primary_actions<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    record: Option<&ResourceRecord>,
    read_only: bool,
) -> El {
    let gui = ctx.gui;
    let k = &ctx.theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let exec_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, true);
    let pf_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::PortForward, false);
    let mutate_gate =
        gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true);
    let secret_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ReadSecrets, false);
    let write_disabled = read_only || mutate_gate.is_some();

    let mut actions = row().gap(4.0).flex_wrap().shrink().min_w(0.0).center_y();
    match key.kind.kind.as_str() {
        "Pod" => {
            let k_logs = key.clone();
            let k_sh = key.clone();
            let k_pf = key.clone();
            actions = actions
                .child(
                    Button::new(tr(lang, "action.logs"))
                        .variant(ButtonVariant::Outline)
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
                        .key("inspector-hdr-logs-btn"),
                )
                .child(
                    Button::new("Shell")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(exec_gate.is_some())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenTerminalForPod { key: k_sh.clone() });
                        })
                        .build(k)
                        .key("inspector-hdr-shell-btn"),
                )
                .child(
                    Button::new("Forward")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(pf_gate.is_some())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
                        })
                        .build(k)
                        .key("inspector-hdr-pf-btn"),
                );
        }
        "Deployment" | "StatefulSet" | "DaemonSet" => {
            let k_logs = key.clone();
            let k_restart = key.clone();
            actions = actions
                .child(
                    Button::new(tr(lang, "action.logs"))
                        .variant(ButtonVariant::Outline)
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
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "action.restart"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::RolloutRestart {
                                    key: k_restart.clone(),
                                }),
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "action.scale"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Actions));
                        })
                        .build(k),
                );
        }
        "Service" => {
            let k_pf = key.clone();
            let k_int = key.clone();
            actions = actions
                .child(
                    Button::new("Forward")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(pf_gate.is_some())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new("Intercept")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenTrafficInterceptModal(k_int.clone()));
                        })
                        .build(k),
                );
        }
        "Node" => {
            let is_cordoned = record.is_some_and(|r| r.status_phase.contains("SchedulingDisabled"));
            let cid = key.cluster_id.clone();
            let node_name = key.name.clone();
            actions = actions
                .child(
                    Button::new(if is_cordoned {
                        tr(lang, "node.uncordon")
                    } else {
                        tr(lang, "node.cordon")
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestMutation(ConfirmActionKind::CordonNode {
                                cluster_id: cid.clone(),
                                node_name: node_name.clone(),
                                cordon: !is_cordoned,
                            }),
                        );
                    })
                    .build(k),
                )
                .child(
                    Button::new(tr(lang, "node.drain"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Actions));
                            if !s.gui().inspector.drain_dialog.open {
                                dispatch(s, tx, GuiAction::ToggleDrainDialog);
                            }
                        })
                        .build(k),
                );
        }
        "Secret" => {
            let revealed = gui.inspector.secrets_revealed;
            actions = actions
                .child(
                    Button::new(if revealed {
                        tr(lang, "action.hide_secret")
                    } else {
                        tr(lang, "action.reveal_secret")
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(secret_gate.is_some())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Secrets));
                        dispatch(s, tx, GuiAction::ToggleSecretReveal);
                    })
                    .build(k),
                )
                .child(
                    Button::new(tr(lang, "secret.edit"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(read_only || secret_gate.is_some())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Secrets));
                            if !s.gui().inspector.secret_edit_mode {
                                dispatch(s, tx, GuiAction::ToggleSecretEditMode);
                            }
                        })
                        .build(k),
                );
        }
        "CronJob" | "Job" => {
            let k_logs = key.clone();
            actions = actions.child(
                Button::new(tr(lang, "action.logs"))
                    .variant(ButtonVariant::Outline)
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
                    .build(k),
            );
            if key.kind.kind == "CronJob" {
                let k_trig = key.clone();
                actions = actions.child(
                    Button::new(tr(lang, "action.trigger_cronjob"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::TriggerCronJob {
                                    key: k_trig.clone(),
                                }),
                            );
                        })
                        .build(k),
                );
            }
        }
        "IngressClass" => {
            let k_def = key.clone();
            actions = actions.child(
                Button::new(tr(lang, "action.set_default_ingress_class"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestMutation(ConfirmActionKind::SetDefaultIngressClass {
                                key: k_def.clone(),
                            }),
                        );
                    })
                    .build(k),
            );
        }
        "PersistentVolumeClaim" => {
            actions = actions.child(
                Button::new(tr(lang, "pvc.resize"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Actions));
                    })
                    .build(k),
            );
        }
        "Event" => {
            let event_md = record.map(crate::state::format_event_context_markdown);
            actions = actions
                .child(
                    Button::new("Copy Event")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(event_md.is_none())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            if let Some(text) = event_md.clone() {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: "Event".to_owned(),
                                        text,
                                        sensitive: false,
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("inspector-copy-event-btn"),
                )
                .child(
                    Button::new(tr_key(lang, MsgKey::InspectorAskAi))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::AskAiAboutResource);
                        })
                        .build(k)
                        .key("inspector-hdr-ask-ai-btn"),
                );
        }
        kind_other => {
            if supports_structured_form(kind_other) {
                actions = actions.child(
                    Button::new(tr_key(lang, MsgKey::InspectorForm))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetInspectorYamlSubMode(InspectorYamlSubMode::Form),
                            );
                        })
                        .build(k),
                );
            }
            actions = actions.child(
                Button::new(tr_key(lang, MsgKey::InspectorAskAi))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::AskAiAboutResource);
                    })
                    .build(k),
            );
        }
    }
    actions
}

/// Counts Kubernetes events matching `key` and returns `(total_count, has_warning_or_error)`.
fn count_matching_events(gui: &crate::state::GuiState, key: &ObjectKey) -> (usize, bool) {
    let Some(cs) = gui.clusters.get(&key.cluster_id) else {
        return (0, false);
    };
    let mut count = 0usize;
    let mut has_warn = false;
    for ev in cs.resources_by_kind.get("/v1/Event").into_iter().flatten() {
        if event_matches_object(ev, key) {
            count += 1;
            if matches!(ev.health, HealthLevel::Warning | HealthLevel::Error) {
                has_warn = true;
            }
        }
    }
    (count, has_warn)
}

/// Exact UID or `(kind, name)` Event matching (`T4-16`, zero per-event heap allocations).
fn event_matches_object(e: &ResourceRecord, key: &ObjectKey) -> bool {
    if e.key.namespace != key.namespace {
        return false;
    }
    let uid_match = !key.uid.0.is_empty()
        && e.extra_columns
            .get("InvolvedUID")
            .or_else(|| e.extra_columns.get("involvedUid"))
            .or_else(|| e.extra_columns.get("regardingUid"))
            .is_some_and(|u| u == &key.uid.0);
    if uid_match {
        return true;
    }
    let obj_col = e
        .extra_columns
        .get("Object")
        .or_else(|| e.extra_columns.get("InvolvedObject"))
        .or_else(|| e.extra_columns.get("object"))
        .map(String::as_str);
    if let Some(obj) = obj_col {
        if obj == key.name {
            return true;
        }
        return obj.split_once('/').is_some_and(|(k_part, n_part)| {
            k_part.eq_ignore_ascii_case(&key.kind.kind) && n_part == key.name
        });
    }
    e.key
        .name
        .strip_prefix(key.name.as_str())
        .and_then(|rest| rest.strip_prefix('.'))
        .is_some_and(|suffix| !suffix.is_empty() && !suffix.contains('-'))
}

/// Renders a minimized drawer tab inside the Bottom Dock with a 1-click "Open as Drawer" button.
pub fn render_minimized_dock_tab<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    tab: &MinimizedDrawerTab,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let restore_id = tab.id.clone();
    let close_id = tab.id.clone();

    let header = row()
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(6.0)
        .gap(8.0)
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(format!("{} ({})", tab.title, tab.key.display_qualified()))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(spacer())
        .child(
            Button::new(tr(ctx.lang, "inspector.open_as_drawer"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RestoreMinimizedDrawer(restore_id.clone()));
                })
                .build(k)
                .key("minimized-drawer-restore-btn"),
        )
        .child(
            Button::new(tr(ctx.lang, "action.close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseMinimizedDrawer(close_id.clone()));
                })
                .build(k)
                .key("minimized-drawer-close-btn"),
        );

    let snippet = if tab.yaml.is_empty() {
        "Minimized inspector snapshot (click Open as Drawer to expand full inspector).".to_owned()
    } else {
        tab.yaml.clone()
    };

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .padding(8.0)
                .child(
                    CodeView::new(&snippet)
                        .language("yaml")
                        .line_numbers(true)
                        .build(k),
                ),
        )
}

/// Matches TLS certificate entries accurately by `(kind, namespace, name)` (`BUG-12`),
/// supporting both `Secret`/`Certificate` resources and `Ingress` resources (direct match or
/// via `spec.tls[*].secretName`), while never leaking certs onto unrelated kinds sharing a name.
#[must_use]
fn matching_tls_certs<'a>(
    certs: &'a [TlsCertInfo],
    key: &ObjectKey,
    raw_json: Option<&serde_json::Value>,
) -> Vec<&'a TlsCertInfo> {
    let kind = key.kind.kind.as_str();
    if kind.eq_ignore_ascii_case("Secret") || kind.eq_ignore_ascii_case("Certificate") {
        return certs
            .iter()
            .filter(|c| {
                c.key.kind.kind.eq_ignore_ascii_case(kind)
                    && c.key.name == key.name
                    && c.key.namespace == key.namespace
            })
            .collect();
    }
    if kind.eq_ignore_ascii_case("Ingress") {
        let mut referenced_secrets = std::collections::BTreeSet::new();
        if let Some(tls_arr) = raw_json
            .and_then(|v| v.pointer("/spec/tls"))
            .and_then(serde_json::Value::as_array)
        {
            for entry in tls_arr {
                if let Some(sec_name) = entry
                    .get("secretName")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    referenced_secrets.insert(sec_name.to_owned());
                }
            }
        }
        return certs
            .iter()
            .filter(|c| {
                if c.key.namespace != key.namespace {
                    return false;
                }
                (c.key.kind.kind.eq_ignore_ascii_case("Ingress") && c.key.name == key.name)
                    || (c.key.kind.kind.eq_ignore_ascii_case("Secret")
                        && referenced_secrets.contains(&c.key.name))
            })
            .collect();
    }
    Vec::new()
}

/// Renders flat (no nested `card_shell`) TLS certificate summary rows for all matching certs (`BUG-12`).
fn render_tls_cert_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &ObjectKey) -> Option<El> {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let cs = gui.clusters.get(&key.cluster_id)?;
    let certs = matching_tls_certs(&cs.tls_certs, key, gui.inspector.raw_json.as_ref());
    if certs.is_empty() {
        return None;
    }

    let mut out = col()
        .key("inspector-tls-cert-card")
        .w_full()
        .min_w(0.0)
        .gap(8.0);

    for (idx, cert) in certs.into_iter().enumerate() {
        if idx > 0 {
            out = out.child(h_divider(k.c.border_muted));
        }
        let (st_label, st_colors) = match cert.status {
            TlsCertStatus::Valid => ("Valid", theme.k8s.running),
            TlsCertStatus::ExpiringSoon => ("Expiring Soon", theme.k8s.pending),
            TlsCertStatus::Expired => ("Expired", theme.k8s.failed),
            TlsCertStatus::ParseError => ("Parse Error", theme.k8s.failed),
        };
        let days_str = cert
            .days_remaining
            .map(|d| format!("{d}d remaining"))
            .unwrap_or_else(|| "Unknown expiry".to_owned());

        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(st_label, st_colors, theme))
            .child(chip_pill(&days_str, theme));
        if !cert.secret_key.is_empty() {
            hdr = hdr.child(chip_pill(&cert.secret_key, theme));
        }
        if key.kind.kind.eq_ignore_ascii_case("Ingress")
            && cert.key.kind.kind.eq_ignore_ascii_case("Secret")
        {
            hdr = hdr.child(chip_pill(&format!("Secret/{}", cert.key.name), theme));
        }

        let mut item = col().w_full().min_w(0.0).gap(4.0).child(hdr);
        if let Some(err) = cert.error.as_deref().filter(|s| !s.trim().is_empty()) {
            item = item.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(5.0)
                    .radius(5.0)
                    .fill(theme.k8s.failed.bg)
                    .border(1.0, theme.k8s.failed.border)
                    .child(
                        text(err.to_owned())
                            .font(k.ty.small)
                            .color(theme.k8s.failed.fg)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
        if !cert.subject.is_empty() {
            item = item.child(kv_row("Subject", &cert.subject, theme));
        }
        if !cert.issuer.is_empty() {
            item = item.child(kv_row("Issuer", &cert.issuer, theme));
        }
        if !cert.sans.is_empty() {
            let mut san_bar = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
            for san in cert.sans.iter().take(6) {
                san_bar = san_bar.child(chip_pill(san, theme));
            }
            item = item.child(san_bar);
        }
        out = out.child(item);
    }
    Some(out)
}

fn render_overview<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let record = gui.find_record(key);
    let ro = gui.is_read_only(Some(&key.cluster_id));
    let age_str = record
        .map(|r| format_record_age(lang, r.created_at_epoch_ms, ctx.now_ms))
        .unwrap_or_else(|| "—".to_owned());
    let context_str = format!(
        "{} · {} · {age_str}",
        gui.cluster_display_name(&key.cluster_id),
        key.namespace.as_deref().unwrap_or("cluster")
    );
    let mut overview_meta = row()
        .key("inspector-overview-context-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(context_str)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0)
                .min_w(120.0),
        );
    if let Some(sb) = render_header_safety_badges(ctx, Some(&key.cluster_id)) {
        overview_meta = overview_meta.child(sb);
    }
    let overview_actions = render_header_primary_actions(ctx, key, record, ro);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(12.0)
        .gap(10.0)
        .child(overview_meta)
        .child(overview_actions);

    if gui.inspector.raw_json.is_none() && gui.inspector.yaml.is_empty() && record.is_some() {
        content = content.child(render_loading_skeleton(
            tr_key(lang, MsgKey::InspectorLoadingDetails),
            2,
            ctx.reduced_motion,
            theme,
        ));
    }

    // FL-03: Unified GitOps Provenance Breadcrumb (Flux CD / Argo CD / Native Helm)
    if let Some(chain) = &gui.inspector.gitops_provenance
        && !chain.unmanaged
        && !chain.hops.is_empty()
    {
        let tool_badge = match chain.tool {
            clustivo_types::GitOpsProvenanceTool::FluxCd => "Flux CD",
            clustivo_types::GitOpsProvenanceTool::ArgoCd => "Argo CD",
            clustivo_types::GitOpsProvenanceTool::Helm => "Helm",
            clustivo_types::GitOpsProvenanceTool::Unmanaged => "Unmanaged",
        };
        let ro = gui.is_read_only(Some(&key.cluster_id));
        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "gitops.provenance_title"))
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            )
            .child(status_pill(tool_badge, theme.k8s.running, theme));
        if let Some(rev) = &chain.revision {
            hdr = hdr.child(chip_pill(rev, theme));
        }
        if let (Some(rec_key), Some(rec_tool)) = (&chain.reconciler_key, chain.reconciler_tool) {
            let rk = rec_key.clone();
            hdr = hdr.child(spacer()).child(
                Button::new(tr_key(lang, MsgKey::InspectorPullReconcile))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(ro)
                    .help(if ro {
                        "Blocked by Read-Only Lock (SafetyGuard)"
                    } else {
                        "Trigger GitOps reconciliation on managing controller"
                    })
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let action = match rec_tool {
                            clustivo_types::GitOpsTool::FluxKustomization
                            | clustivo_types::GitOpsTool::FluxHelmRelease => {
                                ConfirmActionKind::FluxForceSync { key: rk.clone() }
                            }
                            _ => ConfirmActionKind::GitOpsReconcile {
                                key: rk.clone(),
                                tool: rec_tool,
                            },
                        };
                        dispatch(s, tx, GuiAction::RequestMutation(action));
                    })
                    .build(k)
                    .key("inspector-gitops-reconcile-btn"),
            );
        }

        let mut trail = row()
            .key("inspector-gitops-provenance-trail")
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .flex_wrap()
            .shrink()
            .center_y();
        for (h_idx, hop) in chain.hops.iter().enumerate() {
            if h_idx > 0 {
                trail = trail.child(
                    text("›")
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .shrink_by(0.0),
                );
            }
            let hop_label = match hop.detail.as_deref().filter(|d| !d.is_empty()) {
                Some(det) => format!("{}: {} ({det})", hop.kind, hop.name),
                None => format!("{}: {}", hop.kind, hop.name),
            };
            if let Some(hop_key) = hop.key.clone() {
                trail = trail.child(
                    Button::new(hop_label)
                        .variant(if h_idx + 1 == chain.hops.len() {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: hop_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("inspector-prov-hop-{h_idx}")),
                );
            } else {
                trail = trail.child(chip_pill(&hop_label, theme));
            }
        }

        content = content.child(
            card_shell(theme)
                .key("inspector-gitops-provenance-card")
                .gap(6.0)
                .child(hdr)
                .child(trail),
        );
    }

    // F-23.8 Active Runtime Security Alerts Banner for this Pod/Workload
    if let Some(cs) = gui.clusters.get(&key.cluster_id)
        && let Some(rt) = cs.runtime_security.as_ref()
    {
        let matching_alerts: Vec<_> = rt
            .alerts
            .iter()
            .filter(|al| {
                let ns_ok = match (key.namespace.as_deref(), al.namespace.as_deref()) {
                    (Some(a), Some(b)) => a == b,
                    (None, None) => true,
                    _ => false,
                };
                ns_ok
                    && al.pod_name.as_deref().is_some_and(|pod| {
                        pod == key.name
                            || pod
                                .strip_prefix(&key.name)
                                .is_some_and(|r| r.starts_with('-'))
                    })
            })
            .collect();
        if !matching_alerts.is_empty() {
            let mut alert_banner = col()
                .key("inspector-runtime-alerts-banner")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(6.0)
                .radius(8.0)
                .fill(theme.k8s.failed.bg)
                .border(1.5, theme.k8s.failed.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            &format!(
                                "{} ({})",
                                tr(lang, "runtime_sec.active_alert_badge"),
                                matching_alerts.len()
                            ),
                            theme.k8s.failed,
                            theme,
                        ))
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "runtime_sec.nav"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SetActiveView(ActiveView::RuntimeSecurity),
                                    );
                                    dispatch(s, tx, GuiAction::InspectRuntimeSecurity);
                                })
                                .build(k),
                        ),
                );
            for al in matching_alerts.iter().take(4) {
                let mut detail = format!("[{:?}] {}", al.severity, al.rule_name);
                if let Some(bin) = &al.process_binary {
                    detail.push_str(&format!(" · {bin}"));
                }
                if let Some(act) = &al.action_taken {
                    detail.push_str(&format!(" ({act})"));
                }
                alert_banner = alert_banner.child(
                    text(format!("{detail}: {}", al.message))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            content = content.child(alert_banner);
        }
    }

    // Deterministic Pod Triage Card (`T4-53`: includes Previous Logs quick action)
    if let Some(triage) = &gui.inspector.triage {
        let prev_key = key.clone();
        let live_key = key.clone();
        let cause_label = match triage.cause {
            PodTriageCause::OomKilled => "OOMKilled",
            PodTriageCause::CrashLoopBackOff => "CrashLoopBackOff",
            PodTriageCause::ImagePullBackOff => "ImagePullBackOff",
            PodTriageCause::CreateContainerConfigError => "ConfigError",
            PodTriageCause::Unschedulable => "Unschedulable",
            PodTriageCause::ProbeFailure => "ProbeFailure",
            PodTriageCause::TerminatingStuck => "Terminating",
            PodTriageCause::Healthy => "Healthy",
            PodTriageCause::UnknownFailure => "Failure",
        };
        let mut badge_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(cause_label, theme.k8s.failed, theme));
        if let Some(cname) = &triage.container_name {
            badge_row = badge_row.child(chip_pill(cname, theme));
        }
        if let Some(code) = triage.exit_code {
            badge_row = badge_row.child(chip_pill(&format!("Exit {code}"), theme));
        }

        let mut triage_body = col()
            .grow(1.0)
            .min_w(0.0)
            .padding(11.0)
            .gap(6.0)
            .child(badge_row)
            .child(
                text(triage.headline.clone())
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                text(triage.explanation.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        if !triage.suggested_actions.is_empty() {
            let mut steps_col = col().w_full().min_w(0.0).gap(3.0).pt(2.0);
            for step in &triage.suggested_actions {
                steps_col = steps_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .child(text("→").font(k.ty.small).color(theme.k8s.failed.fg))
                        .child(
                            text(step.clone())
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .wrap()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                );
            }
            triage_body = triage_body.child(steps_col);
        }

        let mut action_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .pt(4.0)
            .child(
                Button::new(tr(lang, "logs.previous"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::StartLogsForKey {
                                key: prev_key.clone(),
                                previous: true,
                            },
                        );
                    })
                    .build(k)
                    .key("inspector-triage-prev-logs-btn"),
            )
            .child(
                Button::new(tr(lang, "action.logs"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::StartLogsForKey {
                                key: live_key.clone(),
                                previous: false,
                            },
                        );
                    })
                    .build(k),
            );
        if triage.cause == PodTriageCause::OomKilled && key.kind.kind == "Pod" {
            let resize_key = key.clone();
            let write_disabled = gui.is_read_only(Some(&key.cluster_id))
                || gui
                    .action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true)
                    .is_some();
            action_row = action_row.child(
                Button::new(tr(lang, "resize.btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenPodResizeModal(resize_key.clone()));
                    })
                    .build(k),
            );
        }
        triage_body = triage_body.child(action_row);

        let triage_card = row()
            .key("inspector-triage-card")
            .w_full()
            .min_w(0.0)
            .radius(8.0)
            .fill(theme.k8s.failed.bg)
            .border(1.0, theme.k8s.failed.border)
            .child(
                el().w(3.0)
                    .radius(2.0)
                    .fill(theme.k8s.failed.fg)
                    .a11y_hidden(),
            )
            .child(triage_body);
        content = content.child(triage_card);
    }

    // BUG-16: Inline PolicyReport Violation Badges & Findings Banner for this object (`F-20.3`)
    if let Some(policy_banner) = render_policy_violations_banner(ctx, key) {
        content = content.child(policy_banner);
    }

    let is_wide = gui.inspector.presentation == InspectorPresentationMode::WideModal;
    let raw_json = gui.inspector.raw_json.as_ref();

    // At-a-Glance Hero KPI Metric Strip (Pod resources/readiness/restarts or Kind-specific KPIs)
    let kpi_strip = render_hero_kpi_strip(ctx, key, record, raw_json);

    // Structured Identity & Metadata Card (kind-aware, zero redundant Name/Namespace)
    let summary_section = render_overview_summary_list(ctx, key, record, raw_json);

    // Structured Conditions Card (`tr(lang, "inspector.conditions")`)
    let conditions_section = render_conditions_strip(ctx, raw_json);

    // Interactive Pod Containers `(ready/total)` OR Workload Derived Health + Pod Template Spec
    let primary_kind_section = render_primary_kind_section(ctx, key, record, raw_json);

    // Pod Startup Latency Waterfall (auto-opened when unhealthy or slow >10s)
    let waterfall_section = render_startup_waterfall_section(ctx, key, record);

    // TLS Cert Section (`BUG-12`, flat inner content inside hairline collapsible — ZERO box-in-box!)
    let tls_section = if let Some(tls_inner) = render_tls_cert_card(ctx, key) {
        Some(flat_collapsible_section(
            ctx,
            "tls_cert",
            tr(lang, "inspector.tls_cert"),
            crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED,
            None,
            tls_inner,
        ))
    } else if key.kind.kind == "Secret" || key.kind.kind == "Ingress" {
        Some(
            inspector_section_card(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr(lang, "inspector.tls_expiry"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(tr(lang, "inspector.inspect_tls_certs"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::InspectTlsCerts);
                            })
                            .build(k)
                            .key("inspector-inspect-tls-btn"),
                    ),
            ),
        )
    } else {
        None
    };

    // Collapsed-by-default Labels & Annotations section (`Labels (N) · Annotations (M)`)
    let labels_ann_section = render_labels_and_annotations_section(ctx, record, raw_json);

    // Relationships section (OwnerReferences + Used By + Open Object Map button)
    let relationships_section = render_relationships_section(ctx, key, raw_json);

    // External Links section (collapsed by default; suppresses fake grafana.local/jaeger.local!)
    let external_links_section = render_external_links_section(ctx, key, record, raw_json);

    if is_wide {
        // Wide Modal Layout: Full-width Hero KPI Strip across top, then balanced 2-Column Split
        // (`46%` Alerts/Triage/Metadata/Conditions/Labels/Relationships | `54%` Containers/Template/Waterfall/Events)
        let mut left_col = content.child(summary_section);
        if let Some(cond) = conditions_section {
            left_col = left_col.child(cond);
        }
        if let Some(tls) = tls_section {
            left_col = left_col.child(tls);
        }
        left_col = left_col
            .child(labels_ann_section)
            .child(relationships_section)
            .child(external_links_section);

        let mut right_col = col().w_full().min_w(0.0).gap(10.0);
        if let Some(primary) = primary_kind_section {
            right_col = right_col.child(primary);
        }
        if let Some(wf) = waterfall_section {
            right_col = right_col.child(wf);
        }
        right_col = right_col.child(render_wide_recent_events_preview(ctx, key));

        let mut wide_outer = col()
            .key("inspector-overview-wide-split")
            .w_full()
            .min_w(0.0)
            .padding(14.0)
            .gap(12.0);
        if let Some(kpi) = kpi_strip {
            wide_outer = wide_outer.child(kpi);
        }
        wide_outer = wide_outer.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(14.0)
                .child(left_col.grow(46.0).min_w(0.0).padding(0.0))
                .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden())
                .child(right_col.grow(54.0).min_w(0.0)),
        );

        col()
            .w_full()
            .grow(1.0)
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(wide_outer)
            .scroll_bar(k)
    } else {
        if let Some(kpi) = kpi_strip {
            content = content.child(kpi);
        }
        content = content.child(summary_section);
        if let Some(cond) = conditions_section {
            content = content.child(cond);
        }
        if let Some(primary) = primary_kind_section {
            content = content.child(primary);
        }
        if let Some(tls) = tls_section {
            content = content.child(tls);
        }
        if let Some(wf) = waterfall_section {
            content = content.child(wf);
        }
        content = content
            .child(labels_ann_section)
            .child(relationships_section)
            .child(external_links_section);

        col()
            .w_full()
            .grow(1.0)
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k)
    }
}

/// Clean framed collapsible section card (`layer_01` + hairline border, zero box-in-box nesting).
/// Supports both `default_open = true` and `default_open = false` using `collapsed_inspector_cards`
/// as a symmetric user-toggle set keyed by `(gvk, card_id)`.
fn flat_collapsible_section<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    card_id: &str,
    title: &str,
    default_open: bool,
    trailing: Option<El>,
    body: El,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let gvk_prefix = ctx
        .gui
        .inspector
        .key
        .as_ref()
        .map(|k_obj| format!("{}/{}", k_obj.kind.api_version(), k_obj.kind.kind))
        .unwrap_or_else(|| "global".to_owned());
    let scoped_id = format!("{gvk_prefix}:{card_id}");
    let toggled = ctx.gui.collapsed_inspector_cards.contains(&scoped_id);
    let open = if default_open { !toggled } else { toggled };

    let mut coll = Collapsible::new(title, open)
        .ghost()
        .control_size(ControlSize::Small)
        .arrow_always()
        .arrow_end()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleInspectorCard(scoped_id.clone()));
        })
        .child(col().w_full().min_w(0.0).pt(8.0).gap(8.0).child(body));
    if let Some(tr_el) = trailing {
        coll = coll.trailing(tr_el);
    }

    col()
        .key(format!("inspector-card-{card_id}"))
        .w_full()
        .min_w(0.0)
        .px(11.0)
        .py(8.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
        .child(coll.build(k))
}

/// At-a-Glance Hero KPI Metric Strip tailored to Pod and every generic Kubernetes resource kind.
fn render_hero_kpi_strip<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> Option<El> {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let mut tiles: Vec<El> = Vec::new();

    match key.kind.kind.as_str() {
        "Pod" => {
            let containers = extract_pod_container_details(raw_json);
            let main_and_sidecar: Vec<_> = containers.iter().filter(|c| c.role != "init").collect();
            let init_cnt = containers.iter().filter(|c| c.role == "init").count();
            let sidecar_cnt = containers.iter().filter(|c| c.role == "sidecar").count();
            let ready_cnt = main_and_sidecar.iter().filter(|c| c.ready).count();
            let total_cnt = main_and_sidecar.len();

            if total_cnt > 0 {
                let mut sub_parts = Vec::new();
                if init_cnt > 0 {
                    sub_parts.push(format!("+{init_cnt} init"));
                }
                if sidecar_cnt > 0 {
                    sub_parts.push(format!("{sidecar_cnt} sidecar"));
                }
                let sub = if sub_parts.is_empty() {
                    if ready_cnt == total_cnt {
                        "All ready".to_owned()
                    } else {
                        format!("{} unready", total_cnt.saturating_sub(ready_cnt))
                    }
                } else {
                    sub_parts.join(" · ")
                };
                let col_ready = if ready_cnt == total_cnt {
                    theme.k8s.running.fg
                } else if ready_cnt == 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.pending.fg
                };
                tiles.push(kpi_metric_tile(
                    "READY",
                    &format!("{ready_cnt} / {total_cnt}"),
                    Some(&sub),
                    col_ready,
                    Some((ready_cnt as f32 / total_cnt.max(1) as f32, col_ready)),
                    theme,
                ));
            } else if let Some(rec) = record
                && let Some((rdy, tot)) = rec.ready_ratio
            {
                let col_ready = if rdy >= tot && tot > 0 {
                    theme.k8s.running.fg
                } else {
                    theme.k8s.pending.fg
                };
                tiles.push(kpi_metric_tile(
                    "READY",
                    &format!("{rdy} / {tot}"),
                    None,
                    col_ready,
                    Some((rdy as f32 / tot.max(1) as f32, col_ready)),
                    theme,
                ));
            }

            let total_restarts = if !containers.is_empty() {
                containers.iter().map(|c| c.restarts).sum::<u64>()
            } else {
                u64::from(record.and_then(|r| r.restarts).unwrap_or(0))
            };
            let last_term_sub = containers.iter().find_map(|c| {
                c.last_termination.as_ref().map(|lt| {
                    if let Some(ec) = lt.exit_code {
                        format!("{} · Exit {ec}", lt.reason)
                    } else {
                        lt.reason.clone()
                    }
                })
            });
            let restart_col = if total_restarts >= 3 {
                theme.k8s.failed.fg
            } else if total_restarts > 0 {
                theme.k8s.pending.fg
            } else {
                k.c.text_base
            };
            tiles.push(kpi_metric_tile(
                "RESTARTS",
                &format!("{total_restarts}↺"),
                last_term_sub.as_deref().or(Some(if total_restarts == 0 {
                    "Clean run"
                } else {
                    "Recent restarts"
                })),
                restart_col,
                None,
                theme,
            ));

            // CPU tile (aggregate container specs as fallback when record requests/limits unset)
            let (spec_cpu_req, spec_cpu_lim, spec_mem_req, spec_mem_lim) =
                sum_pod_container_resources(&containers);
            let cpu_usage = record.and_then(|r| r.cpu_usage_m);
            let cpu_req = record.and_then(|r| r.cpu_request_m).or(spec_cpu_req);
            let cpu_lim = record.and_then(|r| r.cpu_limit_m).or(spec_cpu_lim);
            let cpu_val = cpu_usage
                .map(|u| format_millicores(lang, u))
                .or_else(|| cpu_req.map(|r| format!("req {}", format_millicores(lang, r))))
                .unwrap_or_else(|| "—".to_owned());
            let cpu_bar = match (cpu_usage, cpu_lim.or(cpu_req)) {
                (Some(u), Some(den)) if den > 0 => {
                    let frac = (u as f32 / den as f32).clamp(0.0, 1.0);
                    Some((frac, util_bar_color(frac, theme)))
                }
                _ => None,
            };
            let cpu_sub = match (cpu_req, cpu_lim) {
                (Some(rq), Some(lm)) => format!(
                    "req {} · lim {}",
                    format_millicores(lang, rq),
                    format_millicores(lang, lm)
                ),
                (Some(rq), None) => format!("req {} · no limit", format_millicores(lang, rq)),
                (None, Some(lm)) => format!("lim {}", format_millicores(lang, lm)),
                (None, None) => "No limits set".to_owned(),
            };
            tiles.push(kpi_metric_tile(
                "CPU",
                &cpu_val,
                Some(&cpu_sub),
                cpu_bar.map(|(_, c)| c).unwrap_or(k.c.text_base),
                cpu_bar,
                theme,
            ));

            let mem_usage = record.and_then(|r| r.mem_usage_bytes);
            let mem_req = record.and_then(|r| r.mem_request_bytes).or(spec_mem_req);
            let mem_lim = record.and_then(|r| r.mem_limit_bytes).or(spec_mem_lim);
            let mem_val = mem_usage
                .map(|u| format_bytes(lang, u))
                .or_else(|| mem_req.map(|r| format!("req {}", format_bytes(lang, r))))
                .unwrap_or_else(|| "—".to_owned());
            let mem_bar = match (mem_usage, mem_lim.or(mem_req)) {
                (Some(u), Some(den)) if den > 0 => {
                    let frac = (u as f32 / den as f32).clamp(0.0, 1.0);
                    Some((frac, util_bar_color(frac, theme)))
                }
                _ => None,
            };
            let mem_sub = match (mem_req, mem_lim) {
                (Some(rq), Some(lm)) => {
                    format!(
                        "req {} · lim {}",
                        format_bytes(lang, rq),
                        format_bytes(lang, lm)
                    )
                }
                (Some(rq), None) => format!("req {} · no limit", format_bytes(lang, rq)),
                (None, Some(lm)) => format!("lim {}", format_bytes(lang, lm)),
                (None, None) => "No limits set".to_owned(),
            };
            tiles.push(kpi_metric_tile(
                "MEMORY",
                &mem_val,
                Some(&mem_sub),
                mem_bar.map(|(_, c)| c).unwrap_or(k.c.text_base),
                mem_bar,
                theme,
            ));
        }
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => {
            let desired = raw_json
                .and_then(|v| v.pointer("/spec/replicas"))
                .and_then(serde_json::Value::as_u64)
                .or_else(|| record.and_then(|r| r.ready_ratio.map(|(_, d)| u64::from(d))))
                .unwrap_or(0);
            let ready = raw_json
                .and_then(|v| {
                    v.pointer("/status/readyReplicas")
                        .or_else(|| v.pointer("/status/numberReady"))
                })
                .and_then(serde_json::Value::as_u64)
                .or_else(|| record.and_then(|r| r.ready_ratio.map(|(rd, _)| u64::from(rd))))
                .unwrap_or(0);
            let updated = raw_json
                .and_then(|v| v.pointer("/status/updatedReplicas"))
                .and_then(serde_json::Value::as_u64);
            let unavail = raw_json
                .and_then(|v| v.pointer("/status/unavailableReplicas"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let rep_col = if desired > 0 && ready >= desired && unavail == 0 {
                theme.k8s.running.fg
            } else if ready == 0 && desired > 0 {
                theme.k8s.failed.fg
            } else {
                theme.k8s.pending.fg
            };
            let mut rep_sub = Vec::new();
            if let Some(u) = updated {
                rep_sub.push(format!("{u} updated"));
            }
            if unavail > 0 {
                rep_sub.push(format!("{unavail} unavail"));
            }
            tiles.push(kpi_metric_tile(
                "REPLICAS",
                &format!("{ready} / {desired}"),
                if rep_sub.is_empty() {
                    Some("Ready / Desired")
                } else {
                    None
                }
                .or(Some(rep_sub.join(" · ").as_str())),
                rep_col,
                Some((ready as f32 / desired.max(1) as f32, rep_col)),
                theme,
            ));

            if let Some(rec) = record
                && let Some(derived) = rec.derived_pod_health.as_ref()
            {
                let worst_health = derived
                    .breakdown
                    .first()
                    .map(|b| b.health)
                    .unwrap_or(rec.health);
                let d_col = theme
                    .status_colors(&derived.compact_label(), worst_health)
                    .fg;
                tiles.push(kpi_metric_tile(
                    "POD HEALTH",
                    &derived.compact_label(),
                    Some(&format!(
                        "{}/{} pods ready",
                        derived.ready_pods, derived.total_pods
                    )),
                    d_col,
                    None,
                    theme,
                ));
                let rst_col = if derived.total_restarts >= 5 {
                    theme.k8s.failed.fg
                } else if derived.total_restarts > 0 {
                    theme.k8s.pending.fg
                } else {
                    k.c.text_base
                };
                tiles.push(kpi_metric_tile(
                    "RESTARTS",
                    &format!("{}↺", derived.total_restarts),
                    Some("Across child pods"),
                    rst_col,
                    None,
                    theme,
                ));
            }

            let strategy = raw_json
                .and_then(|v| {
                    v.pointer("/spec/strategy/type")
                        .or_else(|| v.pointer("/spec/updateStrategy/type"))
                })
                .and_then(serde_json::Value::as_str)
                .unwrap_or("RollingUpdate");
            let rev = raw_json
                .and_then(|v| v.pointer("/metadata/annotations/deployment.kubernetes.io~1revision"))
                .and_then(serde_json::Value::as_str);
            let generation = raw_json
                .and_then(|v| v.pointer("/metadata/generation"))
                .and_then(serde_json::Value::as_u64);
            let obs_gen = raw_json
                .and_then(|v| v.pointer("/status/observedGeneration"))
                .and_then(serde_json::Value::as_u64);
            let rollout_sub = match (rev, generation, obs_gen) {
                (Some(r), Some(g), Some(o)) => format!("Rev {r} · Gen {o}/{g}"),
                (Some(r), _, _) => format!("Revision {r}"),
                (None, Some(g), Some(o)) => format!("Gen {o}/{g}"),
                _ => key.kind.api_version(),
            };
            tiles.push(kpi_metric_tile(
                "STRATEGY",
                strategy,
                Some(&rollout_sub),
                k.c.text_base,
                None,
                theme,
            ));
        }
        "Service" => {
            let stype = raw_json
                .and_then(|v| v.pointer("/spec/type"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("ClusterIP");
            let cip = raw_json
                .and_then(|v| v.pointer("/spec/clusterIP"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("—");
            let ports_cnt = raw_json
                .and_then(|v| v.pointer("/spec/ports"))
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            let sel_cnt = raw_json
                .and_then(|v| v.pointer("/spec/selector"))
                .and_then(serde_json::Value::as_object)
                .map_or(0, serde_json::Map::len);
            tiles.push(kpi_metric_tile(
                "TYPE",
                stype,
                None,
                k.c.info.fg,
                None,
                theme,
            ));
            tiles.push(kpi_metric_tile(
                "CLUSTER IP",
                cip,
                None,
                k.c.text_base,
                None,
                theme,
            ));
            tiles.push(kpi_metric_tile(
                "PORTS",
                &ports_cnt.to_string(),
                Some("Exposed mappings"),
                k.c.text_base,
                None,
                theme,
            ));
            tiles.push(kpi_metric_tile(
                "SELECTORS",
                &sel_cnt.to_string(),
                Some("Target match labels"),
                k.c.text_base,
                None,
                theme,
            ));
        }
        "Node" => {
            let node_json = raw_json.or_else(|| record.and_then(|r| r.summary_json.as_deref()));
            let kubelet_stats = ctx
                .gui
                .clusters
                .get(&key.cluster_id)
                .and_then(|cs| cs.kubelet_stats.iter().find(|s| s.node_name == key.name));
            let disk = resolve_node_disk_summary(node_json, kubelet_stats);

            if let Some(rec) = record {
                if let Some(cpu_a) = rec.cpu_limit_m {
                    let cpu_bar = rec.cpu_usage_m.map(|u| {
                        let f = (u as f32 / cpu_a.max(1) as f32).clamp(0.0, 1.0);
                        (f, util_bar_color(f, theme))
                    });
                    let val = rec
                        .cpu_usage_m
                        .map(|u| format_millicores(lang, u))
                        .unwrap_or_else(|| format_millicores(lang, cpu_a));
                    tiles.push(kpi_metric_tile(
                        "CPU",
                        &val,
                        Some(&format!("alloc {}", format_millicores(lang, cpu_a))),
                        cpu_bar.map(|(_, c)| c).unwrap_or(k.c.text_base),
                        cpu_bar,
                        theme,
                    ));
                }
                if let Some(mem_a) = rec.mem_limit_bytes {
                    let mem_bar = rec.mem_usage_bytes.map(|u| {
                        let f = (u as f32 / mem_a.max(1) as f32).clamp(0.0, 1.0);
                        (f, util_bar_color(f, theme))
                    });
                    let val = rec
                        .mem_usage_bytes
                        .map(|u| format_bytes(lang, u))
                        .unwrap_or_else(|| format_bytes(lang, mem_a));
                    tiles.push(kpi_metric_tile(
                        "MEMORY",
                        &val,
                        Some(&format!("alloc {}", format_bytes(lang, mem_a))),
                        mem_bar.map(|(_, c)| c).unwrap_or(k.c.text_base),
                        mem_bar,
                        theme,
                    ));
                }
            }

            // DISK KPI tile: live kubelet `used / total` + semantic bar, or graceful `N/A / total`.
            let disk_tile = match &disk {
                Some(d) => match (d.used_bytes, d.total_bytes, d.used_percent) {
                    (Some(used), Some(total), Some(pct)) => {
                        let frac = (pct / 100.0).clamp(0.0, 1.0);
                        let col = disk_util_bar_color(frac, theme);
                        let sub = match d.available_bytes {
                            Some(avail) => {
                                format!("{pct:.0}% used · {} free", format_bytes(lang, avail))
                            }
                            None => format!("{pct:.0}% used"),
                        };
                        kpi_metric_tile(
                            "DISK",
                            &format!(
                                "{} / {}",
                                format_bytes(lang, used),
                                format_bytes(lang, total)
                            ),
                            Some(&sub),
                            col,
                            Some((frac, col)),
                            theme,
                        )
                    }
                    (_, Some(total), _) => {
                        let basis = if d.ephemeral_allocatable_bytes.is_some() {
                            "Used: N/A · ephemeral alloc"
                        } else {
                            "Used: N/A · ephemeral cap"
                        };
                        kpi_metric_tile(
                            "DISK",
                            &format!("N/A / {}", format_bytes(lang, total)),
                            Some(basis),
                            k.c.text_muted,
                            None,
                            theme,
                        )
                    }
                    _ => kpi_metric_tile(
                        "DISK",
                        "N/A",
                        Some("Used: N/A · stats unavailable"),
                        k.c.text_muted,
                        None,
                        theme,
                    ),
                },
                None => kpi_metric_tile(
                    "DISK",
                    "N/A",
                    Some("Used: N/A"),
                    k.c.text_muted,
                    None,
                    theme,
                ),
            };
            tiles.push(disk_tile.key("inspector-node-disk-kpi"));

            let taint_cnt = extract_node_taints(raw_json).len();
            let pod_alloc = node_json
                .and_then(|v| v.pointer("/status/allocatable/pods"))
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                })
                .filter(|&p| p > 0);
            if let Some(pod_cap) = pod_alloc {
                let pod_count = ctx
                    .gui
                    .clusters
                    .get(&key.cluster_id)
                    .and_then(|cs| {
                        cs.resources_by_kind
                            .get(&ResourceKindRef::pod().canonical_key())
                    })
                    .map(|pods| {
                        pods.iter()
                            .filter(|p| p.node_name.as_deref() == Some(key.name.as_str()))
                            .count() as u64
                    })
                    .unwrap_or(0);
                let frac = (pod_count as f32 / pod_cap as f32).clamp(0.0, 1.0);
                let pod_col = util_bar_color(frac, theme);
                let sub = if taint_cnt == 0 {
                    format!("{:.0}% · Schedulable", frac * 100.0)
                } else {
                    format!("{:.0}% · {taint_cnt} taints", frac * 100.0)
                };
                tiles.push(kpi_metric_tile(
                    "PODS",
                    &format!("{pod_count} / {pod_cap}"),
                    Some(&sub),
                    pod_col,
                    Some((frac, pod_col)),
                    theme,
                ));
            } else {
                let kubelet = node_json
                    .and_then(|v| v.pointer("/status/nodeInfo/kubeletVersion"))
                    .and_then(serde_json::Value::as_str)
                    .or_else(|| {
                        record.and_then(|r| r.extra_columns.get("Version").map(String::as_str))
                    })
                    .unwrap_or("—");
                let sub = if taint_cnt == 0 {
                    "Schedulable".to_owned()
                } else {
                    format!("{taint_cnt} taints")
                };
                tiles.push(kpi_metric_tile(
                    "KUBELET",
                    kubelet,
                    Some(&sub),
                    k.c.info.fg,
                    None,
                    theme,
                ));
            }
        }
        "PersistentVolumeClaim" => {
            let cap = raw_json
                .and_then(|v| v.pointer("/status/capacity/storage"))
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    record.and_then(|r| r.extra_columns.get("Capacity").map(String::as_str))
                })
                .unwrap_or("—");
            let sc = raw_json
                .and_then(|v| v.pointer("/spec/storageClassName"))
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    record.and_then(|r| r.extra_columns.get("StorageClass").map(String::as_str))
                })
                .unwrap_or("default");
            let modes = raw_json
                .and_then(|v| v.pointer("/spec/accessModes"))
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(short_access_mode)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_else(|| "—".to_owned());
            tiles.push(kpi_metric_tile(
                "CAPACITY",
                cap,
                None,
                k.c.info.fg,
                None,
                theme,
            ));
            tiles.push(kpi_metric_tile(
                "STORAGE CLASS",
                sc,
                None,
                k.c.text_base,
                None,
                theme,
            ));
            tiles.push(kpi_metric_tile(
                "ACCESS",
                &modes,
                None,
                k.c.text_base,
                None,
                theme,
            ));
        }
        "ConfigMap" | "Secret" => {
            let data_cnt = raw_json
                .and_then(|v| v.get("data"))
                .and_then(serde_json::Value::as_object)
                .map_or(0, serde_json::Map::len);
            let bin_cnt = raw_json
                .and_then(|v| v.get("binaryData"))
                .and_then(serde_json::Value::as_object)
                .map_or(0, serde_json::Map::len);
            tiles.push(kpi_metric_tile(
                "DATA KEYS",
                &(data_cnt + bin_cnt).to_string(),
                Some(if bin_cnt > 0 {
                    "Includes binary keys"
                } else {
                    "Key-value entries"
                }),
                k.c.info.fg,
                None,
                theme,
            ));
            if key.kind.kind == "Secret" {
                let stype = raw_json
                    .and_then(|v| v.get("type"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Opaque");
                tiles.push(kpi_metric_tile(
                    "TYPE",
                    stype,
                    None,
                    k.c.text_base,
                    None,
                    theme,
                ));
            }
            let used_cnt = ctx.gui.inspector.used_by.len();
            tiles.push(kpi_metric_tile(
                "USED BY",
                &used_cnt.to_string(),
                Some(if used_cnt == 0 {
                    "No references"
                } else {
                    "Active workloads"
                }),
                if used_cnt == 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                },
                None,
                theme,
            ));
        }
        _ => {
            let conds = parse_status_conditions(raw_json);
            let generation = raw_json
                .and_then(|v| v.pointer("/metadata/generation"))
                .and_then(serde_json::Value::as_u64);
            let obs_gen = raw_json
                .and_then(|v| v.pointer("/status/observedGeneration"))
                .and_then(serde_json::Value::as_u64);
            tiles.push(kpi_metric_tile(
                "API VERSION",
                &key.kind.api_version(),
                Some(&key.kind.kind),
                k.c.info.fg,
                None,
                theme,
            ));
            if let Some(g) = generation {
                let gen_txt = match obs_gen {
                    Some(o) => format!("{o} / {g}"),
                    None => g.to_string(),
                };
                let synced = obs_gen.is_none_or(|o| o == g);
                tiles.push(kpi_metric_tile(
                    "GENERATION",
                    &gen_txt,
                    Some(if synced { "Synced" } else { "Reconciling" }),
                    if synced {
                        theme.k8s.running.fg
                    } else {
                        theme.k8s.pending.fg
                    },
                    None,
                    theme,
                ));
            }
            if !conds.is_empty() {
                let ok = conds
                    .iter()
                    .filter(|c| {
                        matches!(
                            c.bucket,
                            ConditionBucket::HealthyPositive | ConditionBucket::InactiveNegative
                        )
                    })
                    .count();
                let total = conds.len();
                let c_col = if ok == total {
                    theme.k8s.running.fg
                } else {
                    theme.k8s.failed.fg
                };
                tiles.push(kpi_metric_tile(
                    "CONDITIONS",
                    &format!("{ok} / {total}"),
                    Some(if ok == total {
                        "All healthy"
                    } else {
                        "Attention needed"
                    }),
                    c_col,
                    Some((ok as f32 / total.max(1) as f32, c_col)),
                    theme,
                ));
            }
        }
    }

    if tiles.is_empty() {
        return None;
    }

    let is_wide = ctx.gui.inspector.presentation == InspectorPresentationMode::WideModal;
    if !is_wide && tiles.len() == 4 {
        let mut iter = tiles.into_iter();
        let (Some(t0), Some(t1), Some(t2), Some(t3)) =
            (iter.next(), iter.next(), iter.next(), iter.next())
        else {
            return None;
        };
        return Some(
            col()
                .key("inspector-kpi-strip")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .child(row().w_full().min_w(0.0).gap(8.0).child(t0).child(t1))
                .child(row().w_full().min_w(0.0).gap(8.0).child(t2).child(t3)),
        );
    }

    let mut strip = row()
        .key("inspector-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink();
    for t in tiles {
        strip = strip.child(t);
    }
    Some(strip)
}

fn short_access_mode(mode: &str) -> &str {
    match mode {
        "ReadWriteOnce" => "RWO",
        "ReadOnlyMany" => "ROX",
        "ReadWriteMany" => "RWX",
        "ReadWriteOncePod" => "RWOP",
        other => other,
    }
}

fn sum_pod_container_resources(
    containers: &[PodContainerDetail],
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut cpu_req = 0u64;
    let mut cpu_lim = 0u64;
    let mut mem_req = 0u64;
    let mut mem_lim = 0u64;
    let mut has_cr = false;
    let mut has_cl = false;
    let mut has_mr = false;
    let mut has_ml = false;

    for c in containers.iter().filter(|c| c.role != "init") {
        if let Some(s) = &c.cpu_req
            && let Ok(m) = CpuMillicores::parse_k8s(s)
        {
            cpu_req = cpu_req.saturating_add(m.as_millicores());
            has_cr = true;
        }
        if let Some(s) = &c.cpu_lim
            && let Ok(m) = CpuMillicores::parse_k8s(s)
        {
            cpu_lim = cpu_lim.saturating_add(m.as_millicores());
            has_cl = true;
        }
        if let Some(s) = &c.mem_req
            && let Ok(b) = MemoryBytes::parse_k8s(s)
        {
            mem_req = mem_req.saturating_add(b.as_bytes());
            has_mr = true;
        }
        if let Some(s) = &c.mem_lim
            && let Ok(b) = MemoryBytes::parse_k8s(s)
        {
            mem_lim = mem_lim.saturating_add(b.as_bytes());
            has_ml = true;
        }
    }

    (
        has_cr.then_some(cpu_req),
        has_cl.then_some(cpu_lim),
        has_mr.then_some(mem_req),
        has_ml.then_some(mem_lim),
    )
}

/// Finds PolicyReport findings targeting `key` (`BUG-16`).
#[must_use]
fn matching_policy_findings<'a>(
    summary: &'a clustivo_types::PolicyReportSummary,
    key: &ObjectKey,
) -> Vec<&'a clustivo_types::PolicyReportFinding> {
    summary
        .findings
        .iter()
        .filter(|f| {
            let Some(t) = f.target.as_ref() else {
                return false;
            };
            if !key.uid.0.is_empty() && !t.uid.0.is_empty() && t.uid == key.uid {
                return true;
            }
            t.kind.kind.eq_ignore_ascii_case(&key.kind.kind)
                && t.name == key.name
                && t.namespace == key.namespace
        })
        .collect()
}

/// Renders inline PolicyReport Fail/Warn badges + top violated rules on Overview (`BUG-16`).
fn render_policy_violations_banner<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
) -> Option<El> {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let summary = gui
        .clusters
        .get(&key.cluster_id)
        .and_then(|cs| cs.policy_reports.as_ref())?;
    let matches = matching_policy_findings(summary, key);
    let violations: Vec<_> = matches
        .into_iter()
        .filter(|f| {
            matches!(
                f.result,
                PolicyReportResult::Fail | PolicyReportResult::Error | PolicyReportResult::Warn
            )
        })
        .collect();
    if violations.is_empty() {
        return None;
    }

    let fail_cnt = violations
        .iter()
        .filter(|f| {
            matches!(
                f.result,
                PolicyReportResult::Fail | PolicyReportResult::Error
            )
        })
        .count();
    let warn_cnt = violations
        .iter()
        .filter(|f| f.result == PolicyReportResult::Warn)
        .count();
    let banner_colors = if fail_cnt > 0 {
        theme.k8s.failed
    } else {
        theme.k8s.pending
    };

    let mut hdr = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    if fail_cnt > 0 {
        hdr = hdr.child(status_pill(
            &format!("Policy Fail: {fail_cnt}"),
            theme.k8s.failed,
            theme,
        ));
    }
    if warn_cnt > 0 {
        hdr = hdr.child(status_pill(
            &format!("Policy Warn: {warn_cnt}"),
            theme.k8s.pending,
            theme,
        ));
    }
    hdr = hdr.child(spacer()).child(
        Button::new(tr(lang, "nav.policy_reports"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveView(ActiveView::PolicyReports));
            })
            .build(k)
            .key("inspector-policy-open-btn"),
    );

    let mut card = col()
        .key("inspector-policy-violations-card")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(5.0)
        .radius(8.0)
        .fill(banner_colors.bg)
        .border(1.0, banner_colors.border)
        .child(hdr);

    for f in violations.iter().take(4) {
        let title = if f.rule.is_empty() {
            f.policy.clone()
        } else {
            format!("{} / {}", f.policy, f.rule)
        };
        let detail = if f.message.trim().is_empty() {
            format!("[{}] {title}", f.source)
        } else {
            format!("[{}] {title}: {}", f.source, f.message)
        };
        card = card.child(
            text(detail)
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    Some(card)
}

/// Structured Identity & Runtime Card replacing raw flat `DescriptionList`.
/// Properly aligns clickable Node/SA chips, shows kind-specific details (Ingress rules,
/// ConfigMap keys, Node taints, CRD spec/status), and puts click-to-copy UID in the header.
fn render_overview_summary_list<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut hdr = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(if key.kind.kind == "Pod" {
                "POD RUNTIME"
            } else {
                "RESOURCE DETAILS"
            })
            .font(theme.ty_overline)
            .color(k.c.text_muted),
        )
        .child(spacer());

    if !key.uid.0.is_empty() {
        let uid_copy = key.uid.0.clone();
        let uid_short = format!("UID {} ⧉", truncate_chars(&key.uid.0, 14));
        hdr = hdr.child(inline_link_chip(
            &uid_short,
            &format!("Copy UID: {}", key.uid.0),
            false,
            theme,
            move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::CopyText {
                        label: "UID".to_owned(),
                        text: uid_copy.clone(),
                        sensitive: false,
                    },
                );
            },
        ));
    }

    let mut rows = col().w_full().min_w(0.0).gap(3.0);

    match key.kind.kind.as_str() {
        "Pod" => {
            if let Some(node_name) = record.and_then(|r| r.node_name.as_deref()).or_else(|| {
                raw_json
                    .and_then(|v| v.pointer("/spec/nodeName"))
                    .and_then(serde_json::Value::as_str)
            }) {
                let node_key = ObjectKey {
                    cluster_id: key.cluster_id.clone(),
                    kind: ResourceKindRef::node(),
                    namespace: None,
                    name: node_name.to_owned(),
                    uid: ResourceUid::new(String::new()),
                };
                rows = rows.child(meta_kv_el(
                    "Node",
                    inline_link_chip(
                        &format!("{node_name} ↗"),
                        &format!("Inspect Node/{node_name}"),
                        true,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: node_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        },
                    ),
                    theme,
                ));
            }

            let pod_ip = record.and_then(|r| r.pod_ip.as_deref()).or_else(|| {
                raw_json
                    .and_then(|v| v.pointer("/status/podIP"))
                    .and_then(serde_json::Value::as_str)
            });
            let host_ip = raw_json
                .and_then(|v| v.pointer("/status/hostIP"))
                .and_then(serde_json::Value::as_str);
            if let Some(ip) = pod_ip {
                let mut ip_row = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(ip)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .selectable(true),
                    );
                if let Some(h) = host_ip
                    && !h.is_empty()
                    && h != ip
                {
                    ip_row = ip_row.child(chip_pill(&format!("Host {h}"), theme));
                }
                rows = rows.child(meta_kv_el(tr(lang, "col.ip"), ip_row, theme));
            }

            if let Some(qos) = raw_json
                .and_then(|v| v.pointer("/status/qosClass"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_el(
                    "QoS Class",
                    status_pill(qos, qos_colors(qos, theme), theme),
                    theme,
                ));
            }

            if let Some(sa) = raw_json
                .and_then(|v| v.pointer("/spec/serviceAccountName"))
                .and_then(serde_json::Value::as_str)
            {
                let sa_key = resolve_yaml_cross_ref_key(gui, key, "ServiceAccount", sa);
                rows = rows.child(meta_kv_el(
                    "ServiceAccount",
                    inline_link_chip(
                        &format!("{sa} ↗"),
                        &format!("Inspect ServiceAccount/{sa}"),
                        false,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: sa_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        },
                    ),
                    theme,
                ));
            }

            let restart_policy = raw_json
                .and_then(|v| v.pointer("/spec/restartPolicy"))
                .and_then(serde_json::Value::as_str);
            let dns_policy = raw_json
                .and_then(|v| v.pointer("/spec/dnsPolicy"))
                .and_then(serde_json::Value::as_str);
            let prio_class = raw_json
                .and_then(|v| v.pointer("/spec/priorityClassName"))
                .and_then(serde_json::Value::as_str);
            if restart_policy.is_some() || dns_policy.is_some() || prio_class.is_some() {
                let mut pol_chips = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                if let Some(rp) = restart_policy {
                    pol_chips = pol_chips.child(chip_pill(&format!("Restart: {rp}"), theme));
                }
                if let Some(dp) = dns_policy {
                    pol_chips = pol_chips.child(chip_pill(&format!("DNS: {dp}"), theme));
                }
                if let Some(pc) = prio_class {
                    pol_chips = pol_chips.child(chip_pill(pc, theme));
                }
                rows = rows.child(meta_kv_el("Policies", pol_chips, theme));
            }

            if let Some(started) = raw_json
                .and_then(|v| v.pointer("/status/startTime"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono(
                    "Started",
                    &compact_iso_timestamp(started),
                    theme,
                ));
            }
        }
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => {
            if let Some(strategy) = raw_json
                .and_then(|v| {
                    v.pointer("/spec/strategy/type")
                        .or_else(|| v.pointer("/spec/updateStrategy/type"))
                })
                .and_then(serde_json::Value::as_str)
            {
                let mut strategy_chips = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(5.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill(strategy, theme));
                if let Some(surge) = raw_json
                    .and_then(|v| v.pointer("/spec/strategy/rollingUpdate/maxSurge"))
                    .map(|v| v.to_string().trim_matches('"').to_owned())
                {
                    strategy_chips =
                        strategy_chips.child(chip_pill(&format!("maxSurge {surge}"), theme));
                }
                if let Some(unavail) = raw_json
                    .and_then(|v| v.pointer("/spec/strategy/rollingUpdate/maxUnavailable"))
                    .map(|v| v.to_string().trim_matches('"').to_owned())
                {
                    strategy_chips =
                        strategy_chips.child(chip_pill(&format!("maxUnavail {unavail}"), theme));
                }
                rows = rows.child(meta_kv_el("Rollout", strategy_chips, theme));
            }

            if let Some(sel_obj) = raw_json
                .and_then(|v| v.pointer("/spec/selector/matchLabels"))
                .and_then(serde_json::Value::as_object)
                && !sel_obj.is_empty()
            {
                let mut sel_bar = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                for (sk, sv) in sel_obj {
                    if let Some(val) = sv.as_str() {
                        sel_bar = sel_bar.child(chip_pill(&format!("{sk}={val}"), theme));
                    }
                }
                rows = rows.child(meta_kv_el("Selector", sel_bar, theme));
            }

            if let Some(sa) = raw_json
                .and_then(|v| v.pointer("/spec/template/spec/serviceAccountName"))
                .and_then(serde_json::Value::as_str)
            {
                let sa_key = resolve_yaml_cross_ref_key(gui, key, "ServiceAccount", sa);
                rows = rows.child(meta_kv_el(
                    "ServiceAccount",
                    inline_link_chip(
                        &format!("{sa} ↗"),
                        &format!("Inspect ServiceAccount/{sa}"),
                        false,
                        theme,
                        move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: sa_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        },
                    ),
                    theme,
                ));
            }
        }
        "Service" => {
            if let Some(ports) = raw_json
                .and_then(|v| v.pointer("/spec/ports"))
                .and_then(serde_json::Value::as_array)
                && !ports.is_empty()
            {
                let mut p_bar = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                for p in ports {
                    if let Some(port) = p.get("port").and_then(serde_json::Value::as_u64) {
                        let proto = p.get("protocol").and_then(|v| v.as_str()).unwrap_or("TCP");
                        let target = p
                            .get("targetPort")
                            .map(|t| t.to_string().trim_matches('"').to_owned())
                            .unwrap_or_else(|| port.to_string());
                        let pname = p.get("name").and_then(serde_json::Value::as_str);
                        let lbl = match pname {
                            Some(n) if !n.is_empty() => format!("{n}: {port}→{target}/{proto}"),
                            _ => format!("{port}→{target}/{proto}"),
                        };
                        p_bar = p_bar.child(chip_pill(&lbl, theme));
                    }
                }
                rows = rows.child(meta_kv_el("Ports", p_bar, theme));
            }
            if let Some(aff) = raw_json
                .and_then(|v| v.pointer("/spec/sessionAffinity"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono("Affinity", aff, theme));
            }
            if let Some(sel) = raw_json
                .and_then(|v| v.pointer("/spec/selector"))
                .and_then(serde_json::Value::as_object)
                && !sel.is_empty()
            {
                let mut sel_bar = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                for (sk, sv) in sel {
                    if let Some(val) = sv.as_str() {
                        sel_bar = sel_bar.child(chip_pill(&format!("{sk}={val}"), theme));
                    }
                }
                rows = rows.child(meta_kv_el("Selector", sel_bar, theme));
            }
        }
        "Ingress" => {
            let live_class = raw_json
                .and_then(|v| v.pointer("/spec/ingressClassName"))
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    raw_json
                        .and_then(|v| {
                            v.pointer("/metadata/annotations/kubernetes.io~1ingress.class")
                        })
                        .and_then(serde_json::Value::as_str)
                })
                .unwrap_or("—");
            rows = rows.child(meta_kv_el(
                "IngressClass",
                chip_pill(live_class, theme),
                theme,
            ));
            if let Some(rules) = raw_json
                .and_then(|v| v.pointer("/spec/rules"))
                .and_then(serde_json::Value::as_array)
                && !rules.is_empty()
            {
                let mut rules_col = col().w_full().min_w(0.0).gap(4.0);
                for rule in rules.iter().take(6) {
                    let host = rule
                        .get("host")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("*");
                    if let Some(paths) = rule
                        .pointer("/http/paths")
                        .and_then(serde_json::Value::as_array)
                    {
                        for p in paths.iter().take(4) {
                            let path = p
                                .get("path")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("/");
                            let svc = p
                                .pointer("/backend/service/name")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("—");
                            let port = p
                                .pointer("/backend/service/port/number")
                                .map(|n| n.to_string())
                                .or_else(|| {
                                    p.pointer("/backend/service/port/name")
                                        .and_then(serde_json::Value::as_str)
                                        .map(str::to_owned)
                                })
                                .unwrap_or_default();
                            let dest = if port.is_empty() {
                                svc.to_owned()
                            } else {
                                format!("{svc}:{port}")
                            };
                            rules_col = rules_col.child(
                                row()
                                    .w_full()
                                    .min_w(0.0)
                                    .gap(5.0)
                                    .flex_wrap()
                                    .shrink()
                                    .center_y()
                                    .child(chip_pill(&format!("{host}{path}"), theme))
                                    .child(text("→").font(k.ty.small).color(k.c.text_faint))
                                    .child(
                                        text(dest)
                                            .font(theme.ty_mono_num)
                                            .color(k.c.text_accent)
                                            .truncate()
                                            .shrink()
                                            .min_w(0.0),
                                    ),
                            );
                        }
                    }
                }
                rows = rows.child(meta_kv_el("Routes", rules_col, theme));
            }
        }
        "IngressClass" => {
            if let Some(ctrl) = raw_json
                .and_then(|v| v.pointer("/spec/controller"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono("Controller", ctrl, theme));
            }
            let is_default = raw_json
                .and_then(|v| {
                    v.pointer("/metadata/annotations/ingressclass.kubernetes.io~1is-default-class")
                })
                .and_then(serde_json::Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            rows = rows.child(meta_kv_el(
                "Default Class",
                status_pill(
                    if is_default { "Yes" } else { "No" },
                    if is_default {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                ),
                theme,
            ));
        }
        "Node" => {
            let node_json = raw_json.or_else(|| record.and_then(|r| r.summary_json.as_deref()));
            if let Some(kubelet) = node_json
                .and_then(|v| v.pointer("/status/nodeInfo/kubeletVersion"))
                .and_then(serde_json::Value::as_str)
                .or_else(|| record.and_then(|r| r.extra_columns.get("Version").map(String::as_str)))
            {
                rows = rows.child(meta_kv_mono("Kubelet", kubelet, theme));
            }
            if let Some(os_img) = node_json
                .and_then(|v| v.pointer("/status/nodeInfo/osImage"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono("OS", os_img, theme));
            }
            if let Some(rt) = node_json
                .and_then(|v| v.pointer("/status/nodeInfo/containerRuntimeVersion"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono("Runtime", rt, theme));
            }
            if let Some(kern) = node_json
                .and_then(|v| v.pointer("/status/nodeInfo/kernelVersion"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono("Kernel", kern, theme));
            }
            let taints = extract_node_taints(node_json);
            if !taints.is_empty() {
                let mut t_bar = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                for t in taints.iter().take(6) {
                    let lbl = match &t.value {
                        Some(v) if !v.is_empty() => format!("{}={}:{}", t.key, v, t.effect),
                        _ => format!("{}:{}", t.key, t.effect),
                    };
                    t_bar = t_bar.child(status_pill(&lbl, theme.k8s.pending, theme));
                }
                rows = rows.child(meta_kv_el("Taints", t_bar, theme));
            }
        }
        "PersistentVolumeClaim" => {
            if let Some(vol) = raw_json
                .and_then(|v| v.pointer("/spec/volumeName"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono("Volume", vol, theme));
            }
            if let Some(mode) = raw_json
                .and_then(|v| v.pointer("/spec/volumeMode"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono("VolumeMode", mode, theme));
            }
        }
        "ConfigMap" => {
            if let Some(data) = raw_json
                .and_then(|v| v.get("data"))
                .and_then(serde_json::Value::as_object)
                && !data.is_empty()
            {
                let mut keys_col = col().w_full().min_w(0.0).gap(4.0);
                for (dk, dv) in data.iter().take(6) {
                    let val_str = dv.as_str().unwrap_or("");
                    let size_lbl = format_bytes(lang, val_str.len() as u64);
                    let snippet = val_str.lines().next().unwrap_or("");
                    let compact_snip = truncate_chars(snippet, 42);
                    keys_col = keys_col.child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(chip_pill(dk, theme))
                            .child(chip_pill(&size_lbl, theme))
                            .child(
                                text(compact_snip)
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    );
                }
                rows = rows.child(meta_kv_el("Data Keys", keys_col, theme));
            }
        }
        "CronJob" | "Job" => {
            if let Some(sched) = raw_json
                .and_then(|v| v.pointer("/spec/schedule"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_el("Schedule", chip_pill(sched, theme), theme));
            }
            if let Some(susp) = raw_json
                .and_then(|v| v.pointer("/spec/suspend"))
                .and_then(serde_json::Value::as_bool)
            {
                rows = rows.child(meta_kv_el(
                    "Suspended",
                    status_pill(
                        if susp { "Paused" } else { "Active" },
                        if susp {
                            theme.k8s.pending
                        } else {
                            theme.k8s.running
                        },
                        theme,
                    ),
                    theme,
                ));
            }
            if let Some(last) = raw_json
                .and_then(|v| v.pointer("/status/lastScheduleTime"))
                .and_then(serde_json::Value::as_str)
            {
                rows = rows.child(meta_kv_mono(
                    "Last Run",
                    &compact_iso_timestamp(last),
                    theme,
                ));
            }
        }
        "Event" => {
            let get_ev = |keys: &[&str]| -> Option<String> {
                if let Some(rec) = record
                    && let Some(v) = keys
                        .iter()
                        .find_map(|k| rec.extra_columns.get(*k).map(String::as_str))
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                {
                    return Some(v.to_owned());
                }
                None
            };
            let ev_type = get_ev(&["Type", "type"])
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.get("type"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .or_else(|| record.map(|r| r.status_phase.clone()))
                .unwrap_or_else(|| "—".to_owned());
            let reason = get_ev(&["Reason", "reason"])
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.get("reason"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "—".to_owned());
            let object = get_ev(&[
                "Object",
                "InvolvedObject",
                "object",
                "involvedObject",
                "regarding",
            ])
            .or_else(|| {
                raw_json.and_then(|v| {
                    let obj = v.get("involvedObject").or_else(|| v.get("regarding"))?;
                    let kind = obj.get("kind").and_then(serde_json::Value::as_str)?;
                    let name = obj.get("name").and_then(serde_json::Value::as_str)?;
                    Some(format!("{kind}/{name}"))
                })
            })
            .unwrap_or_else(|| "—".to_owned());
            let count = get_ev(&["Count", "count"])
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.get("count"))
                        .and_then(serde_json::Value::as_i64)
                        .map(|n| n.to_string())
                })
                .unwrap_or_else(|| "1".to_owned());
            let source = get_ev(&["Source", "source", "reportingComponent"])
                .or_else(|| {
                    raw_json.and_then(|v| {
                        v.pointer("/source/component")
                            .or_else(|| v.get("reportingComponent"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    })
                })
                .unwrap_or_else(|| "—".to_owned());
            let first_seen = get_ev(&["FirstSeen", "firstSeen", "firstTimestamp"])
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.get("firstTimestamp").or_else(|| v.get("eventTime")))
                        .and_then(serde_json::Value::as_str)
                        .map(compact_iso_timestamp)
                })
                .unwrap_or_else(|| "—".to_owned());
            let last_seen = get_ev(&["LastSeen", "lastSeen", "lastTimestamp"])
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.get("lastTimestamp").or_else(|| v.get("eventTime")))
                        .and_then(serde_json::Value::as_str)
                        .map(compact_iso_timestamp)
                })
                .unwrap_or_else(|| "—".to_owned());
            let message = get_ev(&["Message", "message", "note"])
                .or_else(|| {
                    raw_json
                        .and_then(|v| v.get("message").or_else(|| v.get("note")))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_default();

            rows = rows
                .child(meta_kv_mono("Type", &ev_type, theme))
                .child(meta_kv_mono("Reason", &reason, theme))
                .child(meta_kv_mono("Object", &object, theme))
                .child(meta_kv_mono("Count", &count, theme))
                .child(meta_kv_mono("Source", &source, theme))
                .child(meta_kv_mono("First Seen", &first_seen, theme))
                .child(meta_kv_mono("Last Seen", &last_seen, theme));
            if !message.is_empty() {
                rows = rows.child(
                    col()
                        .w_full()
                        .min_w(0.0)
                        .pt(4.0)
                        .gap(2.0)
                        .child(
                            text("Message")
                                .font(theme.ty_overline)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text(message)
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                );
            }
        }
        _ => {
            // Generic / CRD auto-extracted scalar Spec & Status summary rows
            if let Some(spec_obj) = raw_json
                .and_then(|v| v.get("spec"))
                .and_then(serde_json::Value::as_object)
            {
                let mut shown = 0usize;
                for (sk, sv) in spec_obj {
                    if let Some(val) = format_compact_scalar(sv) {
                        rows = rows.child(meta_kv_mono(sk, &val, theme));
                        shown += 1;
                        if shown >= 5 {
                            break;
                        }
                    }
                }
            }
            if let Some(st_obj) = raw_json
                .and_then(|v| v.get("status"))
                .and_then(serde_json::Value::as_object)
            {
                let mut shown = 0usize;
                for (sk, sv) in st_obj {
                    if sk == "conditions" || sk == "observedGeneration" {
                        continue;
                    }
                    if let Some(val) = format_compact_scalar(sv) {
                        rows = rows.child(meta_kv_mono(sk, &val, theme));
                        shown += 1;
                        if shown >= 4 {
                            break;
                        }
                    }
                }
            }
        }
    }

    // Subtle footer line for API Version + Age + Finalizers (if any)
    let age_val = record
        .map(|r| format_record_age(lang, r.created_at_epoch_ms, ctx.now_ms))
        .unwrap_or_else(|| "—".to_owned());
    let mut meta_footer = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .pt(3.0)
        .child(chip_pill(&key.kind.api_version(), theme))
        .child(chip_pill(&format!("Age {age_val}"), theme));
    if let Some(fins) = raw_json
        .and_then(|v| v.pointer("/metadata/finalizers"))
        .and_then(serde_json::Value::as_array)
        && !fins.is_empty()
    {
        meta_footer = meta_footer.child(status_pill(
            &format!("{} finalizer(s)", fins.len()),
            theme.k8s.pending,
            theme,
        ));
    }

    inspector_section_card(theme)
        .key("inspector-summary-list")
        .gap(6.0)
        .child(hdr)
        .child(h_divider(k.c.border_muted))
        .child(rows)
        .child(meta_footer)
}

fn format_compact_scalar(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) if !s.is_empty() => Some(truncate_chars(s, 64)),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Semantic display bucket for a `/status/conditions` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConditionBucket {
    /// Condition is actively failing or occurring (`inverted && True`, or `!inverted && False`).
    ActiveIssue,
    /// Condition status is `Unknown` or unrecognized (needs attention).
    Unknown,
    /// Positive condition is healthy (`!inverted && True`, e.g. `Ready=True`).
    HealthyPositive,
    /// Inverted condition is not occurring (`inverted && False`, e.g. `MemoryPressure=False`).
    InactiveNegative,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedCondition {
    ctype: String,
    status: String,
    reason: String,
    message: String,
    last_transition: String,
    inverted: bool,
    bucket: ConditionBucket,
}

/// Returns true for Kubernetes conditions where `status == "False"` is healthy
/// and `status == "True"` signals an active fault or pressure condition.
fn is_inverted_condition(ctype: &str) -> bool {
    ctype.ends_with("Pressure")
        || ctype.starts_with("Frequent")
        || ctype.ends_with("Problem")
        || ctype.ends_with("Unavailable")
        || ctype.ends_with("Unhealthy")
        || ctype.ends_with("Failure")
        || ctype.ends_with("Full")
        || ctype.ends_with("Deadlock")
        || ctype.ends_with("Corruption")
        || matches!(
            ctype,
            "OutOfDisk"
                | "KernelOops"
                | "ReadonlyFilesystem"
                | "CorruptDockerOverlay2"
                | "Unschedulable"
                | "Degraded"
                | "Stalled"
        )
}

fn classify_condition(ctype: &str, status: &str) -> (bool, ConditionBucket) {
    let inverted = is_inverted_condition(ctype);
    let bucket = if status.eq_ignore_ascii_case("True") {
        if inverted {
            ConditionBucket::ActiveIssue
        } else {
            ConditionBucket::HealthyPositive
        }
    } else if status.eq_ignore_ascii_case("False") {
        if inverted {
            ConditionBucket::InactiveNegative
        } else {
            ConditionBucket::ActiveIssue
        }
    } else {
        ConditionBucket::Unknown
    };
    (inverted, bucket)
}

fn parse_status_conditions(raw_json: Option<&serde_json::Value>) -> Vec<ParsedCondition> {
    let Some(conds) = raw_json
        .and_then(|v| v.pointer("/status/conditions"))
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(conds.len());
    for c in conds {
        let Some(ctype) = c.get("type").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let status = c
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Unknown");
        let reason = c
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let message = c
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let last_transition = c
            .get("lastTransitionTime")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let (inverted, bucket) = classify_condition(ctype, status);
        out.push(ParsedCondition {
            ctype: ctype.to_owned(),
            status: status.to_owned(),
            reason: reason.to_owned(),
            message: message.to_owned(),
            last_transition: last_transition.to_owned(),
            inverted,
            bucket,
        });
    }
    out
}

fn format_condition_tooltip(cond: &ParsedCondition) -> String {
    let mut tip = if cond.reason.is_empty() {
        format!("{} = {}", cond.ctype, cond.status)
    } else {
        format!("{} = {} ({})", cond.ctype, cond.status, cond.reason)
    };
    if !cond.message.is_empty() {
        tip.push('\n');
        tip.push_str(&cond.message);
    }
    if !cond.last_transition.is_empty() {
        tip.push_str("\nLast transition: ");
        tip.push_str(&cond.last_transition);
    }
    tip
}

/// Structured Conditions section prioritizing `Healthy` positive conditions (`Ready = True`)
/// and healthy inactive negative conditions (`MemoryPressure = False`, `DiskPressure = False`)
/// at the top, followed by `Not Met` / active fault / unknown conditions below.
fn render_conditions_strip<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    raw_json: Option<&serde_json::Value>,
) -> Option<El> {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let parsed = parse_status_conditions(raw_json);
    if parsed.is_empty() {
        return None;
    }

    let mut active_issues = Vec::new();
    let mut unknown_conds = Vec::new();
    let mut healthy_positive = Vec::new();
    let mut inactive_negative = Vec::new();

    for cond in parsed {
        match cond.bucket {
            ConditionBucket::ActiveIssue => active_issues.push(cond),
            ConditionBucket::Unknown => unknown_conds.push(cond),
            ConditionBucket::HealthyPositive => healthy_positive.push(cond),
            ConditionBucket::InactiveNegative => inactive_negative.push(cond),
        }
    }

    // Deterministic ordering within every group:
    // - Healthy positive: `Ready` pinned first, then alphabetical by condition type.
    // - Inactive negative, active issues, unknown: alphabetical by condition type.
    healthy_positive.sort_by(|a, b| {
        let a_ready = a.ctype.eq_ignore_ascii_case("Ready");
        let b_ready = b.ctype.eq_ignore_ascii_case("Ready");
        b_ready.cmp(&a_ready).then_with(|| {
            a.ctype
                .to_ascii_lowercase()
                .cmp(&b.ctype.to_ascii_lowercase())
        })
    });
    inactive_negative.sort_by(|a, b| {
        a.ctype
            .to_ascii_lowercase()
            .cmp(&b.ctype.to_ascii_lowercase())
    });
    active_issues.sort_by(|a, b| {
        a.ctype
            .to_ascii_lowercase()
            .cmp(&b.ctype.to_ascii_lowercase())
    });
    unknown_conds.sort_by(|a, b| {
        a.ctype
            .to_ascii_lowercase()
            .cmp(&b.ctype.to_ascii_lowercase())
    });

    let active_count = active_issues.len();
    let unknown_count = unknown_conds.len();
    let issue_count = active_count + unknown_count;
    let healthy_count = healthy_positive.len() + inactive_negative.len();
    let total = issue_count + healthy_count;

    // Header row: overline + immediate health summary badge
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "inspector.conditions"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        )
        .child(spacer());

    if issue_count == 0 {
        header = header.child(status_pill(
            &format!(
                "{} ({total}/{total})",
                tr(lang, "inspector.conditions.all_healthy")
            ),
            theme.k8s.running,
            theme,
        ));
    } else {
        let badge_colors = if active_count > 0 {
            theme.k8s.failed
        } else {
            theme.k8s.pending
        };
        header = header.child(status_pill(
            &format!(
                "{} ({issue_count})",
                tr(lang, "inspector.conditions.active_issues")
            ),
            badge_colors,
            theme,
        ));
        if healthy_count > 0 {
            header = header.child(chip_pill(&format!("{healthy_count}/{total}"), theme));
        }
    }

    let mut section = inspector_section_card(theme)
        .key("inspector-conditions-strip")
        .gap(8.0)
        .child(header);

    // 1. Healthy positive conditions FIRST (`Ready = True`, `PodScheduled = True`, etc.).
    let show_group_labels = issue_count > 0 || !inactive_negative.is_empty();
    if !healthy_positive.is_empty() {
        let mut group = col()
            .key("inspector-conditions-healthy")
            .w_full()
            .min_w(0.0)
            .gap(4.0);
        if show_group_labels {
            group = group.child(
                text(format!(
                    "{} ({})",
                    tr(lang, "inspector.conditions.healthy"),
                    healthy_positive.len()
                ))
                .font(k.ty.small)
                .color(k.c.text_muted),
            );
        }
        let mut chips = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
        for cond in &healthy_positive {
            let chip = row()
                .shrink()
                .min_w(0.0)
                .center_y()
                .gap(5.0)
                .px(7.0)
                .py(2.0)
                .radius(999.0)
                .fill(theme.k8s.running.bg)
                .border(1.0, theme.k8s.running.border)
                .child(
                    el().size(6.0, 6.0)
                        .radius(3.0)
                        .fill(theme.k8s.running.fg)
                        .a11y_hidden(),
                )
                .child(
                    text(&cond.ctype)
                        .font(k.ty.small_medium)
                        .color(theme.k8s.running.fg)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(&cond.status)
                        .font(theme.ty_mono_num)
                        .color(theme.k8s.running.fg)
                        .opacity(0.8),
                )
                .help(format_condition_tooltip(cond));
            chips = chips.child(chip);
        }
        section = section.child(group.child(chips));
    }

    // 2. Healthy inactive negative conditions (`MemoryPressure = False`, `DiskPressure = False`, etc.)
    //    rendered quietly in neutral style below positive `Healthy` chips and above `Not Met` alerts.
    if !inactive_negative.is_empty() {
        let mut group = col()
            .key("inspector-conditions-inactive")
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .child(
                text(format!(
                    "{} ({})",
                    tr(lang, "inspector.conditions.not_occurring"),
                    inactive_negative.len()
                ))
                .font(k.ty.small)
                .color(k.c.text_muted),
            );
        let mut chips = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
        for cond in &inactive_negative {
            let chip = row()
                .shrink()
                .min_w(0.0)
                .center_y()
                .gap(5.0)
                .px(7.0)
                .py(2.0)
                .radius(6.0)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    el().size(6.0, 6.0)
                        .radius(3.0)
                        .border(1.0, k.c.text_muted)
                        .opacity(0.65)
                        .a11y_hidden(),
                )
                .child(
                    text(&cond.ctype)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(&cond.status)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .opacity(0.75),
                )
                .help(format_condition_tooltip(cond));
            chips = chips.child(chip);
        }
        group = group.child(chips);
        section = section.child(group);
    }

    // 3. `Not Met` / Active fault / Unknown conditions placed BELOW healthy conditions.
    if issue_count > 0 {
        let mut issues_col = col()
            .key("inspector-conditions-active")
            .w_full()
            .min_w(0.0)
            .gap(5.0);
        for cond in active_issues.into_iter().chain(unknown_conds) {
            let (badge_label, colors) = match cond.bucket {
                ConditionBucket::Unknown => (
                    tr(lang, "inspector.conditions.state_unknown"),
                    theme.k8s.pending,
                ),
                ConditionBucket::ActiveIssue if cond.inverted => (
                    tr(lang, "inspector.conditions.state_active"),
                    theme.k8s.failed,
                ),
                _ => (
                    tr(lang, "inspector.conditions.state_false"),
                    theme.k8s.failed,
                ),
            };
            let mut top = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(badge_label, colors, theme))
                .child(
                    text(&cond.ctype)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(format!("= {}", cond.status))
                        .font(theme.ty_mono_num)
                        .color(colors.fg),
                );
            if !cond.reason.is_empty() {
                top = top.child(chip_pill(&cond.reason, theme));
            }
            if !cond.last_transition.is_empty() {
                top = top.child(
                    text(compact_iso_timestamp(&cond.last_transition))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_faint),
                );
            }
            let mut body = col()
                .grow(1.0)
                .min_w(0.0)
                .px(9.0)
                .py(7.0)
                .gap(3.0)
                .child(top);
            if !cond.message.is_empty() {
                body = body.child(
                    text(&cond.message)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            let issue_row = row()
                .w_full()
                .min_w(0.0)
                .radius(6.0)
                .fill(colors.bg)
                .border(1.0, colors.border)
                .child(el().w(3.0).radius(2.0).fill(colors.fg).a11y_hidden())
                .child(body)
                .help(format_condition_tooltip(&cond));
            issues_col = issues_col.child(issue_row);
        }
        section = section.child(issues_col);
    }

    Some(section)
}

struct ContainerTermination {
    reason: String,
    exit_code: Option<i64>,
    finished_at: Option<String>,
}

struct ContainerProbe {
    kind: &'static str,
    spec: String,
    timing: Option<String>,
}

struct ContainerMount {
    name: String,
    mount_path: String,
    read_only: bool,
    source_kind: Option<String>,
}

struct ContainerEnvVar {
    name: String,
    value_display: String,
    is_ref: bool,
}

struct PodContainerDetail {
    name: String,
    role: &'static str, // "main" | "sidecar" | "init" | "ephemeral"
    image: String,
    image_pull_policy: Option<String>,
    ready: bool,
    restarts: u64,
    state_label: String,
    state_health: HealthLevel,
    state_detail: Option<String>,
    last_termination: Option<ContainerTermination>,
    ports: Vec<String>,
    cpu_req: Option<String>,
    cpu_lim: Option<String>,
    mem_req: Option<String>,
    mem_lim: Option<String>,
    probes: Vec<ContainerProbe>,
    mounts: Vec<ContainerMount>,
    env_vars: Vec<ContainerEnvVar>,
    env_from: Vec<String>,
}

fn volume_source_kind_map(spec: &serde_json::Value) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Some(vols) = spec.get("volumes").and_then(serde_json::Value::as_array) else {
        return map;
    };
    for v in vols {
        let Some(vname) = v.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let source = if v.get("configMap").is_some() {
            "ConfigMap"
        } else if v.get("secret").is_some() {
            "Secret"
        } else if v.get("persistentVolumeClaim").is_some() {
            "PVC"
        } else if v.get("emptyDir").is_some() {
            "EmptyDir"
        } else if v.get("hostPath").is_some() {
            "HostPath"
        } else if v.get("projected").is_some() {
            "Projected"
        } else if v.get("downwardAPI").is_some() {
            "DownwardAPI"
        } else if v.get("csi").is_some() {
            "CSI"
        } else {
            "Volume"
        };
        map.insert(vname.to_owned(), source.to_owned());
    }
    map
}

fn parse_container_spec_entry(
    c: &serde_json::Value,
    role: &'static str,
    statuses: &std::collections::HashMap<&str, &serde_json::Value>,
    vol_sources: &std::collections::HashMap<String, String>,
) -> Option<PodContainerDetail> {
    let name = c.get("name")?.as_str()?.to_owned();
    let image = c
        .get("image")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("—")
        .to_owned();
    let image_pull_policy = c
        .get("imagePullPolicy")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let st = statuses.get(name.as_str()).copied();
    let ready = st
        .and_then(|s| s.get("ready"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let restarts = st
        .and_then(|s| s.get("restartCount"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let (state_label, state_health, state_detail) =
        if let Some(state_obj) = st.and_then(|s| s.get("state")) {
            if state_obj.get("running").is_some() {
                (
                    if ready {
                        "Running".to_owned()
                    } else {
                        "Running (NotReady)".to_owned()
                    },
                    if ready {
                        HealthLevel::Healthy
                    } else {
                        HealthLevel::Pending
                    },
                    None,
                )
            } else if let Some(w) = state_obj.get("waiting") {
                let reason = w
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Waiting");
                let msg = w
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let h = if reason.contains("CrashLoop")
                    || reason.contains("Err")
                    || reason.contains("Invalid")
                {
                    HealthLevel::Error
                } else {
                    HealthLevel::Pending
                };
                (reason.to_owned(), h, msg)
            } else if let Some(t) = state_obj.get("terminated") {
                let reason = t
                    .get("reason")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Terminated");
                let code = t.get("exitCode").and_then(serde_json::Value::as_i64);
                let msg = t
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| code.map(|ec| format!("Exit code {ec}")));
                let h = if code == Some(0) || reason.eq_ignore_ascii_case("Completed") {
                    HealthLevel::Healthy
                } else {
                    HealthLevel::Error
                };
                (reason.to_owned(), h, msg)
            } else {
                ("Unknown".to_owned(), HealthLevel::Unknown, None)
            }
        } else {
            ("Configured".to_owned(), HealthLevel::Unknown, None)
        };

    let last_termination = st
        .and_then(|s| s.pointer("/lastState/terminated"))
        .map(|t| ContainerTermination {
            reason: t
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Terminated")
                .to_owned(),
            exit_code: t.get("exitCode").and_then(serde_json::Value::as_i64),
            finished_at: t
                .get("finishedAt")
                .and_then(serde_json::Value::as_str)
                .map(compact_iso_timestamp),
        });

    let ports = c
        .get("ports")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    let port = p.get("containerPort")?.as_u64()?;
                    let proto = p.get("protocol").and_then(|v| v.as_str()).unwrap_or("TCP");
                    let pname = p.get("name").and_then(|v| v.as_str());
                    Some(match pname {
                        Some(n) if !n.is_empty() => format!("{port}/{proto} ({n})"),
                        _ => format!("{port}/{proto}"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let cpu_req = c
        .pointer("/resources/requests/cpu")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let cpu_lim = c
        .pointer("/resources/limits/cpu")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mem_req = c
        .pointer("/resources/requests/memory")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mem_lim = c
        .pointer("/resources/limits/memory")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    let mut probes = Vec::new();
    for (label, field) in [
        ("Liveness", "livenessProbe"),
        ("Readiness", "readinessProbe"),
        ("Startup", "startupProbe"),
    ] {
        if let Some(p) = c.get(field) {
            let spec_str = if let Some(http) = p.get("httpGet") {
                let path = http.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                let port = http
                    .get("port")
                    .map(|v| v.to_string().trim_matches('"').to_owned())
                    .unwrap_or_default();
                format!("HTTP :{port}{path}")
            } else if let Some(tcp) = p.get("tcpSocket") {
                let port = tcp
                    .get("port")
                    .map(|v| v.to_string().trim_matches('"').to_owned())
                    .unwrap_or_default();
                format!("TCP :{port}")
            } else if p.get("exec").is_some() {
                "exec".to_owned()
            } else if p.get("grpc").is_some() {
                "gRPC".to_owned()
            } else {
                "configured".to_owned()
            };
            let period = p.get("periodSeconds").and_then(serde_json::Value::as_u64);
            let fail_th = p
                .get("failureThreshold")
                .and_then(serde_json::Value::as_u64);
            let timing = match (period, fail_th) {
                (Some(per), Some(ft)) => Some(format!("{per}s · ×{ft}")),
                (Some(per), None) => Some(format!("{per}s")),
                (None, Some(ft)) => Some(format!("×{ft}")),
                (None, None) => None,
            };
            probes.push(ContainerProbe {
                kind: label,
                spec: spec_str,
                timing,
            });
        }
    }

    let mounts = c
        .get("volumeMounts")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    let vn = m.get("name")?.as_str()?.to_owned();
                    let mp = m.get("mountPath")?.as_str()?.to_owned();
                    let ro = m
                        .get("readOnly")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let source_kind = vol_sources.get(&vn).cloned();
                    Some(ContainerMount {
                        name: vn,
                        mount_path: mp,
                        read_only: ro,
                        source_kind,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let env_vars = c
        .get("env")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    let ename = e.get("name")?.as_str()?.to_owned();
                    if let Some(val) = e.get("value").and_then(serde_json::Value::as_str) {
                        let clipped = truncate_chars(val, 48);
                        Some(ContainerEnvVar {
                            name: ename,
                            value_display: clipped,
                            is_ref: false,
                        })
                    } else if let Some(vf) = e.get("valueFrom") {
                        let ref_desc = if let Some(sr) = vf.get("secretKeyRef") {
                            let sn = sr.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                            let sk = sr.get("key").and_then(|v| v.as_str()).unwrap_or("?");
                            format!("Secret {sn}/{sk}")
                        } else if let Some(cm) = vf.get("configMapKeyRef") {
                            let cn = cm.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                            let ck = cm.get("key").and_then(|v| v.as_str()).unwrap_or("?");
                            format!("ConfigMap {cn}/{ck}")
                        } else if let Some(fp) =
                            vf.pointer("/fieldRef/fieldPath").and_then(|v| v.as_str())
                        {
                            format!("fieldRef:{fp}")
                        } else if let Some(rf) = vf
                            .pointer("/resourceFieldRef/resource")
                            .and_then(|v| v.as_str())
                        {
                            format!("resource:{rf}")
                        } else {
                            "valueFrom".to_owned()
                        };
                        Some(ContainerEnvVar {
                            name: ename,
                            value_display: ref_desc,
                            is_ref: true,
                        })
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let env_from = c
        .get("envFrom")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|ef| {
                    if let Some(cm) = ef.pointer("/configMapRef/name").and_then(|v| v.as_str()) {
                        Some(format!("ConfigMap/{cm}"))
                    } else {
                        ef.pointer("/secretRef/name")
                            .and_then(|v| v.as_str())
                            .map(|sec| format!("Secret/{sec}"))
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    Some(PodContainerDetail {
        name,
        role,
        image,
        image_pull_policy,
        ready,
        restarts,
        state_label,
        state_health,
        state_detail,
        last_termination,
        ports,
        cpu_req,
        cpu_lim,
        mem_req,
        mem_lim,
        probes,
        mounts,
        env_vars,
        env_from,
    })
}

fn extract_pod_container_details(raw_json: Option<&serde_json::Value>) -> Vec<PodContainerDetail> {
    let Some(raw) = raw_json else {
        return Vec::new();
    };
    let Some(spec) = raw.get("spec") else {
        return Vec::new();
    };

    let status_map = |field: &str| -> std::collections::HashMap<&str, &serde_json::Value> {
        raw.pointer(field)
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.get("name").and_then(|n| n.as_str()).map(|n| (n, s)))
                    .collect()
            })
            .unwrap_or_default()
    };
    let main_statuses = status_map("/status/containerStatuses");
    let init_statuses = status_map("/status/initContainerStatuses");
    let ephem_statuses = status_map("/status/ephemeralContainerStatuses");
    let vol_sources = volume_source_kind_map(spec);

    let mut out = Vec::new();
    if let Some(mains) = spec.get("containers").and_then(serde_json::Value::as_array) {
        for c in mains {
            if let Some(det) = parse_container_spec_entry(c, "main", &main_statuses, &vol_sources) {
                out.push(det);
            }
        }
    }
    if let Some(inits) = spec
        .get("initContainers")
        .and_then(serde_json::Value::as_array)
    {
        for c in inits {
            let is_sidecar = c
                .get("restartPolicy")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|rp| rp.eq_ignore_ascii_case("Always"));
            let role = if is_sidecar { "sidecar" } else { "init" };
            if let Some(det) = parse_container_spec_entry(c, role, &init_statuses, &vol_sources) {
                out.push(det);
            }
        }
    }
    if let Some(ephems) = spec
        .get("ephemeralContainers")
        .and_then(serde_json::Value::as_array)
    {
        for c in ephems {
            if let Some(det) =
                parse_container_spec_entry(c, "ephemeral", &ephem_statuses, &vol_sources)
            {
                out.push(det);
            }
        }
    }
    out
}

/// Extracts Pod Template containers from Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, or CronJobs.
fn extract_workload_template_containers(
    raw_json: Option<&serde_json::Value>,
) -> Vec<PodContainerDetail> {
    let Some(raw) = raw_json else {
        return Vec::new();
    };
    let Some(pod_spec) = raw
        .pointer("/spec/template/spec")
        .or_else(|| raw.pointer("/spec/jobTemplate/spec/template/spec"))
    else {
        return Vec::new();
    };
    let empty_statuses = std::collections::HashMap::new();
    let vol_sources = volume_source_kind_map(pod_spec);
    let mut out = Vec::new();
    if let Some(mains) = pod_spec
        .get("containers")
        .and_then(serde_json::Value::as_array)
    {
        for c in mains {
            if let Some(det) = parse_container_spec_entry(c, "main", &empty_statuses, &vol_sources)
            {
                out.push(det);
            }
        }
    }
    if let Some(inits) = pod_spec
        .get("initContainers")
        .and_then(serde_json::Value::as_array)
    {
        for c in inits {
            let is_sidecar = c
                .get("restartPolicy")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|rp| rp.eq_ignore_ascii_case("Always"));
            let role = if is_sidecar { "sidecar" } else { "init" };
            if let Some(det) = parse_container_spec_entry(c, role, &empty_statuses, &vol_sources) {
                out.push(det);
            }
        }
    }
    out
}

/// Renders a structured CPU or Memory allocation mini-card inside an expanded container panel.
fn render_container_resource_box(
    title: &str,
    req: Option<&str>,
    lim: Option<&str>,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let unbounded = lim.is_none();
    col()
        .grow(1.0)
        .min_w(130.0)
        .px(8.0)
        .py(6.0)
        .gap(3.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_muted)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .center_y()
                .child(text(title).font(theme.ty_overline).color(k.c.text_muted))
                .child(spacer())
                .child(if unbounded {
                    text("no limit")
                        .font(k.ty.small)
                        .color(theme.k8s.pending.fg)
                } else {
                    text("bounded").font(k.ty.small).color(k.c.text_faint)
                }),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .child(
                    text(format!("req {}", req.unwrap_or("—")))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base),
                )
                .child(
                    text(format!("lim {}", lim.unwrap_or("—")))
                        .font(theme.ty_mono_num)
                        .color(if unbounded {
                            theme.k8s.pending.fg
                        } else {
                            k.c.text_accent
                        }),
                ),
        )
}

/// Kind-specific primary interactive section: Pod Containers, Workload Derived Health + Pod Template, or Service Quick Ops.
fn render_primary_kind_section<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> Option<El> {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if key.kind.kind == "Pod" {
        let containers = extract_pod_container_details(raw_json);
        let runtime_total = containers.iter().filter(|c| c.role != "init").count();
        let runtime_ready = containers
            .iter()
            .filter(|c| c.role != "init" && c.ready)
            .count();
        let init_cnt = containers.iter().filter(|c| c.role == "init").count();
        let exec_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, true);
        let pf_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::PortForward, false);

        let resize_key = key.clone();
        let intercept_key = key.clone();
        let mut body = col()
            .key("inspector-f20-f23-quick-bar")
            .w_full()
            .min_w(0.0)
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
                        Button::new(tr(lang, "resize.btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenPodResizeModal(resize_key.clone()));
                            })
                            .build(k)
                            .key("inspector-pod-resize-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "intercept.btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::OpenTrafficInterceptModal(intercept_key.clone()),
                                );
                            })
                            .build(k)
                            .key("inspector-traffic-intercept-btn"),
                    ),
            );

        if containers.is_empty() {
            let fallback_names = extract_pod_containers(record, raw_json);
            if !fallback_names.is_empty() {
                let mut pills = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                for cname in fallback_names {
                    pills = pills.child(chip_pill(&cname, theme));
                }
                body = body.child(pills);
            }
        } else {
            for c in containers {
                let expanded = gui.inspector.expanded_containers.contains(&c.name);
                let toggle_name = c.name.clone();
                let logs_key = key.clone();
                let logs_container = c.name.clone();
                let prev_logs_key = key.clone();
                let prev_logs_container = c.name.clone();
                let sh_key = key.clone();
                let state_cols = theme.status_colors(&c.state_label, c.state_health);
                let image_copy = c.image.clone();

                let mut c_hdr = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        row()
                            .role("button")
                            .label(format!("Container {} ({})", c.name, c.state_label))
                            .grow(1.0)
                            .min_w(110.0)
                            .gap(6.0)
                            .center_y()
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ToggleInspectorContainerRow(toggle_name.clone()),
                                );
                            })
                            .child(
                                icon(
                                    if expanded {
                                        &crate::sidebar_icons::ICON_EXPAND
                                    } else {
                                        &crate::sidebar_icons::ICON_COLLAPSE
                                    },
                                    12.0,
                                )
                                .color(k.c.text_faint)
                                .shrink_by(0.0)
                                .a11y_hidden(),
                            )
                            .child(
                                el().size(7.0, 7.0)
                                    .radius(4.0)
                                    .fill(state_cols.fg)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(c.name.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            ),
                    );

                if c.role == "sidecar" {
                    c_hdr = c_hdr.child(status_pill(tr(lang, "pod.role_sidecar"), k.c.info, theme));
                } else if c.role == "init" {
                    c_hdr = c_hdr.child(chip_pill("init", theme));
                } else if c.role == "ephemeral" {
                    c_hdr = c_hdr.child(status_pill("debug", k.c.info, theme));
                }

                c_hdr = c_hdr.child(status_pill(&c.state_label, state_cols, theme));

                if c.restarts > 0 {
                    c_hdr = c_hdr.child(status_pill(
                        &format!("{}↺", c.restarts),
                        if c.restarts >= 3 {
                            theme.k8s.failed
                        } else {
                            theme.k8s.pending
                        },
                        theme,
                    ));
                }

                let mut act_cluster = row().gap(3.0).shrink_by(0.0).center_y().child(
                    Button::new("Logs")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::StartContainerLogs {
                                    key: logs_key.clone(),
                                    container: Some(logs_container.clone()),
                                    previous: false,
                                },
                            );
                        })
                        .build(k),
                );
                if c.restarts > 0 {
                    act_cluster = act_cluster.child(
                        Button::new("Prev")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::StartContainerLogs {
                                        key: prev_logs_key.clone(),
                                        container: Some(prev_logs_container.clone()),
                                        previous: true,
                                    },
                                );
                            })
                            .build(k),
                    );
                }
                if c.role != "init" {
                    act_cluster = act_cluster.child(
                        Button::new("Sh")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(exec_gate.is_some())
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::OpenTerminalForPod {
                                        key: sh_key.clone(),
                                    },
                                );
                            })
                            .build(k),
                    );
                }
                c_hdr = c_hdr.child(act_cluster);

                // Always-visible compact image sub-row with click-to-copy + pull policy badge
                let mut img_sub = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .pl(15.0)
                    .child(
                        row()
                            .role("button")
                            .label(format!("Copy image {}", c.image))
                            .help(format!("{} (click to copy)", c.image))
                            .grow(1.0)
                            .min_w(0.0)
                            .center_y()
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: "Image".to_owned(),
                                        text: image_copy.clone(),
                                        sensitive: false,
                                    },
                                );
                            })
                            .child(
                                text(c.image.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            ),
                    );
                if let Some(policy) = &c.image_pull_policy {
                    img_sub = img_sub.child(chip_pill(policy, theme));
                }

                let mut inner = col()
                    .grow(1.0)
                    .min_w(0.0)
                    .px(9.0)
                    .py(7.0)
                    .gap(6.0)
                    .child(c_hdr)
                    .child(img_sub);

                if expanded {
                    let mut det = col().w_full().min_w(0.0).gap(8.0);

                    // 1. Active Fault / Last Termination Diagnostics callout
                    if c.state_detail.is_some() || c.last_termination.is_some() {
                        let mut diag = col()
                            .w_full()
                            .min_w(0.0)
                            .px(9.0)
                            .py(7.0)
                            .gap(4.0)
                            .radius(6.0)
                            .fill(theme.k8s.failed.bg)
                            .border(1.0, theme.k8s.failed.border);
                        if let Some(lt) = &c.last_termination {
                            let mut lt_row = row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(
                                    text("Last Terminated:")
                                        .font(theme.ty_overline)
                                        .color(theme.k8s.failed.fg),
                                )
                                .child(status_pill(&lt.reason, theme.k8s.failed, theme));
                            if let Some(ec) = lt.exit_code {
                                lt_row = lt_row.child(chip_pill(&format!("Exit {ec}"), theme));
                            }
                            if let Some(fin) = &lt.finished_at {
                                lt_row = lt_row.child(
                                    text(fin.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_muted),
                                );
                            }
                            diag = diag.child(lt_row);
                        }
                        if let Some(msg) = &c.state_detail {
                            diag = diag.child(
                                text(msg.clone())
                                    .font(k.ty.small)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            );
                        }
                        det = det.child(diag);
                    }

                    // 2. Side-by-side CPU & Memory resource allocation cards
                    if c.cpu_req.is_some()
                        || c.cpu_lim.is_some()
                        || c.mem_req.is_some()
                        || c.mem_lim.is_some()
                    {
                        det = det.child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .shrink()
                                .child(render_container_resource_box(
                                    "CPU",
                                    c.cpu_req.as_deref(),
                                    c.cpu_lim.as_deref(),
                                    theme,
                                ))
                                .child(render_container_resource_box(
                                    "MEMORY",
                                    c.mem_req.as_deref(),
                                    c.mem_lim.as_deref(),
                                    theme,
                                )),
                        );
                    }

                    // 3. Ports + quick Port Forward action
                    if !c.ports.is_empty() {
                        let pf_key = key.clone();
                        let mut p_row = row()
                            .w_full()
                            .min_w(0.0)
                            .gap(5.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(text("PORTS").font(theme.ty_overline).color(k.c.text_muted));
                        for p in &c.ports {
                            p_row = p_row.child(chip_pill(p, theme));
                        }
                        p_row = p_row.child(
                            Button::new("Forward")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(pf_gate.is_some())
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::StartPortForwardForKey(pf_key.clone()),
                                    );
                                })
                                .build(k),
                        );
                        det = det.child(p_row);
                    }

                    // 4. Structured Health Probes strip
                    if !c.probes.is_empty() {
                        let mut probe_col =
                            col().w_full().min_w(0.0).gap(4.0).child(
                                text("PROBES").font(theme.ty_overline).color(k.c.text_muted),
                            );
                        let mut probe_chips =
                            row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                        for pr in &c.probes {
                            let probe_color = match pr.kind {
                                "Readiness" => theme.k8s.running.fg,
                                "Liveness" => k.c.info.fg,
                                _ => theme.k8s.creating.fg,
                            };
                            let mut chip = row()
                                .shrink()
                                .min_w(0.0)
                                .center_y()
                                .gap(5.0)
                                .px(7.0)
                                .py(3.0)
                                .radius(5.0)
                                .fill(k.c.bg_deep)
                                .border(1.0, k.c.border_weak)
                                .child(
                                    el().size(6.0, 6.0)
                                        .radius(3.0)
                                        .fill(probe_color)
                                        .shrink_by(0.0)
                                        .a11y_hidden(),
                                )
                                .child(text(pr.kind).font(k.ty.small_medium).color(k.c.text_base))
                                .child(
                                    text(pr.spec.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_muted)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                );
                            if let Some(t) = &pr.timing {
                                chip = chip.child(
                                    text(format!("({t})"))
                                        .font(k.ty.small)
                                        .color(k.c.text_faint),
                                );
                            }
                            probe_chips = probe_chips.child(chip);
                        }
                        probe_col = probe_col.child(probe_chips);
                        det = det.child(probe_col);
                    }

                    // 5. Structured Volume Mounts rows with resolved volume source badges
                    if !c.mounts.is_empty() {
                        let mut m_col = col().w_full().min_w(0.0).gap(4.0).child(
                            text(format!("VOLUME MOUNTS ({})", c.mounts.len()))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted),
                        );
                        for m in c.mounts.iter().take(8) {
                            let mut m_row = row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .px(7.0)
                                .py(4.0)
                                .radius(5.0)
                                .fill(k.c.bg_deep)
                                .border(1.0, k.c.border_muted)
                                .child(
                                    text(m.mount_path.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(100.0),
                                )
                                .child(chip_pill(if m.read_only { "ro" } else { "rw" }, theme));
                            let vol_lbl = match &m.source_kind {
                                Some(src) => format!("{} · {src}", m.name),
                                None => m.name.clone(),
                            };
                            m_row = m_row.child(chip_pill(&vol_lbl, theme));
                            m_col = m_col.child(m_row);
                        }
                        det = det.child(m_col);
                    }

                    // 6. Environment Variables & EnvFrom (redacting Secret refs cleanly!)
                    if !c.env_vars.is_empty() || !c.env_from.is_empty() {
                        let total_env = c.env_vars.len() + c.env_from.len();
                        let mut env_col = col().w_full().min_w(0.0).gap(4.0).child(
                            text(format!("ENVIRONMENT ({total_env})"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted),
                        );
                        if !c.env_from.is_empty() {
                            let mut ef_bar =
                                row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                            for ef in &c.env_from {
                                ef_bar = ef_bar.child(chip_pill(&format!("envFrom: {ef}"), theme));
                            }
                            env_col = env_col.child(ef_bar);
                        }
                        for ev in c.env_vars.iter().take(6) {
                            let val_el = if ev.is_ref {
                                let is_sec = ev.value_display.starts_with("Secret ");
                                status_pill(
                                    &ev.value_display,
                                    if is_sec { theme.k8s.pending } else { k.c.info },
                                    theme,
                                )
                            } else {
                                text(ev.value_display.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0)
                            };
                            env_col = env_col.child(
                                row()
                                    .w_full()
                                    .min_w(0.0)
                                    .gap(6.0)
                                    .flex_wrap()
                                    .shrink()
                                    .center_y()
                                    .px(7.0)
                                    .py(3.0)
                                    .radius(5.0)
                                    .fill(k.c.bg_deep)
                                    .child(
                                        text(ev.name.clone())
                                            .font(theme.ty_mono_num)
                                            .color(k.c.text_accent)
                                            .truncate()
                                            .shrink()
                                            .min_w(0.0),
                                    )
                                    .child(text("=").font(k.ty.small).color(k.c.text_faint))
                                    .child(val_el),
                            );
                        }
                        if c.env_vars.len() > 6 {
                            env_col = env_col.child(
                                text(format!(
                                    "+{} more variables (inspect YAML tab for full list)",
                                    c.env_vars.len() - 6
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_faint),
                            );
                        }
                        det = det.child(env_col);
                    }

                    inner = inner.child(h_divider(k.c.border_muted)).child(det);
                }

                let c_box = row()
                    .key(format!("inspector-container-row-{}", c.name))
                    .w_full()
                    .min_w(0.0)
                    .radius(7.0)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_weak)
                    .child(el().w(3.0).radius(2.0).fill(state_cols.fg).a11y_hidden())
                    .child(inner);

                body = body.child(c_box);
            }
        }

        let title = if runtime_total > 0 {
            format!(
                "{} ({runtime_ready}/{runtime_total})",
                tr(lang, "inspector.containers")
            )
        } else {
            tr(lang, "inspector.containers").to_owned()
        };
        let trailing = (init_cnt > 0).then(|| chip_pill(&format!("+{init_cnt} init"), theme));
        return Some(flat_collapsible_section(
            ctx,
            "containers",
            &title,
            crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED,
            trailing,
            body,
        ));
    }

    // Workload (Deployment / StatefulSet / DaemonSet / ReplicaSet / CronJob / Job):
    // Derived Child Pod Health (proportional health bar + breakdown) AND Pod Template Spec card!
    let template_containers = extract_workload_template_containers(raw_json);
    let mut stack = col().w_full().min_w(0.0).gap(10.0);
    let mut has_any = false;

    if let Some(rec) = record
        && let Some(derived) = &rec.derived_pod_health
    {
        has_any = true;
        let mut pod_body = col().w_full().min_w(0.0).gap(8.0);

        // Proportional visual health bar across child pod states
        let total_p = derived.total_pods.max(1) as f32;
        if !derived.breakdown.is_empty() {
            let mut seg_bar = row()
                .w_full()
                .h(7.0)
                .gap(2.0)
                .radius(4.0)
                .fill(k.c.layer_03);
            for item in &derived.breakdown {
                let frac = (item.count as f32 / total_p).max(0.04);
                let col_seg = theme.status_colors(&item.state, item.health).fg;
                seg_bar = seg_bar.child(
                    el().grow(frac)
                        .h_full()
                        .radius(3.0)
                        .fill(col_seg)
                        .a11y_hidden(),
                );
            }
            pod_body = pod_body.child(seg_bar);
        }

        if !derived.breakdown.is_empty() {
            let mut pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            for item in &derived.breakdown {
                let colors = theme.status_colors(&item.state, item.health);
                pills = pills.child(status_pill(
                    &format!("{} ({})", item.state, item.count),
                    colors,
                    theme,
                ));
            }
            pod_body = pod_body.child(pills);
        }

        let mut foot = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(chip_pill(
                &format!("Ready {}/{}", derived.ready_pods, derived.total_pods),
                theme,
            ))
            .child(chip_pill(
                &format!("Restarts {}↺", derived.total_restarts),
                theme,
            ));
        if matches!(
            key.kind.kind.as_str(),
            "Deployment" | "StatefulSet" | "DaemonSet" | "Service"
        ) {
            let intercept_key = key.clone();
            foot = foot.child(spacer()).child(
                Button::new(tr(lang, "intercept.btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenTrafficInterceptModal(intercept_key.clone()),
                        );
                    })
                    .build(k)
                    .key("inspector-traffic-intercept-btn"),
            );
        }
        pod_body = pod_body.child(foot);

        let worst_health = derived
            .breakdown
            .first()
            .map(|b| b.health)
            .unwrap_or(rec.health);
        let worst_pill = status_pill(
            &derived.compact_label(),
            theme.status_colors(&derived.compact_label(), worst_health),
            theme,
        );
        stack = stack.child(flat_collapsible_section(
            ctx,
            "derived_pods",
            tr(lang, "inspector.derived_pod_health"),
            crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED,
            Some(worst_pill),
            pod_body,
        ));
    }

    if !template_containers.is_empty() {
        has_any = true;
        let mut tpl_body = col().w_full().min_w(0.0).gap(6.0);
        for c in &template_containers {
            let img_copy = c.image.clone();
            let mut row_top = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(c.name.clone())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                );
            if c.role != "main" {
                row_top = row_top.child(chip_pill(c.role, theme));
            }
            for p in &c.ports {
                row_top = row_top.child(chip_pill(p, theme));
            }
            let mut card = col()
                .w_full()
                .min_w(0.0)
                .px(9.0)
                .py(7.0)
                .gap(5.0)
                .radius(6.0)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(row_top)
                .child(
                    row()
                        .role("button")
                        .label(format!("Copy image {}", c.image))
                        .help(format!("{} (click to copy)", c.image))
                        .w_full()
                        .min_w(0.0)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "Image".to_owned(),
                                    text: img_copy.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .child(
                            text(c.image.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                );
            if c.cpu_req.is_some()
                || c.cpu_lim.is_some()
                || c.mem_req.is_some()
                || c.mem_lim.is_some()
            {
                card = card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .child(render_container_resource_box(
                            "CPU",
                            c.cpu_req.as_deref(),
                            c.cpu_lim.as_deref(),
                            theme,
                        ))
                        .child(render_container_resource_box(
                            "MEMORY",
                            c.mem_req.as_deref(),
                            c.mem_lim.as_deref(),
                            theme,
                        )),
                );
            }
            tpl_body = tpl_body.child(card);
        }
        let cnt_str = template_containers.len().to_string();
        stack = stack.child(flat_collapsible_section(
            ctx,
            "pod_template",
            tr_key(lang, MsgKey::InspectorPodTemplate),
            crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED,
            Some(chip_pill(
                &tr_key_fmt(
                    lang,
                    MsgKey::InspectorContainerCount,
                    &[("count", &cnt_str)],
                ),
                theme,
            )),
            tpl_body,
        ));
    }

    if has_any {
        return Some(stack);
    }

    if matches!(
        key.kind.kind.as_str(),
        "Deployment" | "StatefulSet" | "DaemonSet" | "Service"
    ) {
        let intercept_key = key.clone();
        return Some(
            inspector_section_card(theme).child(
                row()
                    .key("inspector-f20-f23-quick-bar")
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .child(
                        Button::new(tr(lang, "intercept.btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::OpenTrafficInterceptModal(intercept_key.clone()),
                                );
                            })
                            .build(k)
                            .key("inspector-traffic-intercept-btn"),
                    ),
            ),
        );
    }

    if key.kind.kind == "Node" {
        let node_json = raw_json.or_else(|| record.and_then(|r| r.summary_json.as_deref()));
        let kubelet_stats = gui
            .clusters
            .get(&key.cluster_id)
            .and_then(|cs| cs.kubelet_stats.iter().find(|s| s.node_name == key.name));
        let disk = resolve_node_disk_summary(node_json, kubelet_stats);
        let refresh_node = key.name.clone();

        let source_badge = if disk.as_ref().is_some_and(|d| d.from_kubelet_stats) {
            status_pill("kubelet stats/summary", k.c.info, theme)
        } else {
            chip_pill("ephemeral-storage baseline", theme)
        };

        let mut card = inspector_section_card(theme)
            .key("inspector-node-storage-card")
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text("DISK & STORAGE")
                            .font(theme.ty_overline)
                            .color(k.c.text_muted),
                    )
                    .child(source_badge)
                    .child(spacer())
                    .child(
                        Button::new("Refresh")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::FetchKubeletNodeStats(refresh_node.clone()),
                                );
                            })
                            .build(k)
                            .key("inspector-node-disk-refresh-btn"),
                    ),
            );

        if let Some(d) = disk {
            if let (Some(used), Some(total), Some(pct)) =
                (d.used_bytes, d.total_bytes, d.used_percent)
            {
                let frac = (pct / 100.0).clamp(0.0, 1.0);
                let bar_col = disk_util_bar_color(frac, theme);
                card = card.child(
                    col()
                        .w_full()
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(
                                    text("Root Filesystem (node.fs)")
                                        .font(k.ty.small_medium)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(spacer())
                                .child(
                                    text(format!(
                                        "{} / {} ({:.0}%)",
                                        format_bytes(lang, used),
                                        format_bytes(lang, total),
                                        pct
                                    ))
                                    .font(theme.ty_mono_num)
                                    .color(bar_col),
                                ),
                        )
                        .child(
                            row()
                                .w_full()
                                .h(6.0)
                                .radius(3.0)
                                .fill(k.c.layer_03)
                                .child(
                                    el().grow(frac.max(0.02))
                                        .h_full()
                                        .radius(3.0)
                                        .fill(bar_col)
                                        .a11y_hidden(),
                                )
                                .child(el().grow((1.0 - frac).max(0.0)).h_full().a11y_hidden()),
                        ),
                );
                card = card.child(meta_kv_mono("Used", &format_bytes(lang, used), theme));
                if let Some(avail) = d.available_bytes {
                    card = card.child(meta_kv_mono("Available", &format_bytes(lang, avail), theme));
                }
                if let Some(fs_cap) = d.fs_capacity_bytes {
                    card = card.child(meta_kv_mono(
                        "Root FS Capacity",
                        &format_bytes(lang, fs_cap),
                        theme,
                    ));
                }
            } else {
                card = card.child(meta_kv_mono("Used", "N/A", theme));
            }

            if let Some(eph_cap) = d.ephemeral_capacity_bytes {
                card = card.child(meta_kv_mono(
                    "Ephemeral Cap",
                    &format_bytes(lang, eph_cap),
                    theme,
                ));
            }
            if let Some(eph_alloc) = d.ephemeral_allocatable_bytes {
                card = card.child(meta_kv_mono(
                    "Ephemeral Alloc",
                    &format_bytes(lang, eph_alloc),
                    theme,
                ));
            }
            if let Some(img_used) = d.image_fs_used_bytes {
                let img_lbl = match d.image_fs_capacity_bytes {
                    Some(img_cap) if img_cap > 0 => format!(
                        "{} used / {}",
                        format_bytes(lang, img_used),
                        format_bytes(lang, img_cap)
                    ),
                    _ => format!("{} used", format_bytes(lang, img_used)),
                };
                card = card.child(meta_kv_mono("Image Filesystem", &img_lbl, theme));
            }
            if let Some(ks) = kubelet_stats {
                if let (Some(used), Some(cap), Some(pct)) =
                    (ks.inode_used, ks.inode_capacity, ks.inode_usage_percent())
                {
                    let c = if pct >= 90.0 {
                        theme.k8s.failed
                    } else if pct >= 75.0 {
                        theme.k8s.pending
                    } else {
                        theme.k8s.running
                    };
                    card = card.child(meta_kv_el(
                        "Inodes",
                        status_pill(&format!("{used} / {cap} ({pct:.0}%)"), c, theme),
                        theme,
                    ));
                }
                if let (Some(cur), Some(max), Some(pct)) = (
                    ks.rlimit_curproc,
                    ks.rlimit_maxproc,
                    ks.rlimit_usage_percent(),
                ) {
                    let c = if pct >= 90.0 {
                        theme.k8s.failed
                    } else if pct >= 75.0 {
                        theme.k8s.pending
                    } else {
                        theme.k8s.neutral
                    };
                    card = card.child(meta_kv_el(
                        "PIDs (rlimit)",
                        status_pill(&format!("{cur} / {max} ({pct:.0}%)"), c, theme),
                        theme,
                    ));
                }
                if ks.net_rx_bytes.is_some() || ks.net_tx_bytes.is_some() {
                    let rx = format_bytes(lang, ks.net_rx_bytes.unwrap_or(0));
                    let tx_b = format_bytes(lang, ks.net_tx_bytes.unwrap_or(0));
                    let rx_err = ks.net_rx_errors.unwrap_or(0);
                    let tx_err = ks.net_tx_errors.unwrap_or(0);
                    let label = if rx_err > 0 || tx_err > 0 {
                        format!("Rx {rx} / Tx {tx_b} (err {rx_err}/{tx_err})")
                    } else {
                        format!("Rx {rx} / Tx {tx_b}")
                    };
                    if rx_err > 0 || tx_err > 0 {
                        card = card.child(meta_kv_el(
                            "Node Network",
                            status_pill(&label, theme.k8s.pending, theme),
                            theme,
                        ));
                    } else {
                        card = card.child(meta_kv_mono("Node Network", &label, theme));
                    }
                }
                if ks.cpu_psi_full_avg10.is_some() || ks.mem_psi_full_avg10.is_some() {
                    let mut psi_row = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
                    if let Some(v) = ks.cpu_psi_full_avg10 {
                        let c = if v >= 20.0 {
                            theme.k8s.failed
                        } else if v >= 5.0 {
                            theme.k8s.pending
                        } else {
                            theme.k8s.neutral
                        };
                        psi_row =
                            psi_row.child(status_pill(&format!("CPU full {v:.2}%"), c, theme));
                    }
                    if let Some(v) = ks.mem_psi_full_avg10 {
                        let c = if v >= 20.0 {
                            theme.k8s.failed
                        } else if v >= 5.0 {
                            theme.k8s.pending
                        } else {
                            theme.k8s.neutral
                        };
                        psi_row =
                            psi_row.child(status_pill(&format!("MEM full {v:.2}%"), c, theme));
                    }
                    card = card.child(meta_kv_el("PSI Full (avg10)", psi_row, theme));
                }
            }
            if !d.from_kubelet_stats {
                let note = match &d.stats_unavailable_reason {
                    Some(reason) => format!(
                        "Used: N/A — {reason}. Displaying Node status.ephemeral-storage baseline."
                    ),
                    None => "Used: N/A — kubelet stats/summary unavailable. Displaying Node status.ephemeral-storage baseline.".to_owned(),
                };
                card = card.child(
                    text(note)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
        } else {
            card = card.child(
                text("Disk metrics unavailable for this Node.")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        return Some(card);
    }

    None
}

/// Formats milliseconds cleanly (`420 ms` or `8.94 s`).
fn format_duration_ms_compact(ms: u64) -> String {
    if ms >= 10_000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else if ms >= 1_000 {
        format!("{:.2} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

/// Pod Startup Latency Waterfall (Gantt-offset timeline bars; auto-opened when unhealthy or slow >10s).
fn render_startup_waterfall_section<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    record: Option<&ResourceRecord>,
) -> Option<El> {
    if key.kind.kind != "Pod" {
        return None;
    }
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let wf_key = key.clone();

    // Collapsed/expanded policy is uniform across all resource kinds.
    let _ = record;
    let default_open = crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED;

    let trailing = gui
        .inspector
        .startup_waterfall
        .as_ref()
        .map(|wf| chip_pill(&format_duration_ms_compact(wf.total_duration_ms), theme));

    let mut wf_body = col().w_full().min_w(0.0).gap(8.0);

    if let Some(wf) = &gui.inspector.startup_waterfall {
        let total_ms = wf.total_duration_ms.max(1);
        let min_start = wf
            .phases
            .iter()
            .map(|p| p.start_epoch_ms)
            .min()
            .unwrap_or(0);
        wf_body = wf_body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "waterfall.total"),
                        format_duration_ms_compact(wf.total_duration_ms)
                    ),
                    theme,
                ))
                .child(status_pill(
                    if wf.is_ready {
                        tr(lang, "waterfall.phase_ready")
                    } else {
                        "Not Ready"
                    },
                    if wf.is_ready {
                        theme.k8s.running
                    } else {
                        theme.k8s.pending
                    },
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "shell.refresh"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ComputePodStartupWaterfall(wf_key.clone()));
                        })
                        .build(k)
                        .key("inspector-waterfall-refresh-btn"),
                ),
        );
        for phase in &wf.phases {
            let offset_ms = phase.start_epoch_ms.saturating_sub(min_start).max(0) as u64;
            let lead_frac = (offset_ms as f32 / total_ms as f32).clamp(0.0, 0.94);
            let bar_frac =
                (phase.duration_ms as f32 / total_ms as f32).clamp(0.04, 1.0 - lead_frac);
            let tail_frac = (1.0 - lead_frac - bar_frac).max(0.0);
            let bar_col = if phase.bottleneck {
                theme.k8s.failed.fg
            } else {
                k.c.text_accent
            };
            let phase_display = match phase.phase_name.to_ascii_lowercase().as_str() {
                s if s.contains("schedule") || s.contains("scheduling") => {
                    tr(lang, "waterfall.phase_scheduling")
                }
                s if s.contains("volume") || s.contains("attach") => {
                    tr(lang, "waterfall.phase_volume_attach")
                }
                s if s.contains("image") || s.contains("pull") => {
                    tr(lang, "waterfall.phase_image_pull")
                }
                s if s.contains("init") => tr(lang, "waterfall.phase_init_containers"),
                s if s.contains("start") => tr(lang, "waterfall.phase_container_start"),
                s if s.contains("readiness") || s.contains("probe") => {
                    tr(lang, "waterfall.phase_readiness_probe")
                }
                _ => phase.phase_name.as_str(),
            };
            let mut ph_hdr = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(phase_display)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(
                    text(format_duration_ms_compact(phase.duration_ms))
                        .font(theme.ty_mono_num)
                        .color(if phase.bottleneck {
                            theme.k8s.failed.fg
                        } else {
                            k.c.text_muted
                        }),
                );
            if phase.bottleneck {
                ph_hdr = ph_hdr.child(status_pill(
                    tr(lang, "waterfall.bottleneck"),
                    theme.k8s.failed,
                    theme,
                ));
            }
            let mut track = row().w_full().h(6.0).radius(3.0).fill(k.c.layer_03);
            if lead_frac > 0.005 {
                track = track.child(el().grow(lead_frac).h_full().a11y_hidden());
            }
            track = track.child(
                el().grow(bar_frac)
                    .h_full()
                    .radius(3.0)
                    .fill(bar_col)
                    .a11y_hidden(),
            );
            if tail_frac > 0.005 {
                track = track.child(el().grow(tail_frac).h_full().a11y_hidden());
            }
            wf_body = wf_body.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .gap(3.0)
                    .child(ph_hdr)
                    .child(track)
                    .child(
                        text(phase.detail.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
    } else {
        wf_body = wf_body
            .child(
                row().w_full().min_w(0.0).gap(6.0).center_y().child(
                    Button::new(tr(lang, "shell.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ComputePodStartupWaterfall(wf_key.clone()));
                        })
                        .build(k)
                        .key("inspector-waterfall-refresh-btn"),
                ),
            )
            .child(
                text("Click Refresh to compute Pod scheduling, image pull, and readiness phase latencies.")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
    }

    Some(flat_collapsible_section(
        ctx,
        "startup_waterfall",
        tr(lang, "waterfall.title"),
        default_open,
        trailing,
        wf_body,
    ))
}

/// Collapsed-by-default Labels & Annotations section (`Labels (N) · Annotations (M)`).
fn render_labels_and_annotations_section<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut labels: std::collections::BTreeMap<String, String> =
        record.map(|r| r.labels.clone()).unwrap_or_default();
    if labels.is_empty()
        && let Some(obj) = raw_json
            .and_then(|v| v.pointer("/metadata/labels"))
            .and_then(serde_json::Value::as_object)
    {
        for (lk, lv) in obj {
            if let Some(s) = lv.as_str() {
                labels.insert(lk.clone(), s.to_owned());
            }
        }
    }

    let mut annotations: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    if let Some(obj) = raw_json
        .and_then(|v| v.pointer("/metadata/annotations"))
        .and_then(serde_json::Value::as_object)
    {
        for (ak, av) in obj {
            if ak == "kubectl.kubernetes.io/last-applied-configuration" {
                continue;
            }
            if let Some(s) = av.as_str() {
                annotations.insert(ak.clone(), s.to_owned());
            }
        }
    }

    let count_badge = chip_pill(
        &format!(
            "Labels ({}) · Annotations ({})",
            labels.len(),
            annotations.len()
        ),
        theme,
    );

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if labels.is_empty() && annotations.is_empty() {
        body = body.child(
            text("No labels or annotations.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        if !labels.is_empty() {
            let mut label_bar = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
            for (lk, lv) in &labels {
                let kv = format!("{lk}={lv}");
                let kv_copy = kv.clone();
                label_bar = label_bar.child(
                    Button::new(kv)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "Label".to_owned(),
                                    text: kv_copy.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k),
                );
            }
            body = body.child(label_bar);
        }
        if !annotations.is_empty() {
            let mut ann_col = col().w_full().min_w(0.0).gap(4.0).child(
                text(format!("Annotations ({})", annotations.len()))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            );
            for (ak, av) in annotations.iter().take(12) {
                let compact_val = truncate_chars(av, 80);
                ann_col = ann_col.child(kv_row(ak, &compact_val, theme));
            }
            body = body.child(ann_col);
        }
    }

    flat_collapsible_section(
        ctx,
        "labels_annotations",
        tr(lang, "inspector.labels_annotations"),
        crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED,
        Some(count_badge),
        body,
    )
}

/// Relationships section: OwnerReferences + Used By + 1-click Open Object Map button.
fn render_relationships_section<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    raw_json: Option<&serde_json::Value>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let owners: Vec<(String, String, Option<String>)> = raw_json
        .and_then(|v| v.pointer("/metadata/ownerReferences"))
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|o| {
                    let okind = o.get("kind")?.as_str()?.to_owned();
                    let oname = o.get("name")?.as_str()?.to_owned();
                    let ouid = o.get("uid").and_then(|u| u.as_str()).map(str::to_owned);
                    Some((okind, oname, ouid))
                })
                .collect()
        })
        .unwrap_or_default();

    let is_orphan_candidate = matches!(
        key.kind.kind.as_str(),
        "ConfigMap"
            | "Secret"
            | "PersistentVolumeClaim"
            | "ServiceAccount"
            | "Service"
            | "StorageClass"
            | "PriorityClass"
    ) && !(key.kind.kind == "ServiceAccount" && key.name == "default")
        && !(key.kind.kind == "ConfigMap" && key.name == "kube-root-ca.crt");

    let mut body = col().w_full().min_w(0.0).gap(6.0);

    if !owners.is_empty() {
        let mut owner_row = row()
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text("Controlled By:")
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            );
        for (okind, oname, ouid) in &owners {
            let mut target_key = resolve_yaml_cross_ref_key(gui, key, okind, oname);
            if let Some(u) = ouid
                && target_key.uid.0.starts_with("ref:")
            {
                target_key.uid = ResourceUid::new(u.clone());
            }
            owner_row = owner_row.child(
                Button::new(format!("{okind}/{oname} ↗"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: target_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k),
            );
        }
        body = body.child(owner_row);
    }

    if gui.inspector.used_by.is_empty() {
        let mut empty_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        if is_orphan_candidate {
            empty_row = empty_row.child(status_pill("Orphan", theme.k8s.pending, theme));
        }
        empty_row = empty_row.child(
            text(tr(lang, "inspector.no_used_by"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .grow(1.0)
                .min_w(0.0),
        );
        body = body.child(empty_row);
    } else {
        let mut used_row = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
        for target in &gui.inspector.used_by {
            let nav_key = target.clone();
            used_row = used_row.child(
                Button::new(format!(
                    "{}: {}",
                    target.kind.kind,
                    target.display_qualified()
                ))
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
        }
        body = body.child(used_row);
    }

    body = body.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .child(
                Button::new(tr_key(lang, MsgKey::InspectorOpenObjectMap))
                    .label_with(move |font, ink| {
                        icon_label_row(
                            &ICON_MAP,
                            tr_key(lang, MsgKey::InspectorOpenObjectMap),
                            ink,
                            font,
                        )
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::EgoMap));
                    })
                    .build(k)
                    .key("inspector-open-object-map-btn")
                    .label(tr_key(lang, MsgKey::InspectorOpenObjectMap)),
            ),
    );

    let default_open = crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED;
    let trailing = if !gui.inspector.used_by.is_empty() {
        Some(chip_pill(
            &format!("Used by {}", gui.inspector.used_by.len()),
            theme,
        ))
    } else if is_orphan_candidate {
        Some(status_pill("Orphan", theme.k8s.pending, theme))
    } else {
        None
    };

    flat_collapsible_section(
        ctx,
        "relationships",
        tr(lang, "inspector.relationships"),
        default_open,
        trailing,
        body,
    )
}

/// External Deep Links section (auto-expanded by default; suppresses fake `grafana.local`/`jaeger.local`).
fn render_external_links_section<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let body = if gui.config.external_links.is_empty() {
        row().w_full().min_w(0.0).center_y().child(
            Button::new(tr(lang, "inspector.configure_links"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Settings));
                })
                .build(k)
                .key("inspector-configure-links-btn"),
        )
    } else {
        let primary_container = extract_pod_containers(record, raw_json).into_iter().next();
        let derived_workload = derive_workload_name_from_raw_json(key, raw_json);
        let (from_opt, to_opt) = if let Some(cursor_ms) = gui.synced_time_cursor_ms {
            let from_ms = cursor_ms.saturating_sub(900_000);
            let to_ms = cursor_ms.saturating_add(900_000);
            (Some(from_ms.to_string()), Some(to_ms.to_string()))
        } else if let Some(since_s) = gui.logs.since_seconds {
            (Some(format!("now-{since_s}s")), Some("now".to_owned()))
        } else {
            (None, None)
        };
        let mut links_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for tpl in &gui.config.external_links {
            let expanded = expand_external_link_template_full(
                tpl,
                key,
                Some(&derived_workload),
                primary_container.as_deref(),
                from_opt.as_deref(),
                to_opt.as_deref(),
            );
            links_row = links_row.child(
                Button::new(format!("↗ {}", tpl.name))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenExternalUrl(expanded.clone()));
                    })
                    .build(k),
            );
        }
        links_row
    };

    let trailing = if gui.config.external_links.is_empty() {
        None
    } else {
        Some(chip_pill(
            &format!("{}", gui.config.external_links.len()),
            theme,
        ))
    };

    flat_collapsible_section(
        ctx,
        "external_links",
        tr(lang, "settings.external_links"),
        crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED,
        trailing,
        body,
    )
}

/// Inline Recent Events preview rendered in the right column of Wide Modal Overview.
fn render_wide_recent_events_preview<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let events: Vec<_> = gui
        .clusters
        .get(&key.cluster_id)
        .and_then(|cs| cs.resources_by_kind.get("/v1/Event"))
        .into_iter()
        .flatten()
        .filter(|e| event_matches_object(e, key))
        .take(5)
        .collect();

    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if events.is_empty() {
        body = body.child(
            text(tr(lang, "inspector.no_events"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for ev in events {
            let colors = theme.status_colors(&ev.status_phase, ev.health);
            let reason = ev
                .extra_columns
                .get("Reason")
                .or_else(|| ev.extra_columns.get("reason"))
                .cloned();
            let msg = ev
                .extra_columns
                .get("Message")
                .or_else(|| ev.extra_columns.get("message"))
                .cloned()
                .unwrap_or_else(|| ev.key.name.clone());
            let mut top = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(&ev.status_phase, colors, theme));
            if let Some(r) = reason.filter(|r| !r.is_empty() && r != &ev.status_phase) {
                top = top.child(chip_pill(&r, theme));
            }
            top = top.child(spacer()).child(
                text(format_record_age(lang, ev.created_at_epoch_ms, ctx.now_ms))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted),
            );
            body = body.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .radius(6.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_muted)
                    .child(el().w(3.0).radius(2.0).fill(colors.fg).a11y_hidden())
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .px(8.0)
                            .py(6.0)
                            .gap(3.0)
                            .child(top)
                            .child(
                                text(msg)
                                    .font(k.ty.small)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            ),
                    ),
            );
        }
    }

    let view_all_btn = Button::new(format!("{} →", tr(lang, "inspector.events")))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Events));
        })
        .build(k);

    flat_collapsible_section(
        ctx,
        "wide_recent_events",
        tr(lang, "inspector.events"),
        crate::components::DEFAULT_INSPECTOR_SECTIONS_EXPANDED,
        Some(view_all_btn),
        body,
    )
}

/// Sub-mode switcher mounted inside YAML / Form / Diff views (`YAML | Form | Diff | Docs`).
/// Keeps `Form`, `Diff`, `OpenAPI Docs`, and `Blame` cleanly accessible with zero dead-end tabs.
fn render_yaml_sub_mode_bar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &ObjectKey) -> El {
    let gui = ctx.gui;
    let k = &ctx.theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SubMode {
        Yaml,
        Form,
        Diff,
        Docs,
    }

    let active_mode = match gui.inspector.tab {
        InspectorTab::Form => SubMode::Form,
        InspectorTab::Diff => SubMode::Diff,
        _ if gui.inspector.openapi_open => SubMode::Docs,
        _ => SubMode::Yaml,
    };

    let has_form = supports_structured_form(&key.kind.kind)
        || supports_openapi_form_sub_mode(&key.kind.kind, gui.inspector.openapi_doc.as_ref());
    let mut modes: Vec<(SubMode, String)> = vec![(
        SubMode::Yaml,
        tr_key(lang, MsgKey::InspectorYaml).to_owned(),
    )];
    if has_form {
        modes.push((
            SubMode::Form,
            tr_key(lang, MsgKey::InspectorForm).to_owned(),
        ));
    }
    modes.push((
        SubMode::Diff,
        tr_key(lang, MsgKey::InspectorDiff).to_owned(),
    ));
    modes.push((
        SubMode::Docs,
        tr_key(lang, MsgKey::InspectorDocsMode).to_owned(),
    ));

    let labels: Vec<String> = modes.iter().map(|(_, l)| l.clone()).collect();
    let mode_ids: Vec<SubMode> = modes.iter().map(|(m, _)| *m).collect();
    let selected = mode_ids.iter().position(|m| *m == active_mode).unwrap_or(0);

    let seg = SegmentedControl::new(&labels, Some(selected))
        .label(tr_key(lang, MsgKey::InspectorYaml))
        .fit()
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            let Some(&picked) = mode_ids.get(idx) else {
                return;
            };
            match picked {
                SubMode::Yaml => {
                    if s.gui().inspector.openapi_open {
                        dispatch(s, tx, GuiAction::ToggleOpenApiDocs);
                    }
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetInspectorYamlSubMode(InspectorYamlSubMode::Manifest),
                    );
                }
                SubMode::Form => {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetInspectorYamlSubMode(InspectorYamlSubMode::Form),
                    );
                }
                SubMode::Diff => {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetInspectorYamlSubMode(InspectorYamlSubMode::Diff),
                    );
                }
                SubMode::Docs => {
                    if s.gui().inspector.tab != InspectorTab::Yaml {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetInspectorYamlSubMode(InspectorYamlSubMode::Manifest),
                        );
                    }
                    if !s.gui().inspector.openapi_open {
                        dispatch(s, tx, GuiAction::ToggleOpenApiDocs);
                    }
                }
            }
        })
        .build(k)
        .key("inspector-yaml-submode-segmented")
        .shrink_by(0.0);

    let blame_active = gui.inspector.tab == InspectorTab::Yaml && gui.inspector.blame_enabled;
    row()
        .key("inspector-yaml-submode-bar")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
        .child(seg)
        .child(spacer())
        .child(
            Button::new(tr_key(lang, MsgKey::InspectorYamlModeBlame))
                .variant(if blame_active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleYamlBlame);
                })
                .build(k)
                .key("inspector-yaml-blame-btn"),
        )
}

/// Slim banner surfaced whenever unsaved YAML edits exist (Save / Diff / Revert clearly separated).
fn render_dirty_yaml_banner<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    read_only: bool,
) -> Option<El> {
    let gui = ctx.gui;
    if !gui.inspector.is_yaml_dirty() {
        return None;
    }
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let write_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true);
    let disable_write = read_only || write_gate.is_some();

    let mut actions = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(
            Button::new(tr_key(lang, MsgKey::ActionDryRun))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TriggerDryRunYaml);
                })
                .build(k)
                .key("dirty-yaml-diff-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::InspectorRevert))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let live = s.gui().inspector.yaml.clone();
                    s.gui_mut().inspector.yaml_draft = live.clone();
                    s.gui_mut().widgets.yaml_editor_edit = rune::TextEdit::new(live);
                    s.gui_mut().inspector.yaml_validation_error = None;
                    s.gui_mut().inspector.yaml_validation_deferred = false;
                    dispatch(s, tx, GuiAction::ToggleYamlEditing(false));
                })
                .build(k)
                .key("dirty-yaml-revert-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::ActionApply))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(disable_write)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestApplyYaml {
                            force_conflicts: false,
                        },
                    );
                })
                .build(k)
                .key("dirty-yaml-save-btn"),
        );
    if read_only {
        actions = actions.child(safety_pill(
            if gui.config.global_read_only {
                SafetyPillKind::GlobalReadOnly
            } else {
                SafetyPillKind::ClusterReadOnly
            },
            tr_key(lang, MsgKey::ShellReadOnlyBadge),
            theme,
        ));
    }

    Some(
        row()
            .key("inspector-dirty-yaml-banner")
            .role("status")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(6.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(theme.k8s.pending.bg)
            .border(1.0, theme.k8s.pending.border)
            .child(
                row()
                    .grow(1.0)
                    .min_w(120.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        icon(&crate::sidebar_icons::ICON_WARNING_TRIANGLE, 13.0)
                            .color(theme.k8s.pending.fg)
                            .shrink_by(0.0)
                            .a11y_hidden(),
                    )
                    .child(
                        text(tr_key(lang, MsgKey::InspectorUnsavedYamlTitle))
                            .font(k.ty.small_medium)
                            .color(theme.k8s.pending.fg)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            )
            .child(actions),
    )
}

/// Bidirectional Form <-> YAML Editor tab (`F-06.9`) for Deployment, Service, Ingress, and ConfigMap.
fn render_form<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &clustivo_types::ObjectKey,
    read_only: bool,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let write_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true);
    let disable_write = read_only || write_gate.is_some();

    // P1-2 invariant: Secrets are explicitly excluded from generic OpenAPI Form rendering.
    if clustivo_core::is_excluded_form_kind(&key.kind.kind) {
        let mut root = col()
            .key("inspector-form-tab")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0);
        if gui.inspector.key.is_some() {
            root = root
                .child(render_yaml_sub_mode_bar(ctx, key))
                .child(h_divider(k.c.border_weak));
        }
        return root.child(
            col()
                .key("inspector-form-secret-excluded")
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .padding(12.0)
                .child(empty_state_with_action::<S>(
                    Some(&ICON_EYE_OFF),
                    tr_key(lang, MsgKey::InspectorForm),
                    tr(lang, "form_builder.secret_excluded"),
                    None,
                    theme,
                    Option::<fn(&mut S, &mut Tx)>::None,
                )),
        );
    }

    let bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            Button::new(tr(lang, "form.sync_to_yaml"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(disable_write)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SyncFormToYaml);
                })
                .build(k)
                .key("form-sync-to-yaml-btn"),
        )
        .child(
            Button::new(tr(lang, "form.sync_from_yaml"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SyncFormFromYaml);
                })
                .build(k)
                .key("form-sync-from-yaml-btn"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "action.dry_run"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(disable_write)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SyncFormToYaml);
                    dispatch(s, tx, GuiAction::TriggerDryRunYaml);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "action.apply"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(disable_write)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SyncFormToYaml);
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestApplyYaml {
                            force_conflicts: false,
                        },
                    );
                })
                .build(k),
        );

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(10.0);

    match &gui.inspector.resource_form {
        StructuredResourceForm::Deployment {
            container_name,
            env_pairs,
            ..
        } => {
            let rep_in = TextInput::new(&gui.widgets.form_replicas_edit)
                .placeholder("3")
                .label(tr(lang, "form.replicas"))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_replicas_edit)
                .build(k)
                .w(88.0);
            let img_in = TextInput::new(&gui.widgets.form_image_edit)
                .placeholder("ghcr.io/org/app:v1.2.3")
                .label(tr(lang, "form.container_image"))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_image_edit)
                .build(k)
                .grow(1.0)
                .min_w(160.0);
            let port_in = TextInput::new(&gui.widgets.form_port_edit)
                .placeholder("8080")
                .label("Container Port")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_port_edit)
                .build(k)
                .w(92.0);

            content = content.child(
                card_shell(theme)
                    .key("form-deployment-card")
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .min_w(0.0)
                            .center_y()
                            .child(
                                text("Deployment Spec")
                                    .font(theme.ty_section)
                                    .color(k.c.text_base),
                            )
                            .child(chip_pill(&format!("container: {container_name}"), theme)),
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
                                text(tr(lang, "form.replicas"))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted),
                            )
                            .child(rep_in)
                            .child(text("Port").font(k.ty.small).color(k.c.text_muted))
                            .child(port_in),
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
                                text(tr(lang, "form.container_image"))
                                    .font(k.ty.small)
                                    .color(k.c.text_muted),
                            )
                            .child(img_in),
                    ),
            );
            content = content.child(render_form_kv_card(
                ctx,
                "Environment Variables",
                "ENV_KEY",
                "value",
                env_pairs,
                disable_write,
            ));
        }
        StructuredResourceForm::Service { selector_pairs, .. } => {
            let type_in = TextInput::new(&gui.widgets.form_service_type_edit)
                .placeholder("ClusterIP")
                .label("Service Type")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_service_type_edit)
                .build(k)
                .w(120.0);
            let port_in = TextInput::new(&gui.widgets.form_port_edit)
                .placeholder("80")
                .label("Port")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_port_edit)
                .build(k)
                .w(84.0);
            let target_in = TextInput::new(&gui.widgets.form_target_port_edit)
                .placeholder("8080")
                .label("TargetPort")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_target_port_edit)
                .build(k)
                .w(88.0);
            content = content.child(
                card_shell(theme)
                    .key("form-service-card")
                    .child(
                        text("Service Spec")
                            .font(theme.ty_section)
                            .color(k.c.text_base),
                    )
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(text("Type").font(k.ty.small).color(k.c.text_muted))
                            .child(type_in)
                            .child(text("Port").font(k.ty.small).color(k.c.text_muted))
                            .child(port_in)
                            .child(text("Target").font(k.ty.small).color(k.c.text_muted))
                            .child(target_in),
                    ),
            );
            content = content.child(render_form_kv_card(
                ctx,
                "Selector Labels",
                "app",
                "api-gateway",
                selector_pairs,
                disable_write,
            ));
        }
        StructuredResourceForm::Ingress {
            ingress_class,
            service_name,
            ..
        } => {
            let class_in = TextInput::new(&gui.widgets.form_service_type_edit)
                .placeholder(if ingress_class.is_empty() {
                    "nginx"
                } else {
                    ingress_class.as_str()
                })
                .label("IngressClassName")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_service_type_edit)
                .on_change(|s: &mut S, _tx: &mut Tx| {
                    let val = s
                        .gui()
                        .widgets
                        .form_service_type_edit
                        .text
                        .trim()
                        .to_owned();
                    if let StructuredResourceForm::Ingress { ingress_class, .. } =
                        &mut s.gui_mut().inspector.resource_form
                    {
                        *ingress_class = val;
                    }
                })
                .build(k)
                .grow(1.0)
                .min_w(130.0);
            let host_in = TextInput::new(&gui.widgets.form_host_edit)
                .placeholder("api.example.com")
                .label("Ingress Host")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_host_edit)
                .build(k)
                .grow(1.0)
                .min_w(150.0);
            let svc_in = TextInput::new(&gui.widgets.form_service_name_edit)
                .placeholder("backend-service")
                .label("Backend Service")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_service_name_edit)
                .build(k)
                .grow(1.0)
                .min_w(140.0);
            let path_in = TextInput::new(&gui.widgets.form_path_edit)
                .placeholder("/")
                .label("Path")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_path_edit)
                .build(k)
                .w(110.0);
            let port_in = TextInput::new(&gui.widgets.form_port_edit)
                .placeholder("80")
                .label("Backend Port")
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_port_edit)
                .build(k)
                .w(84.0);
            let live_class = {
                let edited = gui.widgets.form_service_type_edit.text.trim();
                if !edited.is_empty() {
                    edited.to_owned()
                } else if !ingress_class.is_empty() {
                    ingress_class.clone()
                } else {
                    "default".to_owned()
                }
            };
            content = content.child(
                card_shell(theme)
                    .key("form-ingress-card")
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                text("Ingress Routing")
                                    .font(theme.ty_section)
                                    .color(k.c.text_base),
                            )
                            .child(chip_pill(&format!("class: {live_class}"), theme))
                            .child(chip_pill(&format!("svc: {service_name}"), theme)),
                    )
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(text("Class").font(k.ty.small).color(k.c.text_muted))
                            .child(class_in),
                    )
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(text("Host").font(k.ty.small).color(k.c.text_muted))
                            .child(host_in),
                    )
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(text("Service").font(k.ty.small).color(k.c.text_muted))
                            .child(svc_in),
                    )
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(text("Path").font(k.ty.small).color(k.c.text_muted))
                            .child(path_in)
                            .child(text("Port").font(k.ty.small).color(k.c.text_muted))
                            .child(port_in),
                    ),
            );
        }
        StructuredResourceForm::ConfigMap { data_entries } => {
            content = content.child(render_form_kv_card(
                ctx,
                "ConfigMap Data Keys",
                "config.key",
                "value",
                data_entries,
                disable_write,
            ));
        }
        StructuredResourceForm::Unsupported { .. } => {
            if let Some(doc) = gui
                .inspector
                .openapi_doc
                .as_ref()
                .filter(|d| d.raw_schema_json.is_some())
            {
                content = content.child(render_openapi_form_builder(ctx, key, doc, disable_write));
            } else {
                content = content.child(empty_state_with_action::<S>(
                    Some(&ICON_EMPTY_INSPECT),
                    tr_key(lang, MsgKey::InspectorForm),
                    tr_key(lang, MsgKey::FormUnsupportedKind),
                    None,
                    theme,
                    Option::<fn(&mut S, &mut Tx)>::None,
                ));
            }
        }
    }

    let mut root = col()
        .key("inspector-form-tab")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0);
    if gui.inspector.key.is_some() {
        root = root
            .child(render_yaml_sub_mode_bar(ctx, key))
            .child(h_divider(k.c.border_weak));
    }
    if let Some(dirty_banner) = render_dirty_yaml_banner(ctx, key, read_only) {
        root = root.child(dirty_banner).child(h_divider(k.c.border_weak));
    }
    root.child(bar).child(h_divider(k.c.border_weak)).child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k),
    )
}

fn render_form_kv_card<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    title: &str,
    key_placeholder: &str,
    val_placeholder: &str,
    pairs: &[(String, String)],
    disable_write: bool,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let k_in = TextInput::new(&gui.widgets.form_kv_key_edit)
        .placeholder(key_placeholder)
        .label("Key")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_kv_key_edit)
        .build(k)
        .w(116.0);
    let v_in = TextInput::new(&gui.widgets.form_kv_val_edit)
        .placeholder(val_placeholder)
        .label("Value")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_kv_val_edit)
        .build(k)
        .grow(1.0)
        .min_w(110.0);

    let mut card = card_shell(theme)
        .child(text(title).font(theme.ty_section).color(k.c.text_base))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(k_in)
                .child(v_in)
                .child(
                    Button::new("+ Set")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(disable_write)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::AddFormKeyValue);
                        })
                        .build(k)
                        .key("form-kv-add-btn"),
                ),
        );

    for (idx, (ek, ev)) in pairs.iter().enumerate() {
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(ek.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent)
                        .w(116.0)
                        .truncate(),
                )
                .child(
                    text(ev.clone())
                        .font(theme.ty_mono_code)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new("×")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(disable_write)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveFormKeyValue(idx));
                        })
                        .build(k)
                        .label(tr(ctx.lang, "action.delete")),
                ),
        );
    }
    card
}

/// Deterministic, zero-dependency JSON -> YAML serializer used by the `P1-2` CRD OpenAPI Form
/// Builder to sync edits cleanly into `inspector.yaml_draft` (activating `DirtyYamlBanner`).
#[must_use]
fn json_value_to_yaml(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn format_yaml_scalar_safe(s: &str) -> String {
    let needs_quote = s.is_empty()
        || s.starts_with([
            ' ', '-', '?', ':', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%',
            '@', '`',
        ])
        || s.ends_with(' ')
        || s.contains(['\n', '\r', '\t', ':'])
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "~" | "yes" | "no" | "on" | "off"
        )
        || s.parse::<f64>().is_ok();
    if !needs_quote {
        return s.to_owned();
    }
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

fn write_yaml_value(value: &serde_json::Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => out.push_str(&format_yaml_scalar_safe(s)),
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str("- ");
                match item {
                    serde_json::Value::Object(map) if !map.is_empty() => {
                        let mut first = true;
                        for (k, v) in map {
                            if !first {
                                out.push('\n');
                                out.push_str(&pad);
                                out.push_str("  ");
                            }
                            first = false;
                            out.push_str(&format_yaml_scalar_safe(k));
                            out.push(':');
                            if is_yaml_compound(v) {
                                out.push('\n');
                                write_yaml_value(v, indent + 4, out);
                            } else {
                                out.push(' ');
                                write_yaml_value(v, indent + 4, out);
                            }
                        }
                    }
                    other => {
                        if is_yaml_compound(other) {
                            out.push('\n');
                            write_yaml_value(other, indent + 2, out);
                        } else {
                            write_yaml_value(other, indent + 2, out);
                        }
                    }
                }
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                out.push_str(&format_yaml_scalar_safe(k));
                out.push(':');
                if is_yaml_compound(v) {
                    out.push('\n');
                    write_yaml_value(v, indent + 2, out);
                } else {
                    out.push(' ');
                    write_yaml_value(v, indent + 2, out);
                }
            }
        }
    }
}

fn is_yaml_compound(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(m) => !m.is_empty(),
        _ => false,
    }
}

/// Builds a baseline resource JSON object when `inspector.raw_json` is absent.
fn base_resource_json_for_form(gui: &crate::state::GuiState, key: &ObjectKey) -> serde_json::Value {
    if let Some(raw) = &gui.inspector.raw_json {
        return raw.clone();
    }
    let api_version = if key.kind.group.is_empty() {
        key.kind.version.clone()
    } else {
        format!("{}/{}", key.kind.group, key.kind.version)
    };
    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "name".to_owned(),
        serde_json::Value::String(key.name.clone()),
    );
    if let Some(ns) = &key.namespace {
        metadata.insert(
            "namespace".to_owned(),
            serde_json::Value::String(ns.clone()),
        );
    }
    serde_json::json!({
        "apiVersion": api_version,
        "kind": key.kind.kind,
        "metadata": metadata,
        "spec": {},
    })
}

/// Applies a schema-driven form edit to `raw_json` + `yaml_draft` (activating `DirtyYamlBanner`).
/// Fail-closed under Read-Only (including impersonation forced RO).
fn apply_openapi_form_edit(
    gui: &mut crate::state::GuiState,
    key: &ObjectKey,
    path: &[String],
    value: Option<serde_json::Value>,
) {
    if gui.is_read_only(Some(&key.cluster_id))
        || clustivo_core::is_excluded_form_kind(&key.kind.kind)
    {
        return;
    }
    let mut doc = base_resource_json_for_form(gui, key);
    clustivo_core::set_json_value_at_path(&mut doc, path, value);
    let yaml = json_value_to_yaml(&doc);
    gui.inspector.raw_json = Some(doc);
    gui.inspector.yaml_draft = yaml.clone();
    gui.inspector.yaml_editing = true;
    gui.widgets.yaml_editor_edit = rune::TextEdit::new(yaml);
    gui.inspector.yaml_validation_error = None;
    gui.inspector.yaml_validation_deferred = false;
    gui.bump_revision();
}

/// Parses a scalar text edit into a JSON value according to the OpenAPI field kind.
fn parse_openapi_scalar_value(
    kind: &OpenApiFormFieldKind,
    int_or_string: bool,
    raw: &str,
) -> Option<serde_json::Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match kind {
        OpenApiFormFieldKind::Integer => trimmed
            .parse::<i64>()
            .ok()
            .map(|n| serde_json::Value::Number(n.into()))
            .or_else(|| int_or_string.then(|| serde_json::Value::String(trimmed.to_owned()))),
        OpenApiFormFieldKind::Number => trimmed
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(serde_json::Value::Number)
            .or_else(|| int_or_string.then(|| serde_json::Value::String(trimmed.to_owned()))),
        OpenApiFormFieldKind::Boolean => match trimmed.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(serde_json::Value::Bool(true)),
            "false" | "0" | "no" => Some(serde_json::Value::Bool(false)),
            _ => None,
        },
        OpenApiFormFieldKind::RawJson => serde_json::from_str::<serde_json::Value>(trimmed)
            .ok()
            .or_else(|| Some(serde_json::Value::String(raw.to_owned()))),
        _ => Some(serde_json::Value::String(raw.to_owned())),
    }
}

/// Renders the `P1-2` Client-Side CRD OpenAPI Form Builder driven by `OpenApiSchemaDoc::raw_schema_json`.
fn render_openapi_form_builder<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    doc: &OpenApiSchemaDoc,
    disable_write: bool,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;

    let schema = clustivo_core::build_openapi_form_schema_from_doc(doc);
    if schema.fields.is_empty() {
        return empty_state_with_action::<S>(
            Some(&ICON_EMPTY_INSPECT),
            tr_key(lang, MsgKey::InspectorForm),
            tr(lang, "form_builder.empty_schema"),
            None,
            theme,
            Option::<fn(&mut S, &mut Tx)>::None,
        );
    }

    let current_doc = base_resource_json_for_form(gui, key);
    let validation_errors = clustivo_core::validate_openapi_form_values(&schema, &current_doc);
    let error_map: std::collections::BTreeMap<String, String> =
        validation_errors.iter().cloned().collect();

    let mut header_badges = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(dual_status_pill(
            tr(lang, "form_builder.crd_schema_badge"),
            StatusGlyph::CircleFilled,
            k.c.info,
            theme,
        ))
        .child(chip_pill(
            &format!("{}/{}", schema.api_version, schema.kind),
            theme,
        ));

    if schema.truncated {
        header_badges = header_badges.child(dual_status_pill(
            tr(lang, "form_builder.truncated_note"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        ));
    }
    if !validation_errors.is_empty() {
        header_badges = header_badges.child(dual_status_pill(
            &tr_fmt(
                lang,
                "form_builder.validation_errors",
                &[("count", &validation_errors.len().to_string())],
            ),
            StatusGlyph::Diamond,
            theme.k8s.failed,
            theme,
        ));
    }
    if disable_write {
        header_badges = header_badges.child(dual_status_pill(
            tr(lang, "form_builder.readonly_disabled"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
            theme,
        ));
    }

    let mut root = col()
        .key("openapi-form-builder")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(header_badges);

    let active_edit_key = gui.widgets.form_kv_key_edit.text.clone();
    for node in &schema.fields {
        root = root.child(render_openapi_form_node(
            ctx,
            key,
            node,
            &current_doc,
            &error_map,
            &active_edit_key,
            disable_write,
            0,
        ));
    }

    root
}

#[allow(clippy::too_many_arguments)]
fn render_openapi_form_node<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    node: &OpenApiFormFieldNode,
    current_doc: &serde_json::Value,
    error_map: &std::collections::BTreeMap<String, String>,
    active_edit_key: &str,
    disable_write: bool,
    depth: usize,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;

    let path_joined = node.path.join(".");
    let cur_val = clustivo_core::get_json_value_at_path(current_doc, &node.path);
    let field_err = error_map.get(&path_joined);
    let title = node.title.as_deref().unwrap_or(&node.key);
    let safe_indent = (depth.min(4) as f32) * 8.0;

    let mut meta_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(title.to_owned())
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    if node.required {
        meta_row = meta_row.child(dual_status_pill(
            tr(lang, "form_builder.required_tag"),
            StatusGlyph::CircleFilled,
            theme.k8s.pending,
            theme,
        ));
    }
    if node.deprecated {
        meta_row = meta_row.child(dual_status_pill(
            tr(lang, "form_builder.deprecated_tag"),
            StatusGlyph::Triangle,
            theme.k8s.failed,
            theme,
        ));
    }

    let mut card = col()
        .key(format!("openapi-field-{path_joined}"))
        .w_full()
        .min_w(0.0)
        .pl(safe_indent + 8.0)
        .pr(8.0)
        .py(6.0)
        .gap(4.0)
        .radius(6.0)
        .fill(if depth == 0 {
            k.c.layer_01
        } else {
            k.c.bg_deep
        })
        .border(
            1.0,
            if field_err.is_some() {
                theme.k8s.failed.border
            } else {
                k.c.border_muted
            },
        )
        .child(meta_row);

    if !node.description.trim().is_empty() {
        card = card.child(
            text(node.description.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if let Some(err_msg) = field_err {
        card = card.child(
            text(err_msg.clone())
                .font(k.ty.small_medium)
                .color(theme.k8s.failed.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    let is_selected_edit = active_edit_key == path_joined;

    match &node.field_kind {
        OpenApiFormFieldKind::Boolean => {
            let cur_bool = cur_val.and_then(|v| v.as_bool());
            let k_true = key.clone();
            let p_true = node.path.clone();
            let k_false = key.clone();
            let p_false = node.path.clone();
            card = card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .child(
                        Button::new("true")
                            .variant(if cur_bool == Some(true) {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Small)
                            .disabled(disable_write)
                            .on_press(move |s: &mut S, _tx: &mut Tx| {
                                apply_openapi_form_edit(
                                    s.gui_mut(),
                                    &k_true,
                                    &p_true,
                                    Some(serde_json::Value::Bool(true)),
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("false")
                            .variant(if cur_bool == Some(false) {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Small)
                            .disabled(disable_write)
                            .on_press(move |s: &mut S, _tx: &mut Tx| {
                                apply_openapi_form_edit(
                                    s.gui_mut(),
                                    &k_false,
                                    &p_false,
                                    Some(serde_json::Value::Bool(false)),
                                );
                            })
                            .build(k),
                    ),
            );
        }
        OpenApiFormFieldKind::Enum { options } => {
            let cur_str = cur_val
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .or_else(|| cur_val.map(|v| v.to_string()));
            let mut opts_row = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
            for opt in options.iter().take(16) {
                let is_active = cur_str.as_deref() == Some(opt.as_str());
                let k_opt = key.clone();
                let p_opt = node.path.clone();
                let val_opt = opt.clone();
                opts_row = opts_row.child(
                    Button::new(opt.clone())
                        .variant(if is_active {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .disabled(disable_write)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            apply_openapi_form_edit(
                                s.gui_mut(),
                                &k_opt,
                                &p_opt,
                                Some(serde_json::Value::String(val_opt.clone())),
                            );
                        })
                        .build(k),
                );
            }
            card = card.child(opts_row);
        }
        OpenApiFormFieldKind::StringArray => {
            let items: Vec<String> = cur_val
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let mut chips = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
            for (idx, item) in items.iter().enumerate() {
                let k_rm = key.clone();
                let p_rm = node.path.clone();
                let mut next_items = items.clone();
                next_items.remove(idx);
                chips = chips.child(
                    row()
                        .shrink()
                        .min_w(0.0)
                        .gap(4.0)
                        .center_y()
                        .child(chip_pill(item, theme))
                        .child(
                            Button::new(tr(lang, "form_builder.remove_item"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .disabled(disable_write)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    let val = serde_json::Value::Array(
                                        next_items
                                            .iter()
                                            .cloned()
                                            .map(serde_json::Value::String)
                                            .collect(),
                                    );
                                    apply_openapi_form_edit(s.gui_mut(), &k_rm, &p_rm, Some(val));
                                })
                                .build(k),
                        ),
                );
            }
            card = card.child(chips);
            if is_selected_edit && !disable_write {
                let k_add = key.clone();
                let p_add = node.path.clone();
                let base_items = items.clone();
                card = card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            TextInput::new(&gui.widgets.form_kv_val_edit)
                                .placeholder(title)
                                .label(title)
                                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_kv_val_edit)
                                .build(k)
                                .grow(1.0)
                                .min_w(120.0),
                        )
                        .child(
                            Button::new(tr(lang, "form_builder.add_item"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    let new_item =
                                        s.gui().widgets.form_kv_val_edit.text.trim().to_owned();
                                    if new_item.is_empty() {
                                        return;
                                    }
                                    let mut next = base_items.clone();
                                    next.push(new_item);
                                    let val = serde_json::Value::Array(
                                        next.into_iter().map(serde_json::Value::String).collect(),
                                    );
                                    s.gui_mut().widgets.form_kv_val_edit = rune::TextEdit::new("");
                                    apply_openapi_form_edit(s.gui_mut(), &k_add, &p_add, Some(val));
                                })
                                .build(k),
                        ),
                );
            } else {
                let sel_path = path_joined.clone();
                card = card.child(
                    row().w_full().min_w(0.0).child(
                        Button::new(tr(lang, "form_builder.add_item"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(disable_write)
                            .on_press(move |s: &mut S, _tx: &mut Tx| {
                                s.gui_mut().widgets.form_kv_key_edit =
                                    rune::TextEdit::new(sel_path.clone());
                                s.gui_mut().widgets.form_kv_val_edit = rune::TextEdit::new("");
                                s.gui_mut().bump_revision();
                            })
                            .build(k),
                    ),
                );
            }
        }
        OpenApiFormFieldKind::KeyValueMap => {
            let pairs: Vec<(String, String)> = cur_val
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| {
                            let vs = v
                                .as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| v.to_string());
                            (k.clone(), vs)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for (ek, ev) in &pairs {
                let k_rm = key.clone();
                let p_rm = node.path.clone();
                let mut next_map = serde_json::Map::new();
                for (rk, rv) in &pairs {
                    if rk != ek {
                        next_map.insert(rk.clone(), serde_json::Value::String(rv.clone()));
                    }
                }
                card = card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            text(ek.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_accent)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(ev.clone())
                                .font(theme.ty_mono_code)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "form_builder.remove_item"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .disabled(disable_write)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    apply_openapi_form_edit(
                                        s.gui_mut(),
                                        &k_rm,
                                        &p_rm,
                                        Some(serde_json::Value::Object(next_map.clone())),
                                    );
                                })
                                .build(k),
                        ),
                );
            }
            if is_selected_edit && !disable_write {
                let k_add = key.clone();
                let p_add = node.path.clone();
                let base_pairs = pairs.clone();
                card = card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            TextInput::new(&gui.widgets.form_kv_val_edit)
                                .placeholder("key=value")
                                .label(title)
                                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_kv_val_edit)
                                .build(k)
                                .grow(1.0)
                                .min_w(120.0),
                        )
                        .child(
                            Button::new(tr(lang, "form_builder.add_item"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    let raw =
                                        s.gui().widgets.form_kv_val_edit.text.trim().to_owned();
                                    let Some((new_k, new_v)) = raw.split_once('=') else {
                                        return;
                                    };
                                    let new_k = new_k.trim();
                                    if new_k.is_empty() {
                                        return;
                                    }
                                    let mut next_map = serde_json::Map::new();
                                    for (rk, rv) in &base_pairs {
                                        next_map.insert(
                                            rk.clone(),
                                            serde_json::Value::String(rv.clone()),
                                        );
                                    }
                                    next_map.insert(
                                        new_k.to_owned(),
                                        serde_json::Value::String(new_v.trim().to_owned()),
                                    );
                                    s.gui_mut().widgets.form_kv_val_edit = rune::TextEdit::new("");
                                    apply_openapi_form_edit(
                                        s.gui_mut(),
                                        &k_add,
                                        &p_add,
                                        Some(serde_json::Value::Object(next_map)),
                                    );
                                })
                                .build(k),
                        ),
                );
            } else {
                let sel_path = path_joined.clone();
                card = card.child(
                    row().w_full().min_w(0.0).child(
                        Button::new(tr(lang, "form_builder.add_item"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(disable_write)
                            .on_press(move |s: &mut S, _tx: &mut Tx| {
                                s.gui_mut().widgets.form_kv_key_edit =
                                    rune::TextEdit::new(sel_path.clone());
                                s.gui_mut().widgets.form_kv_val_edit = rune::TextEdit::new("");
                                s.gui_mut().bump_revision();
                            })
                            .build(k),
                    ),
                );
            }
        }
        OpenApiFormFieldKind::Object { children } => {
            for child in children {
                card = card.child(render_openapi_form_node(
                    ctx,
                    key,
                    child,
                    current_doc,
                    error_map,
                    active_edit_key,
                    disable_write,
                    depth + 1,
                ));
            }
        }
        OpenApiFormFieldKind::ObjectArray { item_fields } => {
            let count = cur_val
                .and_then(|v| v.as_array())
                .map_or(0, std::vec::Vec::len);
            let mut summary_row = row()
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .flex_wrap()
                .shrink()
                .child(chip_pill(&format!("{count} items"), theme));
            for f in item_fields.iter().take(6) {
                summary_row = summary_row.child(chip_pill(&f.key, theme));
            }
            card = card.child(summary_row);
        }
        OpenApiFormFieldKind::String
        | OpenApiFormFieldKind::Integer
        | OpenApiFormFieldKind::Number
        | OpenApiFormFieldKind::RawJson => {
            let display_val = cur_val
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();

            if is_selected_edit && !disable_write {
                let k_apply = key.clone();
                let p_apply = node.path.clone();
                let fk_apply = node.field_kind.clone();
                let ios_apply = node.int_or_string;
                let k_clear = key.clone();
                let p_clear = node.path.clone();
                card = card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            TextInput::new(&gui.widgets.form_kv_val_edit)
                                .placeholder(title)
                                .label(title)
                                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_kv_val_edit)
                                .build(k)
                                .grow(1.0)
                                .min_w(120.0),
                        )
                        .child(
                            Button::new(tr(lang, "action.apply"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    let raw = s.gui().widgets.form_kv_val_edit.text.clone();
                                    let parsed =
                                        parse_openapi_scalar_value(&fk_apply, ios_apply, &raw);
                                    if !raw.trim().is_empty() && parsed.is_none() {
                                        return;
                                    }
                                    s.gui_mut().widgets.form_kv_key_edit = rune::TextEdit::new("");
                                    apply_openapi_form_edit(
                                        s.gui_mut(),
                                        &k_apply,
                                        &p_apply,
                                        parsed,
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "form_builder.remove_item"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    s.gui_mut().widgets.form_kv_key_edit = rune::TextEdit::new("");
                                    apply_openapi_form_edit(s.gui_mut(), &k_clear, &p_clear, None);
                                })
                                .build(k),
                        ),
                );
            } else {
                let mut val_row = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(if display_val.is_empty() {
                            "—".to_owned()
                        } else {
                            display_val.clone()
                        })
                        .font(theme.ty_mono_code)
                        .color(if display_val.is_empty() {
                            k.c.text_muted
                        } else {
                            k.c.text_base
                        })
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(60.0),
                    );
                if matches!(node.field_kind, OpenApiFormFieldKind::Integer) {
                    let cur_i = cur_val.and_then(|v| v.as_i64()).unwrap_or(0);
                    let k_dec = key.clone();
                    let p_dec = node.path.clone();
                    let k_inc = key.clone();
                    let p_inc = node.path.clone();
                    let next_dec = cur_i.saturating_sub(1);
                    let next_inc = cur_i.saturating_add(1);
                    val_row = val_row
                        .child(
                            Button::new("-")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(disable_write)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    apply_openapi_form_edit(
                                        s.gui_mut(),
                                        &k_dec,
                                        &p_dec,
                                        Some(serde_json::Value::Number(next_dec.into())),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new("+")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(disable_write)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    apply_openapi_form_edit(
                                        s.gui_mut(),
                                        &k_inc,
                                        &p_inc,
                                        Some(serde_json::Value::Number(next_inc.into())),
                                    );
                                })
                                .build(k),
                        );
                }
                let sel_path = path_joined.clone();
                let seed_val = display_val;
                val_row = val_row.child(
                    Button::new(tr_key(lang, MsgKey::ActionEdit))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(disable_write)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            s.gui_mut().widgets.form_kv_key_edit =
                                rune::TextEdit::new(sel_path.clone());
                            s.gui_mut().widgets.form_kv_val_edit =
                                rune::TextEdit::new(seed_val.clone());
                            s.gui_mut().bump_revision();
                        })
                        .build(k),
                );
                card = card.child(val_row);
            }
        }
    }

    card
}

fn render_yaml<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &clustivo_types::ObjectKey,
    read_only: bool,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let editing = gui.inspector.yaml_editing;
    let write_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true);
    let disable_write = read_only || write_gate.is_some();

    let mut controls = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            Button::new(tr_key(lang, MsgKey::InspectorHideManagedFields))
                .variant(if gui.inspector.strip_managed_fields {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleManagedFields);
                })
                .build(k)
                .key("inspector-managed-fields-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::BlameToggle))
                .variant(if gui.inspector.blame_enabled {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleYamlBlame);
                })
                .build(k)
                .key("inspector-yaml-blame-btn"),
        )
        .child(
            Button::new("Find")
                .variant(if gui.inspector.yaml_find_open {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleYamlFindBar);
                })
                .build(k)
                .key("inspector-yaml-find-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::OpenApiTitle))
                .variant(if gui.inspector.openapi_open {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleOpenApiDocs);
                })
                .build(k)
                .key("inspector-openapi-btn"),
        )
        .child(
            Button::new("+ Templates")
                .variant(if gui.inspector.templates_open {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleYamlTemplates);
                })
                .build(k)
                .key("inspector-templates-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::ExportNeatToggle))
                .variant(if gui.inspector.export_neat_yaml {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleNeatYamlExport);
                })
                .build(k)
                .key("inspector-neat-export-btn"),
        )
        .child(
            Button::new(if gui.inspector.export_neat_yaml {
                tr_key(lang, MsgKey::ActionExportNeatYaml)
            } else {
                tr_key(lang, MsgKey::ActionSaveYaml)
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SaveYamlToFile);
            })
            .build(k)
            .key("inspector-save-yaml-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::InspectorAskAi))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AskAiAboutResource);
                })
                .build(k)
                .key("inspector-ask-ai-btn"),
        )
        .child(spacer());

    if editing {
        controls = controls
            .child(
                Button::new(tr(lang, "action.dry_run"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::TriggerDryRunYaml);
                    })
                    .build(k)
                    .key("inspector-dry-run-btn"),
            )
            .child(
                Button::new(tr(lang, "action.apply"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(disable_write)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestApplyYaml {
                                force_conflicts: false,
                            },
                        );
                    })
                    .build(k)
                    .key("inspector-apply-btn"),
            )
            .child(
                Button::new(tr(lang, "action.cancel"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleYamlEditing(false));
                    })
                    .build(k),
            );
    } else {
        controls = controls.child(
            Button::new(tr(lang, "action.edit_yaml"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(disable_write)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleYamlEditing(true));
                })
                .build(k)
                .key("inspector-edit-yaml-btn"),
        );
    }

    let mut body = col().w_full().h_full().min_w(0.0).min_h(0.0);
    if gui.inspector.key.is_some() {
        body = body
            .child(render_yaml_sub_mode_bar(ctx, key))
            .child(h_divider(k.c.border_weak));
    }
    if let Some(dirty_banner) = render_dirty_yaml_banner(ctx, key, read_only) {
        body = body.child(dirty_banner).child(h_divider(k.c.border_weak));
    }
    body = body.child(controls).child(h_divider(k.c.border_weak));

    // YAML FindBar (`F-06.3`)
    if gui.inspector.yaml_find_open {
        let needle = gui.inspector.yaml_find_query.trim().to_ascii_lowercase();
        let src = if editing {
            &gui.widgets.yaml_editor_edit.text
        } else {
            &gui.inspector.yaml
        };
        let match_count = if needle.is_empty() {
            0
        } else {
            src.lines()
                .filter(|l| l.to_ascii_lowercase().contains(&needle))
                .count()
        };
        let find_input = TextInput::new(&gui.widgets.yaml_find_edit)
            .placeholder(tr(lang, "inspector.find_in_yaml_placeholder"))
            .label(tr(lang, "inspector.find_in_yaml_placeholder"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.yaml_find_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let q = s.gui().widgets.yaml_find_edit.text.clone();
                dispatch(s, tx, GuiAction::SetYamlFindQuery(q));
            })
            .build(k)
            .grow(1.0)
            .min_w(120.0);

        body = body.child(
            row()
                .key("yaml-find-bar")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(5.0)
                .gap(6.0)
                .center_y()
                .fill(k.c.layer_02)
                .child(find_input)
                .child(chip_pill(&format!("{match_count} lines"), theme)),
        );
    }

    // 36 Built-In YAML Templates Panel w/ cluster-aware dimming (`F-06.8`)
    if gui.inspector.templates_open {
        body = body.child(render_yaml_templates_panel(ctx, disable_write));
    }

    // Neat GitOps Export indicator (`F-06.10`)
    if gui.inspector.export_neat_yaml {
        body = body.child(
            row()
                .key("yaml-neat-export-hint")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(4.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .fill(k.c.info.bg)
                .child(status_pill(tr(lang, "export.neat_toggle"), k.c.info, theme))
                .child(
                    text(tr(lang, "export.neat_hint"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(140.0),
                ),
        );
    }

    // Clickable YAML Cross-Resource Jump Links (`F-06.3`), cached per YAML text + neat toggle.
    let (active_yaml_text, cross_refs) = {
        use std::hash::{Hash, Hasher};
        struct CachedYamlRender {
            hash: u64,
            neat: bool,
            text: std::rc::Rc<str>,
            refs: Vec<crate::state::YamlCrossRef>,
        }
        thread_local! {
            static YAML_RENDER_CACHE: std::cell::RefCell<Option<CachedYamlRender>> =
                const { std::cell::RefCell::new(None) };
        }
        let raw_src: &str = if editing {
            gui.widgets.yaml_editor_edit.text.as_str()
        } else {
            gui.inspector.yaml.as_str()
        };
        let neat = !editing && gui.inspector.export_neat_yaml && !raw_src.is_empty();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        raw_src.len().hash(&mut h);
        raw_src.hash(&mut h);
        // `format_inspector_yaml_for_export` may consult `raw_json` when neat-exporting.
        if neat {
            if let Some(ref raw_j) = gui.inspector.raw_json {
                true.hash(&mut h);
                raw_j.hash(&mut h);
            } else {
                false.hash(&mut h);
            }
        }
        let hash = h.finish();
        YAML_RENDER_CACHE.with(|cache| {
            let mut slot = cache.borrow_mut();
            if let Some(c) = slot.as_ref()
                && c.hash == hash
                && c.neat == neat
            {
                return (std::rc::Rc::clone(&c.text), c.refs.clone());
            }
            let formatted: std::rc::Rc<str> = if neat {
                std::rc::Rc::from(gui.format_inspector_yaml_for_export(raw_src))
            } else {
                std::rc::Rc::from(raw_src)
            };
            let refs = extract_yaml_cross_refs(&formatted);
            *slot = Some(CachedYamlRender {
                hash,
                neat,
                text: std::rc::Rc::clone(&formatted),
                refs: refs.clone(),
            });
            (formatted, refs)
        })
    };
    if !cross_refs.is_empty() {
        let mut ref_bar = row()
            .key("yaml-cross-resource-links")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(5.0)
            .gap(5.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_muted)
            .child(text("Refs:").font(theme.ty_overline).color(k.c.text_muted));
        for cref in cross_refs.into_iter().take(8) {
            let target_key = resolve_yaml_cross_ref_key(gui, key, &cref.target_kind, &cref.name);
            let btn_label = format!("↗ {}: {}", cref.target_kind, cref.name);
            ref_bar = ref_bar.child(
                Button::new(btn_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: target_key.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k),
            );
        }
        body = body.child(ref_bar);
    }

    // >50k-char Debounced YAML Validation Bar (`F-06.3`)
    if active_yaml_text.len() > LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES
        || gui.inspector.yaml_validation_error.is_some()
        || gui.inspector.yaml_validation_deferred
    {
        let mut val_bar = row()
            .key("yaml-validation-status-bar")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(4.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(if gui.inspector.yaml_validation_error.is_some() {
                k.c.danger.bg
            } else {
                k.c.layer_02
            });
        if active_yaml_text.len() > LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES {
            val_bar = val_bar.child(chip_pill(
                &format!(
                    "Large YAML ({} KB) • debounced validation",
                    active_yaml_text.len() / 1024
                ),
                theme,
            ));
        }
        if let Some(err) = &gui.inspector.yaml_validation_error {
            val_bar = val_bar.child(
                text(format!("YAML Syntax: {err}"))
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap()
                    .grow(1.0)
                    .min_w(140.0),
            );
        } else if gui.inspector.yaml_validation_deferred {
            val_bar = val_bar.child(
                text("Validation queued (debounced)…")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .grow(1.0)
                    .min_w(120.0),
            );
        }
        val_bar = val_bar.child(
            Button::new(tr(lang, "inspector.validate_yaml"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ValidateYamlNow);
                })
                .build(k),
        );
        body = body.child(val_bar);
    }

    if let Some(err) = &gui.inspector.dry_run_error {
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(6.0)
                .fill(k.c.danger.bg)
                .child(
                    text(err.clone())
                        .font(k.ty.small)
                        .color(k.c.danger.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    let code_pane = if editing {
        CodeEditor::new(&gui.widgets.yaml_editor_edit)
            .language("yaml")
            .line_numbers(true)
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.yaml_editor_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let text = s.gui().widgets.yaml_editor_edit.text.clone();
                let now = crate::state::now_epoch_ms();
                s.gui_mut().inspector.yaml_draft = text.clone();
                s.gui_mut().run_yaml_validation(&text, false, now);
                if s.gui().inspector.yaml_validation_deferred {
                    tx.wake_after_key(
                        crate::host::WAKE_YAML_VALIDATE,
                        std::time::Duration::from_millis(500),
                    );
                }
            })
            .build(k)
    } else if gui.inspector.blame_enabled {
        render_yaml_blame_gutter(ctx)
    } else if active_yaml_text.is_empty() {
        col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(skeleton_bar(0.45, 13.0, ctx.reduced_motion, theme))
            .child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr_key(lang, MsgKey::InspectorLoadingYaml),
            ))
            .child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr_key(lang, MsgKey::InspectorLoadingYaml),
            ))
    } else {
        CodeView::new(&active_yaml_text)
            .language("yaml")
            .line_numbers(true)
            .build(k)
    };

    let code_scroll = col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .padding(8.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(code_pane)
        .scroll_bar(k);

    // Responsive OpenAPI v3 Field Docs (`F-06.7`, `GUI-14`):
    // Side-by-side in Wide Modal or wide drawer (>=520px); stacked cleanly in narrow drawer.
    if gui.inspector.openapi_open {
        let is_wide = gui.inspector.presentation == InspectorPresentationMode::WideModal;
        let stack_vertically = !is_wide && ctx.inspector_width < 520.0;
        if stack_vertically {
            body.child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .child(code_scroll)
                    .child(h_divider(k.c.border_weak))
                    .child(render_openapi_docs_panel(ctx, true)),
            )
        } else {
            body.child(
                row()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .child(code_scroll)
                    .child(
                        rune::el()
                            .w(1.0)
                            .h_full()
                            .fill(k.c.border_weak)
                            .a11y_hidden(),
                    )
                    .child(render_openapi_docs_panel(ctx, false)),
            )
        }
    } else {
        body.child(code_scroll)
    }
}

fn render_openapi_docs_panel<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, stacked: bool) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let search = TextInput::new(&gui.widgets.openapi_search_edit)
        .placeholder(tr(lang, "openapi.search_placeholder"))
        .label("Search OpenAPI fields")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.openapi_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.openapi_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetOpenApiSearch(q));
        })
        .build(k)
        .w_full();

    let mut content = col()
        .key("openapi-docs-panel")
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .child(
            text(tr(lang, "openapi.title"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(search);

    if let Some(doc) = &gui.inspector.openapi_doc {
        let q = gui.inspector.openapi_search.trim().to_ascii_lowercase();
        content = content.child(chip_pill(
            &format!("{} ({})", doc.kind, doc.source_spec),
            theme,
        ));
        for field in &doc.fields {
            if !q.is_empty() && !openapi_field_matches(field, &q) {
                continue;
            }
            content = content.child(render_openapi_field_card(field, 0, &q, ctx));
        }
    } else {
        content = content
            .child(skeleton_bar(0.65, 12.0, ctx.reduced_motion, theme))
            .child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr_key(lang, MsgKey::InspectorLoadingOpenApi),
            ));
    }

    if stacked {
        col()
            .w_full()
            .h(200.0)
            .max_h(220.0)
            .min_w(0.0)
            .min_h(120.0)
            .fill(k.c.bg_deep)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k)
    } else {
        let docs_w = if gui.inspector.presentation == InspectorPresentationMode::WideModal {
            320.0
        } else {
            230.0
        };
        col()
            .w(docs_w)
            .h_full()
            .min_w(160.0)
            .min_h(0.0)
            .fill(k.c.bg_deep)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k)
    }
}

fn render_yaml_templates_panel<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, disable_write: bool) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let cats: &[(Option<YamlTemplateCategory>, &str)] = &[
        (None, "All (36)"),
        (Some(YamlTemplateCategory::Workloads), "Workloads"),
        (Some(YamlTemplateCategory::Networking), "Networking"),
        (Some(YamlTemplateCategory::ConfigAndSecrets), "Config"),
        (Some(YamlTemplateCategory::Storage), "Storage"),
        (Some(YamlTemplateCategory::Rbac), "RBAC"),
        (Some(YamlTemplateCategory::PoliciesAndQuotas), "Policies"),
    ];

    let mut cat_bar = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
    for (cat, label) in cats {
        let active = gui.inspector.templates_category == *cat;
        let c_val = *cat;
        cat_bar = cat_bar.child(
            Button::new(*label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetYamlTemplatesCategory(c_val));
                })
                .build(k),
        );
    }

    let mut tpl_list = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for tpl in &gui.yaml_templates {
        if let Some(filter_cat) = gui.inspector.templates_category
            && tpl.category != filter_cat
        {
            continue;
        }
        let yaml_insert = tpl.yaml.clone();
        let supported = tpl.supported_in_cluster;
        tpl_list = tpl_list.child(
            col().opacity(if supported { 1.0 } else { 0.45 }).child(
                Button::new(if supported {
                    tpl.name.clone()
                } else {
                    format!("{} (API N/A)", tpl.name)
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(disable_write)
                .help(tr(lang, "templates.insert"))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InsertYamlTemplate(yaml_insert.clone()));
                })
                .build(k),
            ),
        );
    }

    col()
        .key("yaml-templates-panel")
        .w_full()
        .max_h(190.0)
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text(tr(lang, "templates.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(chip_pill(
                    &format!("{} templates", gui.yaml_templates.len()),
                    theme,
                )),
        )
        .child(cat_bar)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(tpl_list)
                .scroll_bar(k),
        )
}

fn resolve_yaml_cross_ref_key(
    gui: &crate::state::GuiState,
    origin: &ObjectKey,
    target_kind: &str,
    name: &str,
) -> ObjectKey {
    let kind_ref = match target_kind {
        "ConfigMap" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            plural: "configmaps".to_owned(),
            namespaced: true,
            short_names: vec!["cm".to_owned()],
            category: ResourceCategory::Config,
        },
        "Secret" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: ResourceCategory::Config,
        },
        "PersistentVolumeClaim" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "PersistentVolumeClaim".to_owned(),
            plural: "persistentvolumeclaims".to_owned(),
            namespaced: true,
            short_names: vec!["pvc".to_owned()],
            category: ResourceCategory::Storage,
        },
        "ServiceAccount" => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ServiceAccount".to_owned(),
            plural: "serviceaccounts".to_owned(),
            namespaced: true,
            short_names: vec!["sa".to_owned()],
            category: ResourceCategory::Rbac,
        },
        other => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: other.to_owned(),
            plural: format!("{}s", other.to_ascii_lowercase()),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
    };
    if let Some(cs) = gui.clusters.get(&origin.cluster_id)
        && let Some(recs) = cs.resources_by_kind.get(&kind_ref.canonical_key())
        && let Some(found) = recs
            .iter()
            .find(|r| r.key.name == name && r.key.namespace == origin.namespace)
    {
        return found.key.clone();
    }
    ObjectKey {
        cluster_id: origin.cluster_id.clone(),
        kind: kind_ref,
        namespace: origin.namespace.clone(),
        name: name.to_owned(),
        uid: ResourceUid::from(format!(
            "ref:{}:{}:{}",
            origin.cluster_id.0, target_kind, name
        )),
    }
}

fn render_diff<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Diff Sub-Mode Bar: Manifest/Dry-Run/409 Conflict vs Local Git/Kustomize/Helm Drift (`F-06.4`, `F-06.9`)
    let mode_bar = row()
        .key("inspector-diff-mode-bar")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
        .child(
            Button::new(tr_key(lang, MsgKey::InspectorConflictDiffTitle))
                .variant(
                    if gui.inspector.diff_sub_mode == DiffSubMode::ManifestDiff {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    },
                )
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDiffSubMode(DiffSubMode::ManifestDiff));
                })
                .build(k)
                .key("diff-mode-manifest-btn"),
        )
        .child(
            Button::new(tr(lang, "drift.title"))
                .variant(if gui.inspector.diff_sub_mode == DiffSubMode::LocalDrift {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDiffSubMode(DiffSubMode::LocalDrift));
                })
                .build(k)
                .key("diff-mode-local-drift-btn"),
        );

    let mut top_section = col().w_full().min_w(0.0);
    if gui.inspector.key.is_some() {
        top_section = top_section
            .child(render_yaml_sub_mode_bar(ctx, key))
            .child(h_divider(k.c.border_weak));
    }
    if let Some(dirty_banner) =
        render_dirty_yaml_banner(ctx, key, gui.is_read_only(Some(&key.cluster_id)))
    {
        top_section = top_section
            .child(dirty_banner)
            .child(h_divider(k.c.border_weak));
    }
    top_section = top_section
        .child(mode_bar)
        .child(h_divider(k.c.border_weak));

    // 3-Way 409 Conflict Merge Banner & Summary (`F-06.4`: base, user_edited, latest_live)
    if let Some(cm) = &gui.inspector.conflict_merge {
        let base_lines = cm.base_yaml.lines().count();
        let mine_lines = cm.user_edited_yaml.lines().count();
        let live_lines = cm.latest_live_yaml.lines().count();
        let conflict_card = col()
            .key("inspector-conflict-merge-3way")
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(6.0)
            .fill(theme.k8s.failed.bg)
            .border(1.0, theme.k8s.failed.border)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        "409 Conflict — 3-Way Merge",
                        theme.k8s.failed,
                        theme,
                    ))
                    .child(chip_pill(&format!("Base: {base_lines}L"), theme))
                    .child(chip_pill(&format!("Your Draft: {mine_lines}L"), theme))
                    .child(chip_pill(&format!("Latest Live: {live_lines}L"), theme)),
            )
            .child(
                text(cm.error_message.clone())
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .child(
                        Button::new(tr_key(lang, MsgKey::InspectorKeepMineForceSsa))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ResolveConflictUseMine);
                            })
                            .build(k)
                            .key("conflict-resolve-mine-btn"),
                    )
                    .child(
                        Button::new(tr_key(lang, MsgKey::InspectorAcceptLatestLive))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ResolveConflictUseLive);
                            })
                            .build(k)
                            .key("conflict-resolve-live-btn"),
                    )
                    .child(
                        Button::new(tr_key(lang, MsgKey::InspectorDismiss))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DismissConflictMerge);
                            })
                            .build(k),
                    ),
            );
        top_section = top_section
            .child(conflict_card)
            .child(h_divider(k.c.border_weak));
    }

    if gui.inspector.diff_sub_mode == DiffSubMode::LocalDrift {
        let path_in = TextInput::new(&gui.widgets.local_drift_path_edit)
            .placeholder(tr(lang, "drift.path_placeholder"))
            .label("Local Manifests Folder")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.local_drift_path_edit)
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                let p = s.gui().widgets.local_drift_path_edit.text.clone();
                dispatch(s, tx, GuiAction::RunLocalDriftDiff(p));
            })
            .build(k)
            .key("local-drift-path-input")
            .grow(1.0)
            .min_w(140.0);

        let drift_bar = row()
            .key("local-drift-toolbar")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.layer_01)
            .child(path_in)
            .child(
                Button::new(tr(lang, "drift.run"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let p = s.gui().widgets.local_drift_path_edit.text.clone();
                        dispatch(s, tx, GuiAction::RunLocalDriftDiff(p));
                    })
                    .build(k)
                    .key("local-drift-run-btn"),
            );

        top_section = top_section
            .child(drift_bar)
            .child(h_divider(k.c.border_weak));

        let entries = gui
            .active_cluster_state()
            .map(|c| c.local_drift_entries.as_slice())
            .unwrap_or(&[]);
        if !entries.is_empty() {
            let mut entries_strip = row()
                .key("local-drift-entries-list")
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(6.0)
                .gap(5.0)
                .flex_wrap()
                .shrink()
                .fill(k.c.bg_deep);
            for (idx, entry) in entries.iter().enumerate() {
                let selected = gui.inspector.local_drift_selected_idx == Some(idx);
                let (st_lbl, st_cols) = match entry.status {
                    LocalDriftStatus::InSync => (tr(lang, "drift.in_sync"), theme.k8s.running),
                    LocalDriftStatus::Drifted => (tr(lang, "drift.drifted"), theme.k8s.pending),
                    LocalDriftStatus::LocalOnly => (tr(lang, "drift.local_only"), k.c.info),
                    LocalDriftStatus::ClusterOnly => {
                        (tr(lang, "drift.cluster_only"), theme.k8s.failed)
                    }
                    LocalDriftStatus::ParseError => ("Parse Error", theme.k8s.failed),
                };
                entries_strip = entries_strip.child(
                    row()
                        .role("button")
                        .label(format!("{}/{} ({st_lbl})", entry.kind, entry.name))
                        .gap(4.0)
                        .center_y()
                        .px(6.0)
                        .py(3.0)
                        .radius(6.0)
                        .fill(if selected { k.c.layer_02 } else { k.c.layer_01 })
                        .border(
                            1.0,
                            if selected {
                                k.c.text_accent
                            } else {
                                st_cols.border
                            },
                        )
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectLocalDriftEntry(idx));
                        })
                        .child(status_pill(st_lbl, st_cols, theme))
                        .child(
                            text(format!("{}/{}", entry.kind, entry.name))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                );
            }
            top_section = top_section
                .child(entries_strip)
                .child(h_divider(k.c.border_weak));
        }
    } else {
        // Cross-Resource Drift Diff Picker (`F-06.5`) — stop collecting at 6 peers.
        let canonical = key.kind.canonical_key();
        let mut peers = Vec::with_capacity(6);
        'peer_scan: for cid in &gui.cluster_order {
            if let Some(cs) = gui.clusters.get(cid)
                && let Some(recs) = cs.resources_by_kind.get(&canonical)
            {
                for r in recs {
                    if r.key != *key {
                        peers.push(r.key.clone());
                        if peers.len() >= 6 {
                            break 'peer_scan;
                        }
                    }
                }
            }
        }

        let mut picker_bar = row()
            .key("cross-resource-diff-picker")
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(6.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(k.c.layer_01)
            .child(
                text("Compare vs:")
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            );

        for peer in peers.into_iter().take(6) {
            let left_k = key.clone();
            let right_k = peer.clone();
            let active = gui.inspector.diff_compare_target.as_ref() == Some(&peer);
            picker_bar = picker_bar.child(
                Button::new(format!("{}/{}", peer.cluster_id.0, peer.name))
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CompareResources {
                                left: left_k.clone(),
                                right: right_k.clone(),
                            },
                        );
                    })
                    .build(k),
            );
        }
        top_section = top_section
            .child(picker_bar)
            .child(h_divider(k.c.border_weak));
    }

    let body = if gui.inspector.diff_left.is_empty() && gui.inspector.diff_right.is_empty() {
        empty_state_with_action::<S>(
            Some(&ICON_EMPTY_INSPECT),
            tr_key(lang, MsgKey::InspectorNoDiffTitle),
            if gui.inspector.diff_sub_mode == DiffSubMode::LocalDrift {
                tr_key(lang, MsgKey::InspectorNoDiffLocalHint)
            } else {
                tr_key(lang, MsgKey::InspectorNoDiffPeerHint)
            },
            None,
            theme,
            Option::<fn(&mut S, &mut Tx)>::None,
        )
    } else {
        let diff_el = DiffView::new(
            |s: &S| &s.gui().widgets.yaml_diff,
            |s: &mut S| &mut s.gui_mut().widgets.yaml_diff,
        )
        .key("inspector-diff-view")
        .build(ctx.host, k);

        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(10.0)
                    .py(5.0)
                    .gap(8.0)
                    .fill(k.c.bg_deep)
                    .child(
                        text(format!(
                            "{} ({} -> {})",
                            gui.inspector.diff_title,
                            gui.inspector.diff_left_label,
                            gui.inspector.diff_right_label
                        ))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    ),
            )
            .child(h_divider(k.c.border_weak))
            .child(
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .child(diff_el),
            )
    };

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(top_section)
        .child(body)
}

/// Embedded 1/2-Hop Object Ego Map tab inside Inspector (`F-11.3`).
fn render_ego_map<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let hop_bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(tr(lang, "inspector.ego_map"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            Button::new(tr(lang, "topology.ego_1hop"))
                .variant(if gui.inspector.ego_hops == 1 {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetInspectorEgoHops(1));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "topology.ego_2hop"))
                .variant(if gui.inspector.ego_hops == 2 {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetInspectorEgoHops(2));
                })
                .build(k),
        );

    let graph = gui.inspector.ego_graph.as_ref().or_else(|| {
        gui.clusters
            .get(&key.cluster_id)
            .and_then(|c| c.topology.as_ref())
    });

    let content = if let Some(g) = graph {
        let mut list = col().w_full().min_w(0.0).padding(10.0).gap(8.0);
        list = list.child(
            row()
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(chip_pill(&format!("{} nodes", g.nodes.len()), theme))
                .child(chip_pill(&format!("{} edges", g.edges.len()), theme)),
        );
        for node in g.nodes.iter().take(24) {
            let nav_k = node.key.clone();
            // T4-34: Exact `ObjectKey` match (matching kind+ns+name only when UID is empty)
            let is_center = node.key == *key
                || (key.uid.0.is_empty()
                    && node.key.kind == key.kind
                    && node.key.namespace == key.namespace
                    && node.key.name == key.name);
            let badge_txt = node
                .badges
                .first()
                .map(String::as_str)
                .unwrap_or(&node.key.kind.kind);
            list = list.child(
                card_shell(theme).child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            &node.key.kind.kind,
                            theme.status_colors(badge_txt, node.health),
                            theme,
                        ))
                        .child(if is_center {
                            row()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(4.0)
                                .center_y()
                                .child(
                                    icon(&ICON_STAR_FILLED, 12.0)
                                        .color(k.c.text_accent)
                                        .shrink_by(0.0)
                                        .a11y_hidden(),
                                )
                                .child(
                                    text(node.key.name.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(0.0),
                                )
                        } else {
                            text(node.key.name.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0)
                        })
                        .child(
                            Button::new("Inspect")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::OpenInspector {
                                            key: nav_k.clone(),
                                            tab: InspectorTab::Overview,
                                        },
                                    );
                                })
                                .build(k),
                        ),
                ),
            );
        }
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list)
            .scroll_bar(k)
    } else {
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .padding(10.0)
            .gap(8.0)
            .child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr_key(lang, MsgKey::InspectorLoadingEgoMap),
            ))
            .child(empty_state_with_action::<S>(
                Some(&ICON_MAP),
                tr_key(lang, MsgKey::InspectorEgoMap),
                tr_key(lang, MsgKey::InspectorEgoMapHint),
                None,
                theme,
                Option::<fn(&mut S, &mut Tx)>::None,
            ))
    };

    col()
        .key("inspector-ego-map-tab")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(hop_bar)
        .child(h_divider(k.c.border_weak))
        .child(content)
}

/// Opt-in Container & Mounted PVC File Browser tab (`F-05.7`).
fn render_file_browser<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &clustivo_types::ObjectKey,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let fb = &gui.inspector.file_browser;
    let exec_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, false);

    let path_input = TextInput::new(&gui.widgets.file_browser_path_edit)
        .placeholder("/etc/config")
        .label("Container path")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.file_browser_path_edit)
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            let p = s.gui().widgets.file_browser_path_edit.text.clone();
            dispatch(s, tx, GuiAction::ListContainerFiles { path: p });
        })
        .build(k)
        .grow(1.0)
        .min_w(120.0);

    let parent_path = {
        let p = fb.path.trim_end_matches('/');
        match p.rfind('/') {
            Some(0) | None => "/".to_owned(),
            Some(idx) => p[..idx].to_owned(),
        }
    };

    let write_disabled = gui.is_read_only(Some(&key.cluster_id))
        || gui
            .action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true)
            .is_some();
    let k_tail = key.clone();
    let k_tar = key.clone();
    let k_up = key.clone();
    let tail_container = fb.container.clone();
    let tar_container = fb.container.clone();
    let up_container = fb.container.clone();

    let bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            Button::new("..")
                .label_with(move |font, ink| icon_label_row(&ICON_BACK, "..", ink, font))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(exec_gate.is_some())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ListContainerFiles {
                            path: parent_path.clone(),
                        },
                    );
                })
                .build(k)
                .label(tr_key(lang, MsgKey::InspectorParentDir)),
        )
        .child(path_input)
        .child(
            Button::new(tr_key(lang, MsgKey::InspectorListFiles))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(exec_gate.is_some())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let p = s.gui().widgets.file_browser_path_edit.text.clone();
                    dispatch(s, tx, GuiAction::ListContainerFiles { path: p });
                })
                .build(k),
        )
        .child(
            Button::new("Follow (tail -F)")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(exec_gate.is_some())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let p = s.gui().widgets.file_browser_path_edit.text.clone();
                    dispatch(
                        s,
                        tx,
                        GuiAction::TailContainerFile {
                            key: k_tail.clone(),
                            container: tail_container.clone(),
                            path: p,
                        },
                    );
                })
                .build(k)
                .key("inspector-files-tail-btn"),
        )
        .child(
            Button::new("Download .tar")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(exec_gate.is_some())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let p = s.gui().widgets.file_browser_path_edit.text.clone();
                    dispatch(
                        s,
                        tx,
                        GuiAction::DownloadContainerTarArchive {
                            key: k_tar.clone(),
                            container: tar_container.clone(),
                            paths: vec![p],
                            output_path: "archive.tar".to_owned(),
                        },
                    );
                })
                .build(k)
                .key("inspector-files-tar-btn"),
        )
        .child(
            Button::new("Upload")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(exec_gate.is_some() || write_disabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let p = s.gui().widgets.file_browser_path_edit.text.clone();
                    dispatch(
                        s,
                        tx,
                        GuiAction::UploadContainerFile {
                            key: k_up.clone(),
                            container: up_container.clone(),
                            remote_path: p,
                            content_base64: String::new(),
                        },
                    );
                })
                .build(k)
                .key("inspector-files-upload-btn"),
        );

    let mut content = col().w_full().min_w(0.0).padding(10.0).gap(8.0);
    if let Some(reason) = exec_gate {
        content = content.child(status_pill(reason, theme.k8s.failed, theme));
    } else {
        content = content.child(
            text(tr(lang, "files.exec_notice"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    // T4-50: Container switcher & PVC volumeMount path chips in Files tab
    let containers = extract_pod_containers(gui.find_record(key), gui.inspector.raw_json.as_ref());
    if !containers.is_empty() {
        let mut c_row = row()
            .key("inspector-files-container-bar")
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text("Container:")
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            );
        for c_name in &containers {
            let active = fb.container == *c_name
                || (fb.container.is_empty() && containers.first() == Some(c_name));
            let c_pick = c_name.clone();
            c_row = c_row.child(
                Button::new(c_name.clone())
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        s.gui_mut().inspector.file_browser.container = c_pick.clone();
                        let p = s.gui().widgets.file_browser_path_edit.text.clone();
                        dispatch(s, tx, GuiAction::ListContainerFiles { path: p });
                    })
                    .build(k),
            );
        }
        content = content.child(c_row);
    }

    let mount_paths = extract_pvc_mount_paths(gui.inspector.raw_json.as_ref(), &fb.container);
    if !mount_paths.is_empty() {
        let mut m_row = row()
            .key("inspector-files-mounts-bar")
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text("Mounts:")
                    .font(theme.ty_overline)
                    .color(k.c.text_muted),
            );
        for (vol_name, mount_path) in mount_paths {
            let mp_nav = mount_path.clone();
            let lbl = format!("{vol_name}: {mount_path}");
            let btn_lbl = lbl.clone();
            let mono_font = theme.ty_mono_num;
            m_row = m_row.child(
                Button::new(lbl)
                    .label_with(move |_font, ink| {
                        icon_label_row(&ICON_FOLDER, btn_lbl, ink, mono_font)
                    })
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        s.gui_mut().widgets.file_browser_path_edit =
                            rune::TextEdit::new(mp_nav.clone());
                        dispatch(
                            s,
                            tx,
                            GuiAction::ListContainerFiles {
                                path: mp_nav.clone(),
                            },
                        );
                    })
                    .build(k),
            );
        }
        content = content.child(m_row);
    }

    if fb.loading {
        content = content.child(render_loading_skeleton(
            tr_key(lang, MsgKey::InspectorLoadingFiles),
            2,
            ctx.reduced_motion,
            theme,
        ));
    } else if fb.entries.is_empty() {
        content = content.child(empty_state_with_action::<S>(
            Some(&ICON_FOLDER),
            tr_key(lang, MsgKey::FilesTitle),
            tr_key(lang, MsgKey::InspectorFilesBrowseHint),
            None,
            theme,
            Option::<fn(&mut S, &mut Tx)>::None,
        ));
    } else {
        for entry in &fb.entries {
            let next_path = entry.path.clone();
            let is_dir = entry.is_dir;
            content = content.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(5.0)
                    .gap(8.0)
                    .center_y()
                    .radius(5.0)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_weak)
                    .child(
                        row()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .child(
                                icon(if is_dir { &ICON_FOLDER } else { &ICON_FILE }, 13.0)
                                    .color(if is_dir {
                                        k.c.text_accent
                                    } else {
                                        k.c.text_muted
                                    })
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(entry.name.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    )
                    .child(chip_pill(&format_bytes(lang, entry.size_bytes), theme))
                    .child(
                        Button::new(if is_dir { "Open" } else { "Preview" })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                if is_dir {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::ListContainerFiles {
                                            path: next_path.clone(),
                                        },
                                    );
                                } else {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::ReadContainerFile {
                                            path: next_path.clone(),
                                        },
                                    );
                                }
                            })
                            .build(k),
                    ),
            );
        }
    }

    if let Some(prev) = &fb.preview {
        let preview_text = prev
            .utf8_preview
            .as_deref()
            .unwrap_or("<binary content — click Download File>");
        content = content.child(
            card_shell(theme)
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .child(
                            text(prev.path.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_accent)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "files.download"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DownloadContainerFile);
                                })
                                .build(k),
                        ),
                )
                .child(CodeView::new(preview_text).line_numbers(true).build(k)),
        );
    }

    if let Some(cs) = gui.clusters.get(&key.cluster_id)
        && !cs.tail_chunks.is_empty()
    {
        let tail_text = cs
            .tail_chunks
            .iter()
            .rev()
            .take(8)
            .rev()
            .flat_map(|c| c.lines.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        content = content.child(
            card_shell(theme)
                .key("inspector-files-tail-card")
                .child(
                    text(format!("tail -F ({} chunks)", cs.tail_chunks.len()))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(CodeView::new(&tail_text).line_numbers(false).build(k)),
        );
    }

    col()
        .key("inspector-files-tab")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(bar)
        .child(h_divider(k.c.border_weak))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(content)
                .scroll_bar(k),
        )
}

fn render_events<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let Some(cs) = gui.clusters.get(&key.cluster_id) else {
        return empty_state_with_action::<S>(
            Some(&crate::sidebar_icons::ICON_EVENTS),
            tr_key(ctx.lang, MsgKey::InspectorEvents),
            tr_key(ctx.lang, MsgKey::InspectorEventsConnectHint),
            None,
            theme,
            Option::<fn(&mut S, &mut Tx)>::None,
        );
    };

    // T4-16: Exact UID or exact `(kind, name)` Event matching (no loose substring `.contains`)
    let events: Vec<_> = cs
        .resources_by_kind
        .get("/v1/Event")
        .into_iter()
        .flatten()
        .filter(|e| event_matches_object(e, key))
        .collect();

    if events.is_empty() {
        return empty_state_with_action::<S>(
            Some(&crate::sidebar_icons::ICON_EVENTS),
            tr_key(ctx.lang, MsgKey::InspectorNoEvents),
            tr_key(ctx.lang, MsgKey::InspectorEventsExpireHint),
            None,
            theme,
            Option::<fn(&mut S, &mut Tx)>::None,
        );
    }

    let warn_cnt = events
        .iter()
        .filter(|e| matches!(e.health, HealthLevel::Warning | HealthLevel::Error))
        .count();
    let normal_cnt = events.len().saturating_sub(warn_cnt);

    let mut summary = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&format!("{} total", events.len()), theme));
    if warn_cnt > 0 {
        summary = summary.child(status_pill(
            &format!("{warn_cnt} Warning"),
            theme.k8s.pending,
            theme,
        ));
    }
    if normal_cnt > 0 {
        summary = summary.child(status_pill(
            &format!("{normal_cnt} Normal"),
            theme.k8s.running,
            theme,
        ));
    }

    const MAX_INSPECTOR_EVENTS: usize = 100;
    let total_events = events.len();
    let mut list = col()
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .child(summary);
    for ev in events.into_iter().take(MAX_INSPECTOR_EVENTS) {
        let colors = theme.status_colors(&ev.status_phase, ev.health);
        let dispatch = ctx.dispatch;
        let event_md = crate::state::format_event_context_markdown(ev);
        let ev_key = ev.key.clone();
        // T4-16: Read capitalized "Message" first (with lowercase fallback)
        let message_text = ev
            .extra_columns
            .get("Message")
            .or_else(|| ev.extra_columns.get("message"))
            .cloned()
            .unwrap_or_else(|| ev.key.name.clone());
        let reason = ev
            .extra_columns
            .get("Reason")
            .or_else(|| ev.extra_columns.get("reason"))
            .cloned();
        let count_str = ev
            .extra_columns
            .get("Count")
            .or_else(|| ev.extra_columns.get("count"))
            .cloned();

        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(&ev.status_phase, colors, theme));
        if let Some(r) = reason.filter(|r| !r.is_empty() && r != &ev.status_phase) {
            hdr = hdr.child(chip_pill(&r, theme));
        }
        if let Some(cnt) = count_str.filter(|c| !c.is_empty() && c != "1") {
            hdr = hdr.child(chip_pill(&format!("×{cnt}"), theme));
        }
        hdr = hdr
            .child(spacer())
            .child(
                text(format_record_age(
                    ctx.lang,
                    ev.created_at_epoch_ms,
                    ctx.now_ms,
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted),
            )
            .child(
                Button::new(tr_key(ctx.lang, MsgKey::ActionCopy))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                label: "Event".to_owned(),
                                text: event_md.clone(),
                                sensitive: false,
                            },
                        );
                    })
                    .build(k),
            )
            .child(
                Button::new(tr_key(ctx.lang, MsgKey::InspectorAskAi))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::AskAiAboutTarget {
                                key: ev_key.clone(),
                                prompt_prefix: "Explain this Kubernetes Event".to_owned(),
                            },
                        );
                    })
                    .build(k),
            );

        list = list.child(
            row()
                .w_full()
                .min_w(0.0)
                .radius(8.0)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .child(el().w(3.0).radius(2.0).fill(colors.fg).a11y_hidden())
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .padding(10.0)
                        .gap(5.0)
                        .child(hdr)
                        .child(
                            text(message_text)
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                ),
        );
    }
    if total_events > MAX_INSPECTOR_EVENTS {
        list = list.child(
            text(format!(
                "… Showing {MAX_INSPECTOR_EVENTS} of {total_events} events (switch to `:ev` to inspect all)"
            ))
            .font(theme.ty_overline)
            .color(k.c.text_faint)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    }

    col()
        .w_full()
        .grow(1.0)
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list)
        .scroll_bar(k)
}

/// In-Place Secret Reveal, Auto-Clear Copy, TLS Cert Card, and Raw/Base64 Edit (`F-05.3`, `F-05.4`).
fn render_secrets<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &clustivo_types::ObjectKey,
    read_only: bool,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if key.kind.kind != "Secret" {
        return empty_state_with_action::<S>(
            Some(&crate::sidebar_icons::ICON_SECRET),
            tr_key(lang, MsgKey::InspectorNotSecretTitle),
            tr_key(lang, MsgKey::InspectorNotSecretHint),
            None,
            theme,
            Option::<fn(&mut S, &mut Tx)>::None,
        );
    }

    // T4-18: Gate Secret editing on ReadSecrets + non-read-only (not MutateWorkloads)
    let read_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ReadSecrets, false);
    let can_edit = !read_only && read_gate.is_none();

    let toggle_label = if gui.inspector.secrets_revealed {
        tr(lang, "action.hide_secret")
    } else {
        tr(lang, "action.reveal_secret")
    };

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(10.0);

    if let Some(tls_card) = render_tls_cert_card(ctx, key) {
        content = content.child(tls_card);
    }

    if let Some(reason) = read_gate {
        content = content.child(status_pill(reason, theme.k8s.failed, theme));
    }

    content = content.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                Button::new(toggle_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(read_gate.is_some())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSecretReveal);
                    })
                    .build(k)
                    .key("inspector-secret-reveal-btn"),
            )
            .child(
                Button::new(if gui.inspector.secret_edit_mode {
                    "Cancel Edit"
                } else {
                    tr(lang, "secret.edit")
                })
                .variant(if gui.inspector.secret_edit_mode {
                    ButtonVariant::Ghost
                } else {
                    ButtonVariant::Submit
                })
                .control_size(ControlSize::Small)
                .disabled(!can_edit)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSecretEditMode);
                })
                .build(k)
                .key("inspector-secret-edit-btn"),
            )
            .child(
                Button::new(if gui.inspector.secret_base64_mode {
                    tr(lang, "secret.base64")
                } else {
                    tr(lang, "secret.raw_utf8")
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSecretBase64Mode);
                })
                .build(k)
                .key("inspector-secret-encoding-btn"),
            ),
    );

    if gui.inspector.secret_edit_mode {
        let key_in = TextInput::new(&gui.widgets.secret_new_key_edit)
            .placeholder("KEY_NAME")
            .label("Secret Key")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.secret_new_key_edit)
            .build(k)
            .w(120.0);
        let val_in = TextInput::new(&gui.widgets.secret_new_val_edit)
            .placeholder(if gui.inspector.secret_base64_mode {
                "base64 payload"
            } else {
                "raw UTF-8 value"
            })
            .label("Secret Value")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.secret_new_val_edit)
            .build(k)
            .grow(1.0)
            .min_w(120.0);

        let mut edit_card = card_shell(theme).key("inspector-secret-editor-card").child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(key_in)
                .child(val_in)
                .child(
                    Button::new(tr(lang, "secret.add_key"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::AddSecretDraftKey);
                        })
                        .build(k),
                ),
        );

        let modified_count = gui
            .inspector
            .secret_rows
            .iter()
            .filter(|r| r.is_modified())
            .count();

        for (idx, row_item) in gui.inspector.secret_rows.iter().enumerate() {
            let edit_k = row_item.key.clone();
            let edit_v = if row_item.is_binary && row_item.value.is_empty() {
                row_item.raw_base64.clone()
            } else {
                row_item.value.clone()
            };
            let is_mod = row_item.is_modified();
            let row_border = if row_item.deleted {
                theme.k8s.failed.border
            } else if is_mod {
                k.c.border_focus
            } else {
                k.c.border_weak
            };

            let mut badges = row().gap(4.0).flex_wrap().shrink().min_w(0.0).center_y();
            if row_item.is_binary {
                badges = badges.child(status_pill("Binary (Base64)", theme.k8s.pending, theme));
            } else {
                badges = badges.child(chip_pill(
                    if row_item.base64_mode {
                        "Base64"
                    } else {
                        "UTF-8"
                    },
                    theme,
                ));
            }
            if row_item.deleted {
                badges = badges.child(status_pill("Deleted", theme.k8s.failed, theme));
            } else if is_mod {
                badges = badges.child(status_pill("Modified", k.c.info, theme));
            }

            edit_card = edit_card.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(6.0)
                    .gap(4.0)
                    .radius(6.0)
                    .fill(if is_mod && !row_item.deleted {
                        k.c.layer_02
                    } else {
                        k.c.bg_base
                    })
                    .border(1.0, row_border)
                    .opacity(if row_item.deleted { 0.55 } else { 1.0 })
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                text(row_item.key.clone())
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_accent)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(badges)
                            .child(spacer())
                            .child(
                                Button::new("Edit")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .disabled(row_item.deleted)
                                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                                        s.gui_mut().widgets.secret_new_key_edit =
                                            rune::TextEdit::new(edit_k.clone());
                                        s.gui_mut().widgets.secret_new_val_edit =
                                            rune::TextEdit::new(edit_v.clone());
                                    })
                                    .build(k),
                            )
                            .child({
                                let row_deleted = row_item.deleted;
                                Button::new(if row_deleted {
                                    tr_key(lang, MsgKey::SecretUndoDelete)
                                } else {
                                    tr_key(lang, MsgKey::ActionDelete)
                                })
                                .label_with(move |font, ink| {
                                    if row_deleted {
                                        text(tr_key(lang, MsgKey::SecretUndoDelete))
                                            .font(font)
                                            .color(ink)
                                    } else {
                                        icon(&ICON_TRASH, 13.0)
                                            .color(ink)
                                            .shrink_by(0.0)
                                            .a11y_hidden()
                                    }
                                })
                                .variant(if row_deleted {
                                    ButtonVariant::Outline
                                } else {
                                    ButtonVariant::Danger
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleSecretRowDeleted(idx));
                                })
                                .build(k)
                                .label(if row_deleted {
                                    tr_key(lang, MsgKey::SecretUndoDelete)
                                } else {
                                    tr_key(lang, MsgKey::ActionDelete)
                                })
                            }),
                    )
                    .child(
                        text(if row_item.deleted {
                            "[marked for deletion]".to_owned()
                        } else if row_item.is_binary && row_item.value.is_empty() {
                            row_item.raw_base64.clone()
                        } else {
                            row_item.value.clone()
                        })
                        .font(theme.ty_mono_code)
                        .color(k.c.text_base)
                        .truncate()
                        .w_full()
                        .min_w(0.0),
                    ),
            );
        }

        edit_card = edit_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(if modified_count == 0 {
                        "Untouched keys (including binary keys) are preserved verbatim."
                            .to_owned()
                    } else {
                        format!(
                            "{modified_count} modified key(s) will be patched; untouched keys stay intact."
                        )
                    })
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .grow(1.0)
                    .min_w(120.0),
                )
                .child(
                    Button::new(if modified_count > 0 {
                        format!("Save Secret ({modified_count} modified)")
                    } else {
                        "Save Secret (PatchSecretData)".to_owned()
                    })
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(modified_count == 0)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SaveSecretEdits);
                    })
                    .build(k)
                    .key("inspector-secret-save-btn"),
                ),
        );
        content = content.child(edit_card);
    } else if gui.inspector.secrets_revealed {
        let mut all_secret_keys: std::collections::BTreeSet<String> =
            gui.inspector.decoded_secrets.keys().cloned().collect();
        all_secret_keys.extend(gui.inspector.raw_secret_base64.keys().cloned());

        if all_secret_keys.is_empty() {
            content = content.child(
                text("No decoded keys returned (check RBAC permissions).")
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            // T4-18 & BUG-P1-01: Per-key eye reveal icon + Binary (Base64) safe rendering
            for sk in all_secret_keys {
                let is_binary = gui.inspector.binary_secret_keys.contains(&sk);
                let display_val = if is_binary || gui.inspector.secret_base64_mode {
                    gui.inspector
                        .raw_secret_base64
                        .get(&sk)
                        .cloned()
                        .or_else(|| gui.inspector.decoded_secrets.get(&sk).cloned())
                        .unwrap_or_default()
                } else {
                    gui.inspector
                        .decoded_secrets
                        .get(&sk)
                        .cloned()
                        .or_else(|| gui.inspector.raw_secret_base64.get(&sk).cloned())
                        .unwrap_or_default()
                };
                let mask_token = format!("|hide:{sk}|");
                let is_masked = gui.widgets.secret_edit_scratch.contains(&mask_token);
                let toggle_token = mask_token.clone();
                let copy_sk = sk.clone();
                let copy_sv = display_val.clone();
                let mut key_hdr = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(sk.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    );
                if is_binary {
                    key_hdr =
                        key_hdr.child(status_pill("Binary (Base64)", theme.k8s.pending, theme));
                }
                key_hdr = key_hdr
                    .child(spacer())
                    .child(
                        IconChromeButton::new(
                            format!("secret-mask-toggle-{sk}"),
                            if is_masked {
                                &crate::sidebar_icons::ICON_OBSERVE
                            } else {
                                &ICON_EYE_OFF
                            },
                            if is_masked {
                                tr_key(lang, MsgKey::ActionRevealSecret)
                            } else {
                                tr_key(lang, MsgKey::ActionHideSecret)
                            },
                            theme,
                        )
                        .box_size(24.0)
                        .icon_size(14.0)
                        .active(!is_masked)
                        .build(move |s: &mut S, _tx: &mut Tx| {
                            let buf = &mut s.gui_mut().widgets.secret_edit_scratch;
                            if buf.contains(&toggle_token) {
                                *buf = buf.replace(&toggle_token, "");
                            } else {
                                buf.push_str(&toggle_token);
                            }
                        }),
                    )
                    .child(
                        Button::new(tr(lang, "action.copy"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: copy_sk.clone(),
                                        text: copy_sv.clone(),
                                        sensitive: true,
                                    },
                                );
                            })
                            .build(k),
                    );
                content = content.child(
                    card_shell(theme).gap(5.0).child(key_hdr).child(
                        text(if is_masked {
                            "••••••••••••".to_owned()
                        } else {
                            display_val
                        })
                        .font(theme.ty_mono_code)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    ),
                );
            }
        }
    } else {
        content = content.child(
            card_shell(theme).child(
                text("••••••••••••  (Values redacted in memory until explicitly revealed)")
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    }

    col()
        .w_full()
        .grow(1.0)
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

fn render_actions<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &clustivo_types::ObjectKey,
    read_only: bool,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let exec_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, true);
    let pf_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::PortForward, false);
    let mutate_gate =
        gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true);
    let write_disabled = read_only || mutate_gate.is_some();

    let k_logs = key.clone();
    let k_prev_logs = key.clone();
    let k_exec = key.clone();
    let k_attach = key.clone();
    let k_debug = key.clone();
    let k_pf = key.clone();
    let k_scale = key.clone();
    let k_restart = key.clone();
    let k_pause = key.clone();
    let k_resume = key.clone();
    let k_rollback = key.clone();
    let k_trigger = key.clone();
    let k_suspend = key.clone();
    let k_unsuspend = key.clone();
    let k_evict = key.clone();
    let k_ing_def = key.clone();
    let k_delete = key.clone();
    let k_force_delete = key.clone();
    let k_finalize = key.clone();
    let replicas = gui.inspector.scale_replicas_draft;

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(12.0);

    if let Some(reason) = mutate_gate {
        content = content.child(
            row()
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .radius(6.0)
                .fill(theme.k8s.read_only.bg)
                .border(1.0, theme.k8s.read_only.border)
                .child(
                    text(reason)
                        .font(k.ty.small_medium)
                        .color(theme.k8s.read_only.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    // 5 crisp intent-grouped Action List sections (`actions.group_*`)
    let kind_str = key.kind.kind.as_str();
    let supports_logs = matches!(
        kind_str,
        "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob"
    );
    let supports_exec = kind_str == "Pod";
    let supports_pf = matches!(kind_str, "Pod" | "Service" | "Deployment" | "StatefulSet");

    let action_list_row = |title: &str,
                           subtitle: &str,
                           shortcut: Option<&str>,
                           blocked_reason: Option<&str>,
                           btn: El| {
        let mut title_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        title_row = title_row.child(
            text(title)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
        if let Some(sc) = shortcut {
            title_row = title_row.child(chip_pill(sc, theme));
        }
        if let Some(reason) = blocked_reason {
            title_row = title_row.child(status_pill(reason, theme.k8s.read_only, theme));
        }
        row()
            .w_full()
            .min_w(0.0)
            .px(8.0)
            .py(7.0)
            .gap(10.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .radius(6.0)
            .fill(k.c.bg_deep)
            .border(1.0, k.c.border_weak)
            .child(
                col()
                    .grow(1.0)
                    .min_w(160.0)
                    .gap(2.0)
                    .child(title_row)
                    .child(
                        text(subtitle)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            )
            .child(btn)
    };

    // Group 1: Observability & Logs
    if supports_logs {
        let logs_card = card_shell(theme)
            .key("actions-group-logs")
            .gap(6.0)
            .child(
                text(tr(lang, "actions.group_logs"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(action_list_row(
                tr(lang, "action.logs"),
                tr(lang, "actions.logs_desc"),
                Some("l"),
                None,
                Button::new(tr(lang, "action.logs"))
                    .variant(ButtonVariant::Outline)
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
                    .build(k),
            ))
            .child(action_list_row(
                tr(lang, "logs.previous"),
                tr(lang, "actions.prev_logs_desc"),
                Some("p"),
                None,
                Button::new(tr(lang, "logs.previous"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::StartLogsForKey {
                                key: k_prev_logs.clone(),
                                previous: true,
                            },
                        );
                    })
                    .build(k),
            ));
        content = content.child(logs_card);
    }

    // Group 2: Interactive Debugging
    if supports_exec {
        let debug_blocked = if exec_gate.is_some() {
            exec_gate
        } else if write_disabled {
            mutate_gate.or(Some(tr(lang, "shell.read_only_badge")))
        } else {
            None
        };
        let debug_card = card_shell(theme)
            .key("actions-group-debug")
            .gap(6.0)
            .child(
                text(tr(lang, "actions.group_debug"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(action_list_row(
                tr(lang, "action.exec"),
                tr(lang, "actions.exec_desc"),
                Some("s"),
                exec_gate,
                Button::new(tr(lang, "action.exec"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenTerminalForPod {
                                key: k_exec.clone(),
                            },
                        );
                    })
                    .build(k),
            ))
            .child(action_list_row(
                tr(lang, "action.attach_pod"),
                tr(lang, "actions.attach_desc"),
                None,
                exec_gate,
                Button::new(tr(lang, "action.attach_pod"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::AttachPodTerminal {
                                key: k_attach.clone(),
                            },
                        );
                    })
                    .build(k),
            ))
            .child(action_list_row(
                tr(lang, "action.debug_ephemeral"),
                tr(lang, "actions.debug_desc"),
                None,
                debug_blocked,
                Button::new(tr(lang, "action.debug_ephemeral"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some() || write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::AttachDebugContainer {
                                key: k_debug.clone(),
                            },
                        );
                    })
                    .build(k),
            ));
        content = content.child(debug_card);
    }

    // Group 3: Networking
    if supports_pf {
        let k_intercept = key.clone();
        let net_card = card_shell(theme)
            .key("actions-group-network")
            .gap(6.0)
            .child(
                text(tr(lang, "actions.group_network"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(action_list_row(
                tr(lang, "action.port_forward"),
                tr(lang, "actions.pf_desc"),
                Some("f"),
                pf_gate,
                Button::new(tr(lang, "action.port_forward"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(pf_gate.is_some())
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
                    })
                    .build(k),
            ))
            .child(action_list_row(
                tr(lang, "intercept.btn"),
                tr(lang, "actions.intercept_desc"),
                None,
                None,
                Button::new(tr(lang, "intercept.btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenTrafficInterceptModal(k_intercept.clone()),
                        );
                    })
                    .build(k)
                    .key("inspector-actions-intercept-btn"),
            ));
        content = content.child(net_card);
    }

    // Group 4: Resource & Lifecycle (Pod quick rows; kind cards follow below)
    if supports_exec {
        let k_resize = key.clone();
        let k_evict_pod = k_evict.clone();
        let pod_life_card = card_shell(theme)
            .key("actions-group-lifecycle")
            .gap(6.0)
            .child(
                text(tr(lang, "actions.group_lifecycle"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(action_list_row(
                tr(lang, "resize.btn"),
                tr(lang, "actions.resize_desc"),
                None,
                if write_disabled {
                    mutate_gate.or(Some(tr(lang, "shell.read_only_badge")))
                } else {
                    None
                },
                Button::new(tr(lang, "resize.btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenPodResizeModal(k_resize.clone()));
                    })
                    .build(k)
                    .key("inspector-actions-pod-resize-btn"),
            ))
            .child(action_list_row(
                tr(lang, "action.evict_pod"),
                tr(lang, "actions.evict_desc"),
                None,
                if write_disabled {
                    mutate_gate.or(Some(tr(lang, "shell.read_only_badge")))
                } else {
                    None
                },
                Button::new(tr(lang, "action.evict_pod"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestMutation(ConfirmActionKind::EvictPod {
                                key: k_evict_pod.clone(),
                            }),
                        );
                    })
                    .build(k),
            ));
        content = content.child(pod_life_card);
    }

    // Kind-specific Action Dialogs: Node Cordon/Uncordon/Drain (`F-04.6`, `F-14.3`)
    if key.kind.kind == "Node" {
        let cid_c = key.cluster_id.clone();
        let node_c = key.name.clone();
        let cid_u = key.cluster_id.clone();
        let node_u = key.name.clone();
        let dd = &gui.inspector.drain_dialog;

        let mut node_card = card_shell(theme)
            .key("inspector-node-ops-card")
            .child(
                text("Node Maintenance (Cordon & PDB-Aware Drain)")
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .child(
                        Button::new(tr(lang, "node.cordon"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestMutation(ConfirmActionKind::CordonNode {
                                        cluster_id: cid_c.clone(),
                                        node_name: node_c.clone(),
                                        cordon: true,
                                    }),
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "node.uncordon"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestMutation(ConfirmActionKind::CordonNode {
                                        cluster_id: cid_u.clone(),
                                        node_name: node_u.clone(),
                                        cordon: false,
                                    }),
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "node.drain"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleDrainDialog);
                            })
                            .build(k),
                    ),
            );

        if dd.open {
            let grace_in = TextInput::new(&gui.widgets.drain_grace_edit)
                .placeholder("30")
                .label(tr(lang, "node.drain_grace_period"))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.drain_grace_edit)
                .build(k)
                .w(68.0);
            node_card = node_card
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            Button::new(tr_key(lang, MsgKey::NodeDrainIgnoreDaemonSets))
                                .variant(if dd.ignore_daemonsets {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Ghost
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleDrainIgnoreDaemonSets);
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr_key(lang, MsgKey::NodeDrainDeleteEmptyDir))
                                .variant(if dd.delete_emptydir_data {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Ghost
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleDrainDeleteEmptyDir);
                                })
                                .build(k),
                        )
                        .child(
                            text(format!("{}:", tr(lang, "node.drain_grace_period")))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(grace_in),
                )
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .min_w(0.0)
                        .child(
                            Button::new(tr(lang, "node.drain_preview"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::PreviewNodeDrain);
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr_key(lang, MsgKey::InspectorExecuteDrain))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .disabled(write_disabled)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ExecuteNodeDrain);
                                })
                                .build(k),
                        ),
                );
            if let Some(rep) = &dd.preview_report {
                node_card = node_card.child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .min_w(0.0)
                        .child(chip_pill(
                            &format!("Evictable: {}", rep.evicted_pods.len()),
                            theme,
                        ))
                        .child(status_pill(
                            &format!("PDB/Replica Risks: {}", rep.risks.len()),
                            if rep.risks.is_empty() {
                                theme.k8s.running
                            } else {
                                theme.k8s.failed
                            },
                            theme,
                        )),
                );
                // T4-53: Remove `.take(5)` cap on Drain risk items so all risks are visible
                for risk in &rep.risks {
                    node_card = node_card.child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(5.0)
                            .center_y()
                            .child(
                                icon(&crate::sidebar_icons::ICON_WARNING_TRIANGLE, 12.0)
                                    .color(theme.k8s.pending.fg)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(format!(
                                    "{}/{}: {}",
                                    risk.namespace, risk.pod_name, risk.reason
                                ))
                                .font(k.ty.small)
                                .color(theme.k8s.pending.fg)
                                .wrap()
                                .grow(1.0)
                                .min_w(0.0),
                            ),
                    );
                }
            }
        }
        content = content.child(node_card);

        // Node Taint & Label Editor dispatching `CoreCommand::PatchNodeTaintsLabels` (`F-04.6`)
        let node_labels = gui
            .find_record(key)
            .map(|r| r.labels.clone())
            .unwrap_or_default();
        let node_taints = extract_node_taints(gui.inspector.raw_json.as_ref());

        let lbl_k_in = TextInput::new(&gui.widgets.node_label_key_edit)
            .placeholder("label-key")
            .label("Node Label Key")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.node_label_key_edit)
            .build(k)
            .w(116.0);
        let lbl_v_in = TextInput::new(&gui.widgets.node_label_val_edit)
            .placeholder("value")
            .label("Node Label Value")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.node_label_val_edit)
            .build(k)
            .grow(1.0)
            .min_w(90.0);

        let taint_k_in = TextInput::new(&gui.widgets.node_taint_key_edit)
            .placeholder("dedicated")
            .label("Taint Key")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.node_taint_key_edit)
            .build(k)
            .w(116.0);
        let taint_v_in = TextInput::new(&gui.widgets.node_taint_val_edit)
            .placeholder("gpu")
            .label("Taint Value")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.node_taint_val_edit)
            .build(k)
            .grow(1.0)
            .min_w(80.0);

        let mut effect_row = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
        for eff in ["NoSchedule", "PreferNoSchedule", "NoExecute"] {
            let active = gui.inspector.node_taint_effect == eff;
            let eff_s = eff.to_owned();
            effect_row = effect_row.child(
                Button::new(eff)
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetNodeTaintEffect(eff_s.clone()));
                    })
                    .build(k),
            );
        }

        let mut tl_card = card_shell(theme)
            .key("inspector-node-taints-labels-card")
            .child(
                text(tr(lang, "node.taints_labels"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(lbl_k_in)
                    .child(lbl_v_in)
                    .child(
                        Button::new("+ Label")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SubmitNodeLabelAdd);
                            })
                            .build(k)
                            .key("node-add-label-btn"),
                    ),
            );

        if !node_labels.is_empty() {
            let mut lbl_chips = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
            for (lk, lv) in node_labels.iter().take(12) {
                let rm_key = lk.clone();
                lbl_chips = lbl_chips.child(
                    Button::new(format!("{lk}={lv} ×"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SubmitNodeLabelRemove(rm_key.clone()));
                        })
                        .build(k),
                );
            }
            tl_card = tl_card.child(lbl_chips);
        }

        tl_card = tl_card
            .child(h_divider(k.c.border_muted))
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(taint_k_in)
                    .child(taint_v_in)
                    .child(
                        Button::new("+ Taint")
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SubmitNodeTaintAdd);
                            })
                            .build(k)
                            .key("node-add-taint-btn"),
                    ),
            )
            .child(effect_row);

        if !node_taints.is_empty() {
            let mut taint_chips = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
            for taint in node_taints {
                let rm_key = taint.key.clone();
                let desc = match &taint.value {
                    Some(v) if !v.is_empty() => format!("{}={}:{} ×", taint.key, v, taint.effect),
                    _ => format!("{}:{} ×", taint.key, taint.effect),
                };
                taint_chips = taint_chips.child(
                    Button::new(desc)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SubmitNodeTaintRemove(rm_key.clone()));
                        })
                        .build(k),
                );
            }
            tl_card = tl_card.child(taint_chips);
        }

        content = content.child(tl_card);
    }

    // PVC Safe Resize Dialog (`F-05.2`, `T4-17`: read "Capacity", show Bound phase & allowVolumeExpansion)
    if key.kind.kind == "PersistentVolumeClaim" {
        let rec = gui.find_record(key);
        let current_cap = rec
            .and_then(|r| {
                r.extra_columns
                    .get("Capacity")
                    .or_else(|| r.extra_columns.get("capacity"))
                    .or_else(|| r.extra_columns.get("storage"))
                    .cloned()
            })
            .unwrap_or_else(|| "—".to_owned());
        let phase = rec
            .map(|r| r.status_phase.clone())
            .unwrap_or_else(|| "Unknown".to_owned());
        let is_bound = phase.eq_ignore_ascii_case("Bound");
        let sc_name = rec.and_then(|r| {
            r.extra_columns
                .get("StorageClass")
                .or_else(|| r.extra_columns.get("storageClass"))
                .cloned()
        });
        let allow_expansion_info = sc_name.as_deref().and_then(|sc| {
            gui.clusters
                .get(&key.cluster_id)
                .and_then(|cs| cs.resources_by_kind.get("storage.k8s.io/v1/StorageClass"))
                .and_then(|list| list.iter().find(|r| r.key.name == sc))
                .and_then(|r| {
                    r.extra_columns
                        .get("AllowVolumeExpansion")
                        .or_else(|| r.extra_columns.get("allowVolumeExpansion"))
                        .cloned()
                })
        });
        let expansion_note = if !is_bound {
            format!(
                "PVC phase is `{phase}` (must be `Bound` with StorageClass `allowVolumeExpansion: true` to resize)."
            )
        } else if let Some(exp) = allow_expansion_info {
            format!(
                "Phase: Bound · StorageClass `{}` allowVolumeExpansion: {exp}",
                sc_name.as_deref().unwrap_or("default")
            )
        } else {
            format!(
                "Phase: Bound · StorageClass `{}` (requires allowVolumeExpansion: true).",
                sc_name.as_deref().unwrap_or("default")
            )
        };
        let size_in = TextInput::new(&gui.widgets.pvc_resize_edit)
            .placeholder("50Gi")
            .label(tr(lang, "pvc.new_size"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pvc_resize_edit)
            .build(k)
            .w(110.0);
        content = content.child(
            card_shell(theme)
                .key("inspector-pvc-resize-card")
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(lang, "pvc.resize"))
                                .font(theme.ty_section)
                                .color(k.c.text_base),
                        )
                        .child(status_pill(
                            &phase,
                            if is_bound {
                                theme.k8s.running
                            } else {
                                theme.k8s.pending
                            },
                            theme,
                        )),
                )
                .child(kv_row(
                    tr(lang, "pvc.current_capacity"),
                    &current_cap,
                    theme,
                ))
                .child(
                    text(expansion_note)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .min_w(0.0)
                        .center_y()
                        .child(
                            text(tr(lang, "pvc.new_size"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(size_in)
                        .child(
                            Button::new(tr(lang, "pvc.resize"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .disabled(write_disabled || !is_bound)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SubmitPvcResize);
                                })
                                .build(k),
                        ),
                ),
        );

        // DR-38: Wire Kubernetes 1.34 VolumeAttributesClass modification (`F-20.5`).
        let vac_key = key.clone();
        let current_vac = gui
            .inspector
            .raw_json
            .as_ref()
            .and_then(|v| v.pointer("/spec/volumeAttributesClassName"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("—")
            .to_owned();
        let vac_in = TextInput::new(&gui.widgets.pvc_vac_edit)
            .placeholder("fast-nvme-iops")
            .label(tr(lang, "pvc.vac_title"))
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pvc_vac_edit)
            .build(k)
            .key("inspector-pvc-vac-input")
            .grow(1.0)
            .min_w(140.0);
        content = content.child(
            card_shell(theme)
                .key("inspector-pvc-vac-card")
                .child(
                    text(tr(lang, "pvc.vac_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(kv_row(tr(lang, "pvc.vac_title"), &current_vac, theme))
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(vac_in)
                        .child(
                            Button::new(tr(lang, "pvc.vac_apply"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(write_disabled)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    let class_name =
                                        s.gui().widgets.pvc_vac_edit.text.trim().to_owned();
                                    if !class_name.is_empty() {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::UpdatePvcVolumeAttributesClass {
                                                key: vac_key.clone(),
                                                class_name,
                                                confirmation_name: None,
                                            },
                                        );
                                    }
                                })
                                .build(k)
                                .key("inspector-pvc-vac-apply-btn"),
                        ),
                ),
        );
    }

    // ServiceAccount Kubeconfig Export (`F-13.5`)
    if key.kind.kind == "ServiceAccount" {
        let mut sa_card = card_shell(theme)
            .key("inspector-sa-export-card")
            .child(
                text(tr(lang, "security.export_sa_kubeconfig"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(
                Button::new("Mint & Export Scoped Kubeconfig")
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ExportSaKubeconfig);
                    })
                    .build(k),
            );
        if let Some(kc) = &gui.inspector.sa_kubeconfig_yaml {
            let kc_copy = kc.clone();
            sa_card = sa_card
                .child(
                    CodeView::new(kc)
                        .language("yaml")
                        .line_numbers(false)
                        .build(k),
                )
                .child(
                    Button::new("Copy Kubeconfig (30s auto-clear)")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "SA Kubeconfig".to_owned(),
                                    text: kc_copy.clone(),
                                    sensitive: true,
                                },
                            );
                        })
                        .build(k),
                );
        }
        content = content.child(sa_card);
    }

    // IngressClass Set Default (`F-05.1`, `BUG-P2-09`: reflect live class name & default annotation)
    if key.kind.kind == "IngressClass" {
        let is_default = gui
            .inspector
            .raw_json
            .as_ref()
            .and_then(|v| {
                v.pointer("/metadata/annotations/ingressclass.kubernetes.io~1is-default-class")
            })
            .and_then(serde_json::Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        content = content.child(
            card_shell(theme)
                .key("inspector-ingress-class-card")
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(chip_pill(&format!("class: {}", key.name), theme))
                        .child(status_pill(
                            if is_default {
                                "Default IngressClass"
                            } else {
                                "Not Default"
                            },
                            if is_default {
                                theme.k8s.running
                            } else {
                                theme.k8s.neutral
                            },
                            theme,
                        )),
                )
                .child(
                    Button::new(tr(lang, "action.set_default_ingress_class"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled || is_default)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(
                                    ConfirmActionKind::SetDefaultIngressClass {
                                        key: k_ing_def.clone(),
                                    },
                                ),
                            );
                        })
                        .build(k),
                ),
        );
    }

    // Kind-scoped Lifecycle Mutations (`GUI-22`): never show Deployment/CronJob/Pod buttons on ConfigMap/Secret/Node/Service!
    let supports_scale = matches!(
        kind_str,
        "Deployment" | "StatefulSet" | "ReplicaSet" | "ReplicationController"
    );
    let supports_rollout = matches!(kind_str, "Deployment" | "StatefulSet" | "DaemonSet");
    let supports_pause = kind_str == "Deployment";
    let supports_cronjob = kind_str == "CronJob";
    let supports_suspend = matches!(kind_str, "CronJob" | "Job");
    let supports_evict = false;

    if supports_scale || supports_rollout || supports_cronjob || supports_suspend || supports_evict
    {
        let mut workload_card = card_shell(theme).key("inspector-lifecycle-card").child(
            text("Lifecycle Mutations")
                .font(theme.ty_section)
                .color(k.c.text_base),
        );

        if supports_scale || supports_rollout {
            let mut row1 = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y();
            if supports_scale {
                row1 = row1
                    .child(
                        Button::new("−")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::AdjustScaleDraft(-1));
                            })
                            .build(k)
                            .label(tr(lang, "a11y.zoom_out")),
                    )
                    .child(
                        text(format!("{}: {replicas}", tr(lang, "form.replicas")))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base),
                    )
                    .child(
                        Button::new("+")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::AdjustScaleDraft(1));
                            })
                            .build(k)
                            .label(tr(lang, "a11y.zoom_in")),
                    )
                    .child(
                        Button::new(tr(lang, "action.scale"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestMutation(ConfirmActionKind::ScaleWorkload {
                                        key: k_scale.clone(),
                                        replicas,
                                    }),
                                );
                            })
                            .build(k),
                    );
            }
            if supports_rollout {
                row1 = row1.child(
                    Button::new(tr(lang, "action.restart"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::RolloutRestart {
                                    key: k_restart.clone(),
                                }),
                            );
                        })
                        .build(k),
                );
                if supports_pause {
                    row1 = row1
                        .child(
                            Button::new(tr(lang, "action.rollout_pause"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .disabled(write_disabled)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RequestMutation(
                                            ConfirmActionKind::RolloutPause {
                                                key: k_pause.clone(),
                                            },
                                        ),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "action.rollout_resume"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .disabled(write_disabled)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RequestMutation(
                                            ConfirmActionKind::RolloutResume {
                                                key: k_resume.clone(),
                                            },
                                        ),
                                    );
                                })
                                .build(k),
                        );
                }
                row1 = row1.child(
                    Button::new(tr(lang, "action.rollout_rollback"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::RolloutRollback {
                                    key: k_rollback.clone(),
                                    to_revision: None,
                                }),
                            );
                        })
                        .build(k),
                );
            }
            workload_card = workload_card.child(row1);
        }

        if supports_cronjob || supports_suspend || supports_evict {
            let mut row2 = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            if supports_cronjob {
                row2 = row2.child(
                    Button::new(tr(lang, "action.trigger_cronjob"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::TriggerCronJob {
                                    key: k_trigger.clone(),
                                }),
                            );
                        })
                        .build(k),
                );
            }
            if supports_suspend {
                row2 = row2
                    .child(
                        Button::new(tr(lang, "action.suspend"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestMutation(
                                        ConfirmActionKind::SuspendJobOrCronJob {
                                            key: k_suspend.clone(),
                                            suspend: true,
                                        },
                                    ),
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "action.resume"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(write_disabled)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestMutation(
                                        ConfirmActionKind::SuspendJobOrCronJob {
                                            key: k_unsuspend.clone(),
                                            suspend: false,
                                        },
                                    ),
                                );
                            })
                            .build(k),
                    );
            }
            if supports_evict {
                row2 = row2.child(
                    Button::new(tr(lang, "action.evict_pod"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::EvictPod {
                                    key: k_evict.clone(),
                                }),
                            );
                        })
                        .build(k),
                );
            }
            workload_card = workload_card.child(row2);
        }

        content = content.child(workload_card);
    }

    // Group 5: Danger Zone (SafetyGuard) with crimson-tinted border & 3 distinct intent rows
    let danger_blocked = if write_disabled {
        mutate_gate.or(Some(tr(lang, "shell.read_only_badge")))
    } else {
        None
    };
    let danger_card = card_shell(theme)
        .key("actions-group-danger")
        .gap(6.0)
        .border(1.0, theme.k8s.failed.border)
        .child(
            text(tr(lang, "actions.group_danger"))
                .font(theme.ty_section)
                .color(theme.k8s.failed.fg),
        )
        .child(
            text(tr(lang, "actions.danger_note"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(action_list_row(
            tr(lang, "action.delete"),
            tr(lang, "actions.delete_desc"),
            Some("Ctrl+D"),
            danger_blocked,
            Button::new(tr(lang, "action.delete"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(write_disabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::DeleteResource {
                            key: k_delete.clone(),
                            force: false,
                        }),
                    );
                })
                .build(k),
        ))
        .child(action_list_row(
            tr(lang, "actions.force_delete"),
            tr(lang, "actions.force_delete_desc"),
            Some("Ctrl+Shift+D"),
            danger_blocked,
            Button::new(tr(lang, "actions.force_delete"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(write_disabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::DeleteResource {
                            key: k_force_delete.clone(),
                            force: true,
                        }),
                    );
                })
                .build(k),
        ))
        .child(action_list_row(
            tr(lang, "action.force_finalize"),
            tr(lang, "actions.force_finalize_desc"),
            None,
            danger_blocked,
            Button::new(tr(lang, "action.force_finalize"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(write_disabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestMutation(ConfirmActionKind::ForceFinalize {
                            key: k_finalize.clone(),
                        }),
                    );
                })
                .build(k),
        ));

    content = content.child(danger_card);

    col()
        .w_full()
        .grow(1.0)
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

/// F-20.1 YAML `:blame` `managedFields` ownership gutter with color-coded manager chips & SSA conflict badges.
fn render_yaml_blame_gutter<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let Some(report) = &gui.inspector.blame_report else {
        return col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(skeleton_bar(0.5, 12.0, ctx.reduced_motion, theme))
            .child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr_key(lang, MsgKey::InspectorLoadingBlame),
            ));
    };

    let mut out = col()
        .key("inspector-yaml-blame-view")
        .w_full()
        .min_w(0.0)
        .gap(8.0);

    if report.managers.is_empty() {
        out = out.child(
            card_shell(theme).child(
                text(tr(lang, "blame.no_managed_fields"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    } else {
        let mut mgr_bar = row()
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "blame.manager_filter"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                Button::new("All")
                    .variant(if gui.inspector.blame_manager_filter.is_none() {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetBlameManagerFilter(None));
                    })
                    .build(k),
            );
        for mgr in &report.managers {
            let active =
                gui.inspector.blame_manager_filter.as_deref() == Some(mgr.manager.as_str());
            let op_lbl = if mgr.operation.eq_ignore_ascii_case("Apply") {
                tr(lang, "blame.op_apply")
            } else {
                tr(lang, "blame.op_update")
            };
            let ts_suffix = mgr
                .last_updated_epoch_ms
                .map(|ms| format!(" · {}", format_utc_hms(ms)))
                .unwrap_or_default();
            let m_pick = mgr.manager.clone();
            mgr_bar = mgr_bar.child(
                Button::new(format!(
                    "{} ({op_lbl}, {}L{ts_suffix})",
                    mgr.manager, mgr.line_count
                ))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    let next = if s.gui().inspector.blame_manager_filter.as_deref()
                        == Some(m_pick.as_str())
                    {
                        None
                    } else {
                        Some(m_pick.clone())
                    };
                    dispatch(s, tx, GuiAction::SetBlameManagerFilter(next));
                })
                .build(k),
            );
        }
        out = out.child(mgr_bar);
    }

    if !report.conflict_paths.is_empty() {
        let mut c_card = col()
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(6.0)
            .fill(theme.k8s.failed.bg)
            .border(1.0, theme.k8s.failed.border)
            .child(status_pill(
                &format!(
                    "{} ({})",
                    tr(lang, "blame.conflicts_title"),
                    report.conflict_paths.len()
                ),
                theme.k8s.failed,
                theme,
            ));
        for path in report.conflict_paths.iter().take(8) {
            c_card = c_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(5.0)
                    .center_y()
                    .child(
                        icon(&crate::sidebar_icons::ICON_WARNING_TRIANGLE, 12.0)
                            .color(theme.k8s.failed.fg)
                            .shrink_by(0.0)
                            .a11y_hidden(),
                    )
                    .child(
                        text(path.clone())
                            .font(theme.ty_mono_num)
                            .color(theme.k8s.failed.fg)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }
        out = out.child(c_card);
    }

    let mut line_map = std::collections::HashMap::new();
    for bl in &report.lines {
        line_map.insert(bl.line_no as usize, bl);
    }

    let filter = gui.inspector.blame_manager_filter.as_deref();
    let mut lines_col = col()
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(2.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak);

    const MAX_BLAME_LINES: usize = 400;
    let mut emitted_blame_lines = 0usize;
    let mut truncated_blame_lines = 0usize;
    for (idx, raw_line) in report.canonical_yaml.lines().enumerate() {
        let line_no = idx + 1;
        let blame = line_map.get(&line_no).copied();
        if let Some(f_mgr) = filter
            && blame.is_none_or(|b| b.manager != f_mgr)
        {
            continue;
        }
        if emitted_blame_lines >= MAX_BLAME_LINES {
            truncated_blame_lines += 1;
            continue;
        }
        emitted_blame_lines += 1;
        let mgr_name = blame.map(|b| b.manager.as_str()).unwrap_or("—");
        let is_conflict = blame.is_some_and(|b| b.conflict);
        let mgr_hash = mgr_name.bytes().fold(0u32, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(u32::from(b))
        });
        let mgr_color = if is_conflict {
            theme.k8s.failed.fg
        } else if mgr_name == "—" || theme.pod_colors.is_empty() {
            k.c.text_faint
        } else {
            theme.pod_colors[(mgr_hash as usize) % theme.pod_colors.len()]
        };

        let mut l_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .child(
                text(format!("{line_no:>4}"))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_faint)
                    .w(34.0),
            )
            .child(
                row()
                    .w(118.0)
                    .min_w(0.0)
                    .gap(4.0)
                    .center_y()
                    .child(
                        el().size(6.0, 6.0)
                            .radius(3.0)
                            .fill(mgr_color)
                            .shrink_by(0.0)
                            .a11y_hidden(),
                    )
                    .child(if is_conflict {
                        row()
                            .shrink()
                            .min_w(0.0)
                            .gap(3.0)
                            .center_y()
                            .child(
                                icon(&crate::sidebar_icons::ICON_WARNING_TRIANGLE, 11.0)
                                    .color(mgr_color)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(mgr_name.to_owned())
                                    .font(theme.ty_overline)
                                    .color(mgr_color)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            )
                    } else {
                        text(mgr_name.to_owned())
                            .font(theme.ty_overline)
                            .color(mgr_color)
                            .truncate()
                            .shrink()
                            .min_w(0.0)
                    }),
            )
            .child(
                text(raw_line.to_owned())
                    .font(theme.ty_mono_code)
                    .color(k.c.text_base)
                    .wrap()
                    .grow(1.0)
                    .min_w(0.0),
            );
        if is_conflict {
            l_row = l_row.fill(theme.k8s.failed.bg);
        }
        lines_col = lines_col.child(l_row);
    }
    if truncated_blame_lines > 0 {
        lines_col = lines_col.child(
            text(format!(
                "… {truncated_blame_lines} more blame lines omitted (filter by manager above to inspect specific fields)"
            ))
            .font(theme.ty_overline)
            .color(k.c.text_faint)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    }

    out.child(lines_col)
}

/// Recursive OpenAPI search filter matching field name, description, enum values, or nested children (`T4-51`).
fn openapi_field_matches(field: &OpenApiFieldDoc, q: &str) -> bool {
    field.name.to_ascii_lowercase().contains(q)
        || field.description.to_ascii_lowercase().contains(q)
        || field
            .enum_values
            .iter()
            .any(|v| v.to_ascii_lowercase().contains(q))
        || field.children.iter().any(|c| openapi_field_matches(c, q))
}

/// Renders an OpenAPI field card including `enum_values` and nested `children` (`T4-51`).
fn render_openapi_field_card<S: GuiHost>(
    field: &OpenApiFieldDoc,
    depth: usize,
    q: &str,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let mut hdr = row()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(field.name.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_accent),
        )
        .child(chip_pill(&field.field_type, theme));
    if field.required {
        hdr = hdr.child(status_pill(
            tr(lang, "openapi.required"),
            theme.k8s.pending,
            theme,
        ));
    }
    if field.deprecated {
        hdr = hdr.child(status_pill(
            tr(lang, "openapi.deprecated"),
            theme.k8s.failed,
            theme,
        ));
    }

    let mut card = card_shell(theme).gap(4.0).child(hdr);
    if !field.description.is_empty() {
        card = card.child(
            text(field.description.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    if !field.enum_values.is_empty() {
        let mut enums = row()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(text("Enum:").font(theme.ty_overline).color(k.c.text_faint));
        for ev in &field.enum_values {
            enums = enums.child(chip_pill(ev, theme));
        }
        card = card.child(enums);
    }
    if depth < 3 && !field.children.is_empty() {
        let mut children_col = col().w_full().min_w(0.0).pl(10.0).pt(4.0).gap(4.0);
        let mut shown = 0usize;
        for ch in &field.children {
            if !q.is_empty() && !openapi_field_matches(ch, q) {
                continue;
            }
            children_col = children_col.child(render_openapi_field_card(ch, depth + 1, q, ctx));
            shown += 1;
            if shown >= 24 {
                break;
            }
        }
        if shown > 0 {
            card = card.child(children_col);
        }
    }
    card
}

/// Extracts `(volume_name, mount_path)` shortcuts for the selected Pod container (`T4-50`).
fn extract_pvc_mount_paths(
    raw_json: Option<&serde_json::Value>,
    selected_container: &str,
) -> Vec<(String, String)> {
    let Some(raw) = raw_json else {
        return Vec::new();
    };
    let Some(containers) = raw
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(|c| c.as_array())
    else {
        return Vec::new();
    };
    let target = if selected_container.is_empty() {
        containers.first()
    } else {
        containers
            .iter()
            .find(|c| c.get("name").and_then(|n| n.as_str()) == Some(selected_container))
            .or_else(|| containers.first())
    };
    let mut out = Vec::new();
    if let Some(mounts) = target
        .and_then(|c| c.get("volumeMounts"))
        .and_then(|v| v.as_array())
    {
        for m in mounts {
            if let (Some(name), Some(path)) = (
                m.get("name").and_then(|v| v.as_str()),
                m.get("mountPath").and_then(|v| v.as_str()),
            ) {
                out.push((name.to_owned(), path.to_owned()));
            }
        }
    }
    out
}

/// Extracts `(container_name, image_ref)` pairs from the active Pod or workload template,
/// falling back to `summary_json` images when full `raw_json` has not loaded yet.
fn extract_layer_candidate_images(
    kind: &str,
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> Vec<(String, String)> {
    let details = if kind == "Pod" {
        extract_pod_container_details(raw_json)
    } else {
        extract_workload_template_containers(raw_json)
    };
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for d in details {
        let img = d.image.trim().to_owned();
        if !img.is_empty() && seen.insert(img.clone()) {
            out.push((d.name, img));
        }
    }
    if out.is_empty()
        && let Some(summary) = record.and_then(|r| r.summary_json.as_deref())
    {
        for ptr in [
            "/spec/containers",
            "/spec/initContainers",
            "/spec/template/spec/containers",
            "/spec/jobTemplate/spec/template/spec/containers",
        ] {
            if let Some(arr) = summary.pointer(ptr).and_then(serde_json::Value::as_array) {
                for c in arr {
                    let img = c
                        .get("image")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if !img.is_empty() && seen.insert(img.to_owned()) {
                        let name = c
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("container")
                            .to_owned();
                        out.push((name, img.to_owned()));
                    }
                }
            }
        }
    }
    out
}

fn image_change_badge_meta(
    kind: ImageFsChangeKind,
    lang: clustivo_types::Language,
    theme: &crate::theme::ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match kind {
        ImageFsChangeKind::Added => (
            tr_key(lang, MsgKey::LayersChangeAdded),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        ImageFsChangeKind::Modified => (
            tr_key(lang, MsgKey::LayersChangeModified),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        ImageFsChangeKind::Removed => (
            tr_key(lang, MsgKey::LayersChangeRemoved),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        ImageFsChangeKind::Unchanged => ("—", StatusGlyph::CircleDashed, theme.k8s.neutral),
    }
}

fn render_fs_tree_nodes(
    nodes: &[ImageFsNode],
    depth: usize,
    rendered: &mut usize,
    max_rows: usize,
    lang: clustivo_types::Language,
    theme: &crate::theme::ClustivoTheme,
    out: &mut Vec<El>,
) {
    let k = &theme.kit;
    for node in nodes {
        if *rendered >= max_rows {
            return;
        }
        *rendered += 1;
        let indent = (depth as f32) * 10.0;
        let icon_svg = if node.is_dir {
            &ICON_FOLDER
        } else {
            &ICON_FILE
        };
        let mut line = row()
            .w_full()
            .min_w(0.0)
            .pl(indent)
            .py(2.0)
            .gap(5.0)
            .center_y()
            .child(
                icon(icon_svg, 12.0)
                    .color(if node.is_dir {
                        k.c.info.fg
                    } else {
                        k.c.text_muted
                    })
                    .shrink_by(0.0)
                    .a11y_hidden(),
            )
            .child(
                text(truncate_chars(&node.name, 48))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0),
            );
        if node.change_in_layer != ImageFsChangeKind::Unchanged {
            let (lbl, glyph, colors) = image_change_badge_meta(node.change_in_layer, lang, theme);
            line = line.child(dual_status_pill(lbl, glyph, colors, theme));
        }
        if !node.is_dir || node.size_bytes > 0 {
            line = line.child(
                text(format_bytes(lang, node.size_bytes))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .shrink_by(0.0),
            );
        }
        out.push(line);
        if node.is_dir && depth < 4 && !node.children.is_empty() {
            render_fs_tree_nodes(
                &node.children,
                depth + 1,
                rendered,
                max_rows,
                lang,
                theme,
                out,
            );
        }
    }
}

/// Dive-style OCI Image Layer & Bloat Inspector tab (`P0-2`, zero `pods/exec`).
fn render_layers<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let air_gapped = gui.config.air_gapped;
    let record = gui.find_record(key);
    let candidates =
        extract_layer_candidate_images(&key.kind.kind, record, gui.inspector.raw_json.as_ref());
    let active_image = gui
        .image_layer_selected_image
        .clone()
        .or_else(|| candidates.first().map(|(_, img)| img.clone()))
        .or_else(|| gui.image_layer_report.as_ref().map(|r| r.image_ref.clone()));

    let mut content = col()
        .key("inspector-layers-content")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0);

    // Zero pods/exec notice card (distroless & Read-Only Production safe)
    content = content.child(
        card_shell(theme)
            .key("layers-no-exec-notice")
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .gap(4.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr_key(lang, MsgKey::LayersTitle))
                            .font(k.ty.small_medium)
                            .color(k.c.info.fg)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(chip_pill(
                        tr_key(lang, MsgKey::AirGappedLocalAllowedBadge),
                        theme,
                    )),
            )
            .child(
                text(tr_key(lang, MsgKey::LayersDistrolessNoExecNote))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
    );

    // Container image selector pills (when Pod/workload declares images)
    if !candidates.is_empty() {
        let mut selector = row()
            .key("layers-container-selector")
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr_key(lang, MsgKey::LayersContainerSelector))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            );
        for (c_idx, (c_name, c_img)) in candidates.iter().enumerate() {
            let selected = active_image.as_deref() == Some(c_img.as_str());
            let img_pick = c_img.clone();
            selector = selector.child(
                Button::new(format!("{c_name}: {}", truncate_chars(c_img, 36)))
                    .variant(if selected {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetImageLayerSelectedImage(Some(img_pick.clone())),
                        );
                    })
                    .build(k)
                    .key(format!("layers-img-pick-{c_idx}")),
            );
        }
        content = content.child(selector);
    }

    // Air-Gapped remote pull block notice
    if air_gapped {
        content = content.child(
            card_shell(theme)
                .key("layers-airgap-notice")
                .fill(theme.k8s.pending.bg)
                .border(1.0, theme.k8s.pending.border)
                .gap(4.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(dual_status_pill(
                            tr_key(lang, MsgKey::AirGappedBannerTitle),
                            StatusGlyph::Triangle,
                            theme.k8s.pending,
                            theme,
                        ))
                        .child(
                            text(tr_key(lang, MsgKey::AirGappedBlockedNotice))
                                .font(k.ty.small_medium)
                                .color(theme.k8s.pending.fg)
                                .wrap()
                                .grow(1.0)
                                .min_w(120.0),
                        ),
                )
                .child(
                    text(tr_key(lang, MsgKey::LayersAirgapBlocked))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    // Source controls: Pull from Registry + Inspect Local .tar Archive
    let pull_img = active_image.clone();
    let pull_cid = key.cluster_id.clone();
    let controls_card = card_shell(theme)
        .key("layers-source-controls")
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr_key(lang, MsgKey::LayersInspectBtn))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(air_gapped || pull_img.is_none() || gui.image_layer_loading)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            if let Some(ref image_ref) = pull_img {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::InspectImageLayers {
                                        source: ImageInspectSource::Registry {
                                            image_ref: image_ref.clone(),
                                            cluster_id: Some(pull_cid.clone()),
                                            preferred_arch: None,
                                        },
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("layers-pull-btn"),
                )
                .child(active_image.as_deref().map_or_else(spacer, |img_ref| {
                    text(truncate_chars(img_ref, 48))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                })),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.image_layer_local_path_edit)
                        .placeholder(tr_key(lang, MsgKey::LayersLocalPathPlaceholder))
                        .label(tr_key(lang, MsgKey::LayersLocalArchiveBtn))
                        .on_edit(|s: &mut S| &mut s.gui_mut().image_layer_local_path_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let path = s.gui().image_layer_local_path_edit.text.trim().to_owned();
                            if !path.is_empty() {
                                dispatch(s, tx, GuiAction::SetImageLayerLocalTarPath(path.clone()));
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::InspectImageLayers {
                                        source: ImageInspectSource::LocalArchive { path },
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("layers-local-path-input")
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    Button::new(tr_key(lang, MsgKey::LayersLocalArchiveBtn))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(gui.image_layer_loading)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let path = s.gui().image_layer_local_path_edit.text.trim().to_owned();
                            if !path.is_empty() {
                                dispatch(s, tx, GuiAction::SetImageLayerLocalTarPath(path.clone()));
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::InspectImageLayers {
                                        source: ImageInspectSource::LocalArchive { path },
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("layers-local-btn"),
                ),
        );
    content = content.child(controls_card);

    // Error alert banner (with retry if active_image exists)
    if let Some(err) = &gui.image_layer_error {
        let retry_img = active_image.clone();
        let retry_cid = key.cluster_id.clone();
        let mut err_card = card_shell(theme)
            .key("layers-error-banner")
            .fill(theme.k8s.failed.bg)
            .border(1.0, theme.k8s.failed.border)
            .gap(4.0)
            .child(
                text(err.clone())
                    .font(k.ty.small)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        if !air_gapped && retry_img.is_some() {
            err_card = err_card.child(
                Button::new(tr(lang, "shell.refresh"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        if let Some(ref image_ref) = retry_img {
                            dispatch(
                                s,
                                tx,
                                GuiAction::InspectImageLayers {
                                    source: ImageInspectSource::Registry {
                                        image_ref: image_ref.clone(),
                                        cluster_id: Some(retry_cid.clone()),
                                        preferred_arch: None,
                                    },
                                },
                            );
                        }
                    })
                    .build(k)
                    .key("layers-retry-btn"),
            );
        }
        content = content.child(err_card);
    }

    // Loading skeleton
    if gui.image_layer_loading {
        content = content.child(render_loading_skeleton(
            tr_key(lang, MsgKey::LayersInspecting),
            3,
            ctx.reduced_motion,
            theme,
        ));
        return col()
            .key("inspector-layers-tab")
            .w_full()
            .grow(1.0)
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k);
    }

    let Some(report) = &gui.image_layer_report else {
        let empty_pull_img = active_image.clone();
        let empty_pull_cid = key.cluster_id.clone();
        let can_pull = !air_gapped && empty_pull_img.is_some();
        let empty = if can_pull {
            empty_state_with_action(
                Some(&ICON_FOLDER),
                tr_key(lang, MsgKey::LayersEmptyTitle),
                tr_key(lang, MsgKey::LayersEmptyDetail),
                Some(tr_key(lang, MsgKey::LayersInspectBtn)),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    if let Some(ref image_ref) = empty_pull_img {
                        dispatch(
                            s,
                            tx,
                            GuiAction::InspectImageLayers {
                                source: ImageInspectSource::Registry {
                                    image_ref: image_ref.clone(),
                                    cluster_id: Some(empty_pull_cid.clone()),
                                    preferred_arch: None,
                                },
                            },
                        );
                    }
                }),
            )
        } else {
            empty_state_with_action(
                Some(&ICON_FOLDER),
                tr_key(lang, MsgKey::LayersEmptyTitle),
                tr_key(lang, MsgKey::LayersEmptyDetail),
                None,
                theme,
                None::<fn(&mut S, &mut Tx)>,
            )
        };
        return col()
            .key("inspector-layers-tab")
            .w_full()
            .grow(1.0)
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content.child(empty))
            .scroll_bar(k);
    };

    // Summary metadata & Root / Non-Root badge
    let user_badge = if report.is_running_as_root {
        dual_status_pill(
            tr_key(lang, MsgKey::LayersRootUserWarning),
            StatusGlyph::Triangle,
            theme.k8s.pending,
            theme,
        )
    } else {
        let user_label = tr_key_fmt(
            lang,
            MsgKey::LayersNonRootBadge,
            &[("user", &report.default_user)],
        );
        dual_status_pill(
            &user_label,
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        )
    };
    let platform_label = tr_key_fmt(
        lang,
        MsgKey::LayersPlatform,
        &[("os", &report.os), ("arch", &report.architecture)],
    );
    let mut meta_card = card_shell(theme)
        .key("layers-report-meta")
        .gap(5.0)
        .child(
            text(report.image_ref.clone())
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(user_badge)
                .child(chip_pill(&platform_label, theme))
                .child(chip_pill(&report.source_label, theme)),
        );
    if !report.manifest_digest.is_empty() {
        meta_card = meta_card.child(kv_row(
            "Digest",
            &truncate_chars(&report.manifest_digest, 36),
            theme,
        ));
    }
    content = content.child(meta_card);

    // zstd skipped notice + general notices
    let has_zstd_skip = report.layers.iter().any(|l| {
        l.decompression_skipped_reason
            .as_deref()
            .is_some_and(|r| !r.is_empty())
    });
    if has_zstd_skip || !report.notices.is_empty() {
        let mut notice_card = card_shell(theme)
            .key("layers-notices-card")
            .fill(theme.k8s.pending.bg)
            .border(1.0, theme.k8s.pending.border)
            .gap(4.0);
        if has_zstd_skip {
            notice_card = notice_card.child(
                text(tr_key(lang, MsgKey::LayersZstdSkippedNotice))
                    .font(k.ty.small_medium)
                    .color(theme.k8s.pending.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        for note in &report.notices {
            notice_card = notice_card.child(
                text(note.clone())
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        content = content.child(notice_card);
    }

    // KPI tiles
    let eff_s = format!("{:.1}%", report.efficiency_score_pct);
    let eff_color = if report.efficiency_score_pct >= 90.0 {
        theme.k8s.running.fg
    } else if report.efficiency_score_pct >= 75.0 {
        theme.k8s.pending.fg
    } else {
        theme.k8s.failed.fg
    };
    let total_s = format_bytes(lang, report.total_uncompressed_bytes);
    let wasted_s = format_bytes(lang, report.wasted_bytes);
    let overw_s = format_bytes(lang, report.overwritten_bytes);
    let white_s = format_bytes(lang, report.whiteout_bytes);
    let dup_s = format_bytes(lang, report.duplicate_wasted_bytes);
    content = content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "layers-kpi-efficiency",
                    label: tr_key(lang, MsgKey::LayersEfficiencyScore),
                    value: &eff_s,
                    value_color: Some(eff_color),
                    active: false,
                },
                KpiItem {
                    key: "layers-kpi-total",
                    label: tr_key(lang, MsgKey::LayersTotalSize),
                    value: &total_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "layers-kpi-wasted",
                    label: tr_key(lang, MsgKey::LayersWastedBytes),
                    value: &wasted_s,
                    value_color: Some(if report.wasted_bytes > 0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
                KpiItem {
                    key: "layers-kpi-overwritten",
                    label: tr_key(lang, MsgKey::LayersOverwrittenBytes),
                    value: &overw_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "layers-kpi-whiteout",
                    label: tr_key(lang, MsgKey::LayersWhiteoutBytes),
                    value: &white_s,
                    value_color: Some(k.c.text_base),
                    active: false,
                },
                KpiItem {
                    key: "layers-kpi-duplicates",
                    label: tr_key(lang, MsgKey::LayersDuplicateBytes),
                    value: &dup_s,
                    value_color: Some(if report.duplicate_wasted_bytes > 0 {
                        theme.k8s.pending.fg
                    } else {
                        theme.k8s.running.fg
                    }),
                    active: false,
                },
            ],
            theme,
        )
        .key("layers-kpi-strip"),
    );

    // Interactive Layer List
    let count_s = report.layers.len().to_string();
    let mut layer_list_card = card_shell(theme).key("layers-list-card").gap(6.0).child(
        text(tr_key_fmt(
            lang,
            MsgKey::LayersListTitle,
            &[("count", &count_s)],
        ))
        .font(theme.ty_overline)
        .color(k.c.text_faint),
    );
    let selected_idx = gui.image_layer_selected_idx;
    for layer in &report.layers {
        let is_selected = selected_idx == Some(layer.index);
        let toggle_to = if is_selected { None } else { Some(layer.index) };
        let cmd_text = if layer.created_by.trim().is_empty() {
            "(layer)".to_owned()
        } else {
            truncate_chars(layer.created_by.trim(), 140)
        };
        let mut badges = row()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(chip_pill(&format!("#{}", layer.index), theme))
            .child(chip_pill(
                &format!(
                    "{} / {}",
                    format_bytes(lang, layer.compressed_bytes),
                    format_bytes(lang, layer.uncompressed_bytes)
                ),
                theme,
            ));
        if layer.empty_layer {
            badges = badges.child(chip_pill(tr_key(lang, MsgKey::LayersEmptyLayer), theme));
        }
        if layer.files_added > 0 {
            badges = badges.child(dual_status_pill(
                &format!(
                    "+{} {}",
                    layer.files_added,
                    tr_key(lang, MsgKey::LayersChangeAdded)
                ),
                StatusGlyph::CircleFilled,
                theme.k8s.running,
                theme,
            ));
        }
        if layer.files_modified > 0 {
            badges = badges.child(dual_status_pill(
                &format!(
                    "~{} {}",
                    layer.files_modified,
                    tr_key(lang, MsgKey::LayersChangeModified)
                ),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }
        if layer.files_removed > 0 {
            badges = badges.child(dual_status_pill(
                &format!(
                    "-{} {}",
                    layer.files_removed,
                    tr_key(lang, MsgKey::LayersChangeRemoved)
                ),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        }
        if layer.overwritten_bytes > 0 {
            badges = badges.child(chip_pill(
                &format!(
                    "{}: {}",
                    tr_key(lang, MsgKey::LayersOverwrittenBytes),
                    format_bytes(lang, layer.overwritten_bytes)
                ),
                theme,
            ));
        }
        if layer.whiteout_bytes > 0 {
            badges = badges.child(chip_pill(
                &format!(
                    "{}: {}",
                    tr_key(lang, MsgKey::LayersWhiteoutBytes),
                    format_bytes(lang, layer.whiteout_bytes)
                ),
                theme,
            ));
        }
        let mut layer_item = col()
            .key(format!("layer-row-{}", layer.index))
            .role("button")
            .label(format!("Layer {}", layer.index))
            .w_full()
            .min_w(0.0)
            .padding(7.0)
            .gap(4.0)
            .radius(6.0)
            .fill(if is_selected {
                k.c.layer_02
            } else {
                k.c.bg_base
            })
            .border(
                if is_selected { 1.5 } else { 1.0 },
                if is_selected {
                    k.c.border_focus
                } else {
                    k.c.border_weak
                },
            )
            .focus_ring(2.0, 1.0, k.c.border_focus)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SelectImageLayerIndex(toggle_to));
            })
            .child(badges)
            .child(
                text(cmd_text)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        if let Some(reason) = &layer.decompression_skipped_reason {
            layer_item = layer_item.child(
                text(reason.clone())
                    .font(k.ty.small)
                    .color(theme.k8s.pending.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        layer_list_card = layer_list_card.child(layer_item);
    }
    content = content.child(layer_list_card);

    // Per-layer diff entries when a layer is selected
    if let Some(sel_idx) = selected_idx
        && let Some(diffs) = report.layer_diff_entries.get(sel_idx)
    {
        let mut diff_card = card_shell(theme).key("layers-diff-card").gap(5.0).child(
            text(format!(
                "{} — #{sel_idx} ({})",
                tr_key(lang, MsgKey::LayersLayerDiff),
                diffs.len()
            ))
            .font(theme.ty_overline)
            .color(k.c.text_faint),
        );
        if diffs.is_empty() {
            diff_card = diff_card.child(
                text("—")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        } else {
            for entry in diffs.iter().take(60) {
                let (lbl, glyph, colors) =
                    image_change_badge_meta(entry.change_in_layer, lang, theme);
                let mut diff_row = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(5.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(dual_status_pill(lbl, glyph, colors, theme))
                    .child(
                        text(entry.path.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .wrap()
                            .grow(1.0)
                            .min_w(120.0),
                    );
                if !entry.is_dir {
                    diff_row = diff_row.child(
                        text(format_bytes(lang, entry.size_bytes))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .shrink_by(0.0),
                    );
                }
                diff_card = diff_card.child(diff_row);
            }
            if diffs.len() > 60 {
                diff_card =
                    diff_card.child(chip_pill(&format!("+{} more", diffs.len() - 60), theme));
            }
        }
        content = content.child(diff_card);
    }

    // Hierarchical File Tree Preview
    if !report.root_tree.is_empty() {
        let mut tree_rows = Vec::new();
        let mut rendered = 0usize;
        render_fs_tree_nodes(
            &report.root_tree,
            0,
            &mut rendered,
            100,
            lang,
            theme,
            &mut tree_rows,
        );
        let mut tree_card = card_shell(theme).key("layers-tree-card").gap(3.0).child(
            text(tr_key(lang, MsgKey::LayersFilesTree))
                .font(theme.ty_overline)
                .color(k.c.text_faint),
        );
        for row_el in tree_rows {
            tree_card = tree_card.child(row_el);
        }
        content = content.child(tree_card);
    }

    // Duplicate File Groups
    let mut dup_card = card_shell(theme)
        .key("layers-duplicates-card")
        .gap(6.0)
        .child(
            text(format!(
                "{} ({})",
                tr_key(lang, MsgKey::LayersDuplicates),
                report.duplicate_files.len()
            ))
            .font(theme.ty_overline)
            .color(k.c.text_faint),
        );
    if report.duplicate_files.is_empty() {
        dup_card = dup_card.child(
            text(tr_key(lang, MsgKey::LayersNoDuplicates))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (d_idx, group) in report.duplicate_files.iter().take(20).enumerate() {
            let copies_s = group.paths.len().to_string();
            let mut grp = col()
                .key(format!("layers-dup-{d_idx}"))
                .w_full()
                .min_w(0.0)
                .padding(6.0)
                .gap(3.0)
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(4.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(chip_pill(
                            &tr_key_fmt(
                                lang,
                                MsgKey::LayersDuplicatePathsCount,
                                &[("count", &copies_s)],
                            ),
                            theme,
                        ))
                        .child(chip_pill(&format_bytes(lang, group.wasted_bytes), theme))
                        .child(
                            text(truncate_chars(&group.content_sha256, 12))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_faint)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                );
            for p in group.paths.iter().take(6) {
                grp = grp.child(
                    text(p.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            if group.paths.len() > 6 {
                grp = grp.child(chip_pill(
                    &format!("+{} more", group.paths.len() - 6),
                    theme,
                ));
            }
            dup_card = dup_card.child(grp);
        }
    }
    content = content.child(dup_card);

    // Redacted Env / Ports / Entrypoint / Cmd metadata summary
    if !report.env_vars_redacted.is_empty()
        || !report.exposed_ports.is_empty()
        || !report.entrypoint.is_empty()
        || !report.cmd.is_empty()
    {
        let mut runtime_card = card_shell(theme).key("layers-runtime-meta").gap(5.0);
        if !report.entrypoint.is_empty() {
            runtime_card =
                runtime_card.child(kv_row("Entrypoint", &report.entrypoint.join(" "), theme));
        }
        if !report.cmd.is_empty() {
            runtime_card = runtime_card.child(kv_row("Cmd", &report.cmd.join(" "), theme));
        }
        if !report.exposed_ports.is_empty() {
            let mut ports_row = row()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr_key(lang, MsgKey::LayersPorts))
                        .font(theme.ty_overline)
                        .color(k.c.text_faint),
                );
            for port in &report.exposed_ports {
                ports_row = ports_row.child(chip_pill(port, theme));
            }
            runtime_card = runtime_card.child(ports_row);
        }
        if !report.env_vars_redacted.is_empty() {
            runtime_card = runtime_card.child(
                text(tr_key(lang, MsgKey::LayersMetadataEnvRedacted))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            );
            for env_line in report.env_vars_redacted.iter().take(24) {
                runtime_card = runtime_card.child(
                    text(env_line.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            if report.env_vars_redacted.len() > 24 {
                runtime_card = runtime_card.child(chip_pill(
                    &format!("+{} more", report.env_vars_redacted.len() - 24),
                    theme,
                ));
            }
        }
        content = content.child(runtime_card);
    }

    col()
        .key("inspector-layers-tab")
        .w_full()
        .grow(1.0)
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, PolicyReportFinding, PolicyReportSummary, SecuritySeverity};

    fn make_key(kind: &str, ns: Option<&str>, name: &str, uid: &str) -> ObjectKey {
        ObjectKey {
            cluster_id: ClusterId::new("c1"),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: kind.to_owned(),
                plural: format!("{}s", kind.to_ascii_lowercase()),
                namespaced: ns.is_some(),
                short_names: Vec::new(),
                category: ResourceCategory::Workloads,
            },
            namespace: ns.map(str::to_owned),
            name: name.to_owned(),
            uid: ResourceUid::new(uid.to_owned()),
        }
    }

    #[test]
    fn smart_contextual_tabs_have_zero_dead_end_tabs() {
        let pod_tabs = visible_inspector_tabs("Pod");
        assert_eq!(pod_tabs.len(), 6);
        assert!(pod_tabs.contains(&InspectorTab::Files));
        assert!(pod_tabs.contains(&InspectorTab::Layers));
        assert!(!pod_tabs.contains(&InspectorTab::Secrets));
        assert!(!pod_tabs.contains(&InspectorTab::Form));

        let sec_tabs = visible_inspector_tabs("Secret");
        assert_eq!(sec_tabs.len(), 5);
        assert!(sec_tabs.contains(&InspectorTab::Secrets));
        assert!(!sec_tabs.contains(&InspectorTab::Files));
        assert!(!sec_tabs.contains(&InspectorTab::Layers));

        let deploy_tabs = visible_inspector_tabs("Deployment");
        assert_eq!(deploy_tabs.len(), 5);
        assert!(deploy_tabs.contains(&InspectorTab::Layers));
        assert!(!deploy_tabs.contains(&InspectorTab::Secrets));
        assert!(!deploy_tabs.contains(&InspectorTab::Files));
        assert!(supports_structured_form("Deployment"));
        assert!(!supports_structured_form("Pod"));
        assert!(!supports_openapi_form_sub_mode("Secret", None));
    }

    #[test]
    fn json_value_to_yaml_handles_nested_objects_and_quotes() {
        let val = serde_json::json!({
            "apiVersion": "example.io/v1",
            "kind": "Widget",
            "spec": {
                "replicas": 3,
                "enabled": true,
                "note": "hello: world",
                "tags": ["alpha", "beta"]
            }
        });
        let yaml = json_value_to_yaml(&val);
        assert!(yaml.contains("apiVersion: example.io/v1"));
        assert!(yaml.contains("replicas: 3"));
        assert!(yaml.contains("enabled: true"));
        assert!(yaml.contains("note: \"hello: world\""));
        assert!(yaml.contains("- alpha"));
    }

    #[test]
    fn parse_openapi_scalar_value_respects_field_types() {
        assert_eq!(
            parse_openapi_scalar_value(&OpenApiFormFieldKind::Integer, false, "42"),
            Some(serde_json::json!(42))
        );
        assert_eq!(
            parse_openapi_scalar_value(&OpenApiFormFieldKind::Integer, false, "nope"),
            None
        );
        assert_eq!(
            parse_openapi_scalar_value(&OpenApiFormFieldKind::Integer, true, "50%"),
            Some(serde_json::json!("50%"))
        );
        assert_eq!(
            parse_openapi_scalar_value(&OpenApiFormFieldKind::Boolean, false, "true"),
            Some(serde_json::json!(true))
        );
    }

    #[test]
    fn tls_cert_matching_respects_kind_and_ingress_refs_bug_12() {
        let secret_key = make_key("Secret", Some("prod"), "api-tls", "u-sec");
        let svc_same_name = make_key("Service", Some("prod"), "api-tls", "u-svc");
        let ingress_key = make_key("Ingress", Some("prod"), "api-ingress", "u-ing");
        let certs = vec![
            TlsCertInfo {
                key: secret_key.clone(),
                secret_key: "tls.crt".to_owned(),
                subject: "CN=api.example.com".to_owned(),
                issuer: "CN=LetsEncrypt".to_owned(),
                status: TlsCertStatus::Valid,
                days_remaining: Some(45),
                ..Default::default()
            },
            TlsCertInfo {
                key: secret_key.clone(),
                secret_key: "ca.crt".to_owned(),
                subject: "CN=InternalCA".to_owned(),
                issuer: "CN=InternalCA".to_owned(),
                status: TlsCertStatus::ExpiringSoon,
                days_remaining: Some(7),
                ..Default::default()
            },
        ];

        // Multi-cert Secret returns ALL matching entries
        assert_eq!(matching_tls_certs(&certs, &secret_key, None).len(), 2);
        // Service sharing the same name/namespace must NOT match Secret certs
        assert!(matching_tls_certs(&certs, &svc_same_name, None).is_empty());
        // Ingress referencing `spec.tls[].secretName == "api-tls"` matches cleanly
        let ing_json = serde_json::json!({
            "spec": { "tls": [{ "secretName": "api-tls" }] }
        });
        assert_eq!(
            matching_tls_certs(&certs, &ingress_key, Some(&ing_json)).len(),
            2
        );
    }

    #[test]
    fn policy_report_findings_match_target_for_inspector_bug_16() {
        let deploy_key = make_key("Deployment", Some("payments"), "checkout-api", "uid-1");
        let other_key = make_key("Deployment", Some("payments"), "billing-api", "uid-2");
        let summary = PolicyReportSummary {
            cluster_id: ClusterId::new("c1"),
            fail_count: 1,
            warn_count: 1,
            findings: vec![
                PolicyReportFinding {
                    policy: "require-run-as-nonroot".to_owned(),
                    rule: "check-containers".to_owned(),
                    source: "kyverno".to_owned(),
                    severity: SecuritySeverity::High,
                    result: PolicyReportResult::Fail,
                    message: "runAsNonRoot must be true".to_owned(),
                    target: Some(deploy_key.clone()),
                    ..Default::default()
                },
                PolicyReportFinding {
                    policy: "require-limits".to_owned(),
                    rule: "memory-limit".to_owned(),
                    source: "kyverno".to_owned(),
                    severity: SecuritySeverity::Medium,
                    result: PolicyReportResult::Warn,
                    message: "memory limit unset".to_owned(),
                    target: Some(other_key),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let found = matching_policy_findings(&summary, &deploy_key);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].policy, "require-run-as-nonroot");
    }

    #[test]
    fn pod_container_details_extract_main_sidecar_and_init() {
        let raw = serde_json::json!({
            "spec": {
                "initContainers": [
                    { "name": "db-migrate", "image": "acme/migrate:1" },
                    { "name": "envoy", "image": "envoyproxy/envoy:v1.31", "restartPolicy": "Always" }
                ],
                "containers": [
                    {
                        "name": "api",
                        "image": "ghcr.io/acme/api:v2",
                        "ports": [{ "containerPort": 8080, "name": "http" }],
                        "livenessProbe": { "httpGet": { "path": "/healthz", "port": 8080 } },
                        "resources": {
                            "requests": { "cpu": "100m", "memory": "128Mi" },
                            "limits": { "cpu": "500m", "memory": "512Mi" }
                        }
                    }
                ]
            },
            "status": {
                "containerStatuses": [
                    { "name": "api", "ready": true, "restartCount": 2, "state": { "running": {} } }
                ],
                "initContainerStatuses": [
                    { "name": "db-migrate", "ready": true, "restartCount": 0, "state": { "terminated": { "reason": "Completed", "exitCode": 0 } } },
                    { "name": "envoy", "ready": true, "restartCount": 0, "state": { "running": {} } }
                ]
            }
        });
        let details = extract_pod_container_details(Some(&raw));
        assert_eq!(details.len(), 3);
        assert_eq!(details[0].name, "api");
        assert_eq!(details[0].role, "main");
        assert!(details[0].ready);
        assert_eq!(details[0].restarts, 2);
        assert_eq!(details[0].ports, vec!["8080/TCP (http)"]);
        assert_eq!(details[1].name, "db-migrate");
        assert_eq!(details[1].role, "init");
        assert_eq!(details[2].name, "envoy");
        assert_eq!(details[2].role, "sidecar");
    }

    #[test]
    fn node_conditions_separate_active_unknown_healthy_and_not_occurring() {
        let raw = serde_json::json!({
            "status": {
                "conditions": [
                    {
                        "type": "MemoryPressure",
                        "status": "True",
                        "reason": "KubeletHasInsufficientMemory",
                        "message": "kubelet has insufficient memory available",
                        "lastTransitionTime": "2026-12-23T06:00:00Z"
                    },
                    {
                        "type": "DiskPressure",
                        "status": "False",
                        "reason": "KubeletHasNoDiskPressure"
                    },
                    {
                        "type": "PIDPressure",
                        "status": "False"
                    },
                    {
                        "type": "NetworkUnavailable",
                        "status": "False"
                    },
                    {
                        "type": "KernelDeadlock",
                        "status": "False"
                    },
                    {
                        "type": "FrequentKubeletRestart",
                        "status": "Unknown"
                    },
                    {
                        "type": "Ready",
                        "status": "True",
                        "reason": "KubeletReady"
                    }
                ]
            }
        });
        let parsed = parse_status_conditions(Some(&raw));
        let by_type = |name: &str| parsed.iter().find(|c| c.ctype == name).unwrap();

        assert_eq!(
            by_type("MemoryPressure").bucket,
            ConditionBucket::ActiveIssue
        );
        assert!(by_type("MemoryPressure").inverted);
        assert_eq!(
            by_type("DiskPressure").bucket,
            ConditionBucket::InactiveNegative
        );
        assert_eq!(
            by_type("PIDPressure").bucket,
            ConditionBucket::InactiveNegative
        );
        assert_eq!(
            by_type("NetworkUnavailable").bucket,
            ConditionBucket::InactiveNegative
        );
        assert_eq!(
            by_type("KernelDeadlock").bucket,
            ConditionBucket::InactiveNegative
        );
        assert_eq!(
            by_type("FrequentKubeletRestart").bucket,
            ConditionBucket::Unknown
        );
        assert_eq!(by_type("Ready").bucket, ConditionBucket::HealthyPositive);
        assert!(!by_type("Ready").inverted);

        let tip = format_condition_tooltip(by_type("MemoryPressure"));
        assert!(tip.contains("MemoryPressure = True (KubeletHasInsufficientMemory)"));
        assert!(tip.contains("kubelet has insufficient memory available"));
        assert!(tip.contains("2026-12-23T06:00:00Z"));

        // Positive condition with False and unrecognized status strings classify safely.
        assert_eq!(
            classify_condition("Ready", "False").1,
            ConditionBucket::ActiveIssue
        );
        assert_eq!(
            classify_condition("Ready", "Bogus").1,
            ConditionBucket::Unknown
        );
        assert_eq!(
            classify_condition("Initialized", "True").1,
            ConditionBucket::HealthyPositive
        );
        // Node Problem Detector inverted conditions (`False` = healthy inactive, `True` = active issue).
        assert_eq!(
            classify_condition("NTPProblem", "False").1,
            ConditionBucket::InactiveNegative
        );
        assert_eq!(
            classify_condition("OutOfDisk", "False").1,
            ConditionBucket::InactiveNegative
        );
        assert_eq!(
            classify_condition("KernelOops", "True").1,
            ConditionBucket::ActiveIssue
        );
    }

    #[test]
    fn pod_and_workload_rich_detail_extraction_handles_terminations_mounts_env_and_resources() {
        let pod_raw = serde_json::json!({
            "spec": {
                "volumes": [
                    { "name": "cfg", "configMap": { "name": "app-cfg" } },
                    { "name": "tls", "secret": { "secretName": "app-tls" } }
                ],
                "containers": [
                    {
                        "name": "api",
                        "image": "ghcr.io/acme/api:v2",
                        "imagePullPolicy": "IfNotPresent",
                        "livenessProbe": {
                            "httpGet": { "path": "/healthz", "port": 8080 },
                            "periodSeconds": 10,
                            "failureThreshold": 3
                        },
                        "resources": {
                            "requests": { "cpu": "250m", "memory": "256Mi" },
                            "limits": { "cpu": "500m", "memory": "512Mi" }
                        },
                        "volumeMounts": [
                            { "name": "cfg", "mountPath": "/etc/cfg", "readOnly": true },
                            { "name": "tls", "mountPath": "/var/tls", "readOnly": true }
                        ],
                        "env": [
                            { "name": "RUST_LOG", "value": "info" },
                            { "name": "DB_PASS", "valueFrom": { "secretKeyRef": { "name": "db-sec", "key": "pw" } } }
                        ]
                    }
                ]
            },
            "status": {
                "containerStatuses": [
                    {
                        "name": "api",
                        "ready": false,
                        "restartCount": 3,
                        "state": { "waiting": { "reason": "CrashLoopBackOff", "message": "back-off 40s" } },
                        "lastState": { "terminated": { "reason": "OOMKilled", "exitCode": 137, "finishedAt": "2026-12-23T08:21:08Z" } }
                    }
                ]
            }
        });
        let details = extract_pod_container_details(Some(&pod_raw));
        assert_eq!(details.len(), 1);
        let api = &details[0];
        assert_eq!(api.image_pull_policy.as_deref(), Some("IfNotPresent"));
        let lt = api.last_termination.as_ref().expect("last termination");
        assert_eq!(lt.reason, "OOMKilled");
        assert_eq!(lt.exit_code, Some(137));
        assert_eq!(lt.finished_at.as_deref(), Some("12-23 08:21:08Z"));
        assert_eq!(api.probes.len(), 1);
        assert_eq!(api.probes[0].timing.as_deref(), Some("10s · ×3"));
        assert_eq!(api.mounts.len(), 2);
        assert_eq!(api.mounts[0].source_kind.as_deref(), Some("ConfigMap"));
        assert_eq!(api.mounts[1].source_kind.as_deref(), Some("Secret"));
        assert_eq!(api.env_vars.len(), 2);
        assert!(!api.env_vars[0].is_ref);
        assert!(api.env_vars[1].is_ref);
        assert_eq!(api.env_vars[1].value_display, "Secret db-sec/pw");

        let (cr, cl, mr, ml) = sum_pod_container_resources(&details);
        assert_eq!(cr, Some(250));
        assert_eq!(cl, Some(500));
        assert_eq!(mr, Some(256 * 1024 * 1024));
        assert_eq!(ml, Some(512 * 1024 * 1024));

        let deploy_raw = serde_json::json!({
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            { "name": "web", "image": "nginx:1.27", "ports": [{ "containerPort": 80 }] }
                        ]
                    }
                }
            }
        });
        let tpl = extract_workload_template_containers(Some(&deploy_raw));
        assert_eq!(tpl.len(), 1);
        assert_eq!(tpl[0].name, "web");
        assert_eq!(tpl[0].ports, vec!["80/TCP"]);

        assert_eq!(format_duration_ms_compact(420), "420 ms");
        assert_eq!(format_duration_ms_compact(8_940), "8.94 s");
        assert_eq!(format_duration_ms_compact(14_280), "14.3 s");
    }

    #[test]
    fn utf8_multibyte_truncation_never_panics_across_inspector_display_paths() {
        // Vietnamese diacritics + CJK + 4-byte emoji crossing byte boundaries 14, 42, 48, 64, 80.
        let vi_uid = "định-danh-tài-nguyên-tiếng-việt-🚀";
        assert_eq!(truncate_chars(vi_uid, 14).chars().count(), 15);
        assert!(truncate_chars(vi_uid, 14).ends_with('…'));

        let vi_long = "Cấu hình ứng dụng thanh toán sản phẩm — Tiếng Việt 日本語 🚀🔥 — độ dài vượt quá mọi giới hạn hiển thị 42, 48, 64 và 80 ký tự.";
        for limit in [14, 42, 48, 64, 80] {
            let clipped = truncate_chars(vi_long, limit);
            assert!(clipped.ends_with('…'));
            assert_eq!(clipped.chars().count(), limit + 1);
        }
        assert_eq!(truncate_chars("ngắn gọn 🚀", 42), "ngắn gọn 🚀");

        // Verify `format_compact_scalar` and container `env` extraction on multi-byte UTF-8 values.
        let scalar = format_compact_scalar(&serde_json::Value::String(vi_long.to_owned()))
            .expect("scalar truncated cleanly");
        assert_eq!(scalar.chars().count(), 65);
        assert!(scalar.ends_with('…'));

        let pod_raw = serde_json::json!({
            "spec": {
                "containers": [{
                    "name": "vn-app",
                    "image": "ghcr.io/acme/vn:1",
                    "env": [{ "name": "GREETING", "value": vi_long }]
                }]
            }
        });
        let details = extract_pod_container_details(Some(&pod_raw));
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].env_vars[0].value_display.chars().count(), 49);
        assert!(details[0].env_vars[0].value_display.ends_with('…'));
    }
}

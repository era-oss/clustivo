//! Complete Round 1 Right Inspector Drawer:
//! - Overview (Triage, Derived Worst-Pod, TLS Cert Expiry card, click-to-copy fields, External Deep Links, Used-By)
//! - Live YAML (`CodeView`/`CodeEditor`, `FindBar`, `Ctrl+s` Save YAML, Side-by-Side OpenAPI v3 Field Docs, 36 YAML Templates `+` launcher)
//! - Diff (`DiffView` + Cross-Resource Drift Diff picker)
//! - Events, Embedded 1/2-Hop Object Ego Map (`F-11.3`), Opt-In Container File Browser (`F-05.7`)
//! - In-Place Secret Editor (UTF-8/Base64 toggle, per-key trash+undo, Copy w/ 30s auto-clear, `PatchSecretData`)
//! - RBAC-gated Actions (Node Cordon/Uncordon/Drain w/ PDB preview, PVC Resize, Rollout Pause/Resume/Rollback,
//!   CronJob Trigger/Suspend, Pod Evict, Set Default IngressClass, SA Kubeconfig Export)
//! - Minimize-to-Dock-Tab (`F-06.2`)

use clustivo_i18n::{format_bytes, format_millicores, tr};
use clustivo_types::{
    HealthLevel, LocalDriftStatus, ObjectKey, OpenApiFieldDoc, PolicyReportResult,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, TlsCertInfo, TlsCertStatus,
    YamlTemplateCategory,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::diff::DiffView;
use rune_kit::{
    Button, ButtonVariant, CodeEditor, CodeView, Collapsible, ControlSize, DescriptionList,
    ScrollBar, SegmentedControl, TextInput,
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
    ViewRenderCtx, card_shell, chip_pill, empty_state, format_record_age, h_divider, kv_row,
    status_pill,
};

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
            let is_prod = gui.is_production(gui.active_cluster.as_ref());
            let mut badges = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    tr(lang, "inspector.new_manifest_draft"),
                    theme.k8s.pending,
                    theme,
                ));
            if is_prod {
                badges = badges.child(status_pill(
                    tr(lang, "shell.prod_badge"),
                    theme.k8s.prod_lock,
                    theme,
                ));
            }
            if ro {
                badges = badges.child(status_pill(
                    tr(lang, "shell.read_only_badge"),
                    theme.k8s.read_only,
                    theme,
                ));
            }
            let is_wide = gui.inspector.presentation == InspectorPresentationMode::WideModal;
            let draft_header = col()
                .key("inspector-draft-header")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(8.0)
                .gap(5.0)
                .fill(k.c.layer_01)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(
                                    text(tr(lang, "inspector.new_manifest_draft"))
                                        .font(theme.ty_section)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(
                                    text(gui.cluster_display_name(&draft_cid))
                                        .font(k.ty.small)
                                        .color(k.c.text_muted)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                ),
                        )
                        .child(
                            Button::new(if is_wide { "⤡" } else { "⤢" })
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .help(if is_wide {
                                    tr(lang, "inspector.dock_side")
                                } else {
                                    tr(lang, "inspector.expand_modal")
                                })
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleInspectorWideModal);
                                })
                                .build(k)
                                .key("inspector-wide-toggle-btn")
                                .label(if is_wide {
                                    tr(lang, "inspector.dock_side")
                                } else {
                                    tr(lang, "inspector.expand_modal")
                                }),
                        )
                        .child(
                            Button::new("×")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::CloseInspector);
                                })
                                .build(k)
                                .key("inspector-close-btn")
                                .label(tr(lang, "a11y.close_inspector")),
                        ),
                )
                .child(badges);
            let draft_tabs = row()
                .key("inspector-draft-tabs")
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(5.0)
                .gap(4.0)
                .flex_wrap()
                .shrink()
                .fill(k.c.layer_01)
                .child(
                    Button::new(tr(lang, "inspector.yaml"))
                        .variant(if gui.inspector.tab != InspectorTab::Diff {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Yaml));
                        })
                        .build(k)
                        .key("inspector-draft-tab-yaml"),
                )
                .child(
                    Button::new(tr(lang, "inspector.diff"))
                        .variant(if gui.inspector.tab == InspectorTab::Diff {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Diff));
                        })
                        .build(k)
                        .key("inspector-draft-tab-diff"),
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
                .child(h_divider(k.c.border_weak))
                .child(draft_tabs)
                .child(h_divider(k.c.border_weak))
                .child(draft_body);
        }
        return col()
            .key("inspector-empty")
            .w_full()
            .h_full()
            .fill(k.c.bg_deep)
            .child(empty_state(
                "No Resource Selected",
                "Click any row in a table or press Enter / `d` to inspect its summary, triage card, YAML, diff, Ego Map, and actions.",
                theme,
            ));
    };

    let record = gui.find_record(&key);
    let status_label = record
        .map(effective_status_label)
        .unwrap_or_else(|| "Loaded".to_owned());
    let status_colors = record
        .map(|r| theme.status_colors(&status_label, r.health))
        .unwrap_or(theme.k8s.neutral);
    let ro = gui.is_read_only(Some(&key.cluster_id));
    let is_prod = gui.is_production(Some(&key.cluster_id));
    let is_wide = gui.inspector.presentation == InspectorPresentationMode::WideModal;
    let is_pinned = !gui.inspector_click_outside_close;

    // Sticky 2-Row Inspector Header (~72px):
    // Row 1: [←] [Kind] Truncated Name (click copies) · Health Pill · [⤢/⤡] [⤓] [📌] [×]
    let mut row1 = row().w_full().min_w(0.0).gap(5.0).center_y();

    if !gui.inspector.back_stack.is_empty() {
        row1 = row1.child(
            Button::new("←")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .help(tr(lang, "inspector.back"))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectorNavigateBack);
                })
                .build(k)
                .key("inspector-back-btn")
                .label(tr(lang, "inspector.back")),
        );
    }

    let copy_name = key.name.clone();
    let full_name_help = key.name.clone();
    row1 = row1
        .child(chip_pill(short_kind_label(&key.kind.kind), theme))
        .child(
            row()
                .role("button")
                .label(format!("{} {}", key.kind.kind, key.name))
                .help(full_name_help)
                .grow(1.0)
                .min_w(0.0)
                .center_y()
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        )
        .child(status_pill(&status_label, status_colors, theme))
        .child(
            row()
                .gap(2.0)
                .shrink_by(0.0)
                .center_y()
                .child(
                    Button::new(if is_wide { "⤡" } else { "⤢" })
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .help(if is_wide {
                            tr(lang, "inspector.dock_side")
                        } else {
                            tr(lang, "inspector.expand_modal")
                        })
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleInspectorWideModal);
                        })
                        .build(k)
                        .key("inspector-wide-toggle-btn")
                        .label(if is_wide {
                            tr(lang, "inspector.dock_side")
                        } else {
                            tr(lang, "inspector.expand_modal")
                        }),
                )
                .child(
                    Button::new("⤓")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .help(tr(lang, "inspector.minimize_to_dock"))
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::MinimizeInspectorToDock);
                        })
                        .build(k)
                        .key("inspector-minimize-btn")
                        .label(tr(lang, "a11y.minimize_inspector")),
                )
                .child(
                    Button::new("📌")
                        .variant(if is_pinned {
                            ButtonVariant::Outline
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .help(if is_pinned {
                            tr(lang, "inspector.unpin_drawer")
                        } else {
                            tr(lang, "inspector.pin_drawer")
                        })
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleInspectorPin);
                        })
                        .build(k)
                        .key("inspector-pin-btn")
                        .label(if is_pinned {
                            tr(lang, "inspector.unpin_drawer")
                        } else {
                            tr(lang, "inspector.pin_drawer")
                        }),
                )
                .child(
                    Button::new("⧉")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .help(tr(lang, "inspector.tear_out"))
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::TearOutCurrentTabToWindow);
                        })
                        .build(k)
                        .key("inspector-tear-out-btn")
                        .label(tr(lang, "inspector.tear_out")),
                )
                .child(
                    Button::new("×")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CloseInspector);
                        })
                        .build(k)
                        .key("inspector-close-btn")
                        .label(tr(lang, "a11y.close_inspector")),
                ),
        );

    // Row 2: Muted single-line context (`cluster · ns · age` + PROD/RO when active) + <=4 contextual actions
    let age_str = record
        .map(|r| format_record_age(lang, r.created_at_epoch_ms, ctx.now_ms))
        .unwrap_or_else(|| "—".to_owned());
    let context_str = format!(
        "{} · {} · {age_str}",
        gui.cluster_display_name(&key.cluster_id),
        key.namespace.as_deref().unwrap_or("cluster")
    );
    let mut row2 = row()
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
                .min_w(110.0),
        );
    if is_prod {
        row2 = row2.child(status_pill(
            tr(lang, "shell.prod_badge"),
            theme.k8s.prod_lock,
            theme,
        ));
    }
    if ro {
        row2 = row2.child(status_pill(
            tr(lang, "shell.read_only_badge"),
            theme.k8s.read_only,
            theme,
        ));
    }
    row2 = row2.child(render_header_primary_actions(ctx, &key, record, ro));

    let header = col()
        .key("inspector-header")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(8.0)
        .gap(5.0)
        .fill(k.c.layer_01)
        .child(row1)
        .child(row2);

    // Smart Contextual Tabs (4–5 tabs max, ZERO dead-end tabs!)
    let (event_count, has_warn_events) = count_matching_events(gui, &key);
    let visible_tabs = visible_inspector_tabs(&key.kind.kind);
    let mut tab_bar = row()
        .key("inspector-tabs")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep);
    for tab in visible_tabs {
        let active = if tab == InspectorTab::Yaml {
            matches!(
                gui.inspector.tab,
                InspectorTab::Yaml | InspectorTab::Form | InspectorTab::Diff
            )
        } else {
            gui.inspector.tab == tab
        };
        let label = match tab {
            InspectorTab::Overview => tr(lang, "inspector.overview").to_owned(),
            InspectorTab::Secrets => tr(lang, "inspector.data").to_owned(),
            InspectorTab::Yaml => tr(lang, "inspector.yaml").to_owned(),
            InspectorTab::Events => {
                if event_count > 0 {
                    format!("{} ({event_count})", tr(lang, "inspector.events"))
                } else {
                    tr(lang, "inspector.events").to_owned()
                }
            }
            InspectorTab::Files => tr(lang, "inspector.files").to_owned(),
            InspectorTab::Actions => tr(lang, "inspector.actions").to_owned(),
            InspectorTab::Form => tr(lang, "inspector.form").to_owned(),
            InspectorTab::Diff => tr(lang, "inspector.diff").to_owned(),
            InspectorTab::EgoMap => tr(lang, "inspector.ego_map").to_owned(),
        };
        let mut tab_el = Button::new(label)
            .variant(if active {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetInspectorTab(tab));
            })
            .build(k)
            .key(format!("inspector-tab-{tab:?}"));
        if tab == InspectorTab::Events && has_warn_events && !active {
            tab_el = row()
                .shrink_by(0.0)
                .center_y()
                .radius(6.0)
                .fill(theme.k8s.pending.bg)
                .border(1.0, theme.k8s.pending.border)
                .child(tab_el);
        }
        tab_bar = tab_bar.child(tab_el);
    }

    let body = match gui.inspector.tab {
        InspectorTab::Overview => render_overview(ctx, &key),
        InspectorTab::Form => render_form(ctx, &key, ro),
        InspectorTab::Yaml => render_yaml(ctx, &key, ro),
        InspectorTab::Diff => render_diff(ctx, &key),
        InspectorTab::Events => render_events(ctx, &key),
        InspectorTab::EgoMap => render_ego_map(ctx, &key),
        InspectorTab::Files => render_file_browser(ctx, &key),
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
        .child(h_divider(k.c.border_weak))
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
        other => other,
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
    tabs.push(InspectorTab::Actions);
    tabs
}

/// Returns `true` when `kind` supports the structured bidirectional Form sub-mode.
#[must_use]
fn supports_structured_form(kind: &str) -> bool {
    matches!(kind, "Deployment" | "Service" | "Ingress" | "ConfigMap")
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
                        .key("inspector-hdr-logs-btn"),
                )
                .child(
                    Button::new("Shell")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(exec_gate.is_some())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "action.restart"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new("Intercept")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .build(k),
            );
            if key.kind.kind == "CronJob" {
                let k_trig = key.clone();
                actions = actions.child(
                    Button::new(tr(lang, "action.trigger_cronjob"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(write_disabled)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Actions));
                    })
                    .build(k),
            );
        }
        kind_other => {
            if supports_structured_form(kind_other) {
                actions = actions.child(
                    Button::new(tr(lang, "inspector.form"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                Button::new(format!("✨ {}", tr(lang, "inspector.ask_ai")))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

/// Exact UID or `(kind, name)` Event matching (`T4-16`, shared by badge counter & Events tab).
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
        let exact_kind_name = format!("{}/{}", key.kind.kind, key.name);
        let exact_lower = format!("{}/{}", key.kind.kind.to_ascii_lowercase(), key.name);
        return obj == exact_kind_name
            || obj == exact_lower
            || obj == key.name
            || obj.split_once('/').is_some_and(|(k_part, n_part)| {
                k_part.eq_ignore_ascii_case(&key.kind.kind) && n_part == key.name
            });
    }
    e.key
        .name
        .strip_prefix(&format!("{}.", key.name))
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RestoreMinimizedDrawer(restore_id.clone()));
                })
                .build(k)
                .key("minimized-drawer-restore-btn"),
        )
        .child(
            Button::new(tr(ctx.lang, "action.close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(10.0);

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
                        pod == key.name || pod.starts_with(&format!("{}-", key.name))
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        let mut triage_card = col()
            .key("inspector-triage-card")
            .w_full()
            .min_w(0.0)
            .padding(12.0)
            .gap(6.0)
            .radius(8.0)
            .fill(theme.k8s.failed.bg)
            .border(1.0, theme.k8s.failed.border)
            .child(
                row().w_full().min_w(0.0).gap(6.0).center_y().child(
                    text(format!("Triage: {}", triage.headline))
                        .font(theme.ty_section)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
            )
            .child(
                text(triage.explanation.clone())
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        if let Some(code) = triage.exit_code {
            triage_card = triage_card.child(
                text(format!("Last exit code: {code}"))
                    .font(theme.ty_mono_num)
                    .color(theme.k8s.failed.fg),
            );
        }
        for step in &triage.suggested_actions {
            triage_card = triage_card.child(
                text(format!("• {step}"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        triage_card = triage_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .pt(4.0)
                .child(
                    Button::new(tr(lang, "logs.previous"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                ),
        );
        content = content.child(triage_card);
    }

    // BUG-16: Inline PolicyReport Violation Badges & Findings Banner for this object (`F-20.3`)
    if let Some(policy_banner) = render_policy_violations_banner(ctx, key) {
        content = content.child(policy_banner);
    }

    let is_wide = gui.inspector.presentation == InspectorPresentationMode::WideModal;
    let raw_json = gui.inspector.raw_json.as_ref();

    // Compact 2-Column Summary (`rune_kit::DescriptionList`, zero outer card box, no redundant Name/Namespace)
    let summary_section = render_overview_summary_list(ctx, key, record, raw_json);

    // Single-Row Wrapping Conditions Pill Strip (`tr(lang, "inspector.conditions")`)
    let conditions_section = render_conditions_strip(ctx, raw_json);

    // Interactive Pod Containers `(ready/total)` OR Workload Derived Health / Service Quick Ops
    let primary_kind_section = render_primary_kind_section(ctx, key, record, raw_json);

    // Pod Startup Latency Waterfall (collapsed by default when healthy; auto-open when unhealthy or slow)
    let waterfall_section = render_startup_waterfall_section(ctx, key, record);

    // TLS Cert Section (`BUG-12`, flat inner content inside hairline collapsible — ZERO box-in-box!)
    let tls_section = if let Some(tls_inner) = render_tls_cert_card(ctx, key) {
        Some(flat_collapsible_section(
            ctx,
            "tls_cert",
            tr(lang, "inspector.tls_cert"),
            true,
            None,
            tls_inner,
        ))
    } else if key.kind.kind == "Secret" || key.kind.kind == "Ingress" {
        Some(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(h_divider(k.c.border_weak))
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .py(4.0)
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        // Wide Modal 2-Column Split (`45%` Summary/Conditions/Metadata/Relationships | `55%` Containers/Waterfall/Events)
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

        let split_body = row()
            .key("inspector-overview-wide-split")
            .w_full()
            .min_w(0.0)
            .padding(14.0)
            .gap(16.0)
            .child(left_col.grow(45.0).min_w(0.0).padding(0.0))
            .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden())
            .child(right_col.grow(55.0).min_w(0.0));

        col()
            .w_full()
            .grow(1.0)
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(split_body)
            .scroll_bar(k)
    } else {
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

/// Flat hairline collapsible section (`Collapsible::ghost()`, ZERO heavy outer card border).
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
    let k = &ctx.theme.kit;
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
        .child(col().w_full().min_w(0.0).pt(6.0).gap(6.0).child(body));
    if let Some(tr_el) = trailing {
        coll = coll.trailing(tr_el);
    }

    col()
        .key(format!("inspector-card-{card_id}"))
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(h_divider(k.c.border_weak))
        .child(coll.build(k))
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
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

/// Compact flat 2-column summary using `rune_kit::DescriptionList` (omits redundant Name/Namespace).
fn render_overview_summary_list<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &ObjectKey,
    record: Option<&ResourceRecord>,
    raw_json: Option<&serde_json::Value>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut list = DescriptionList::new()
        .key("inspector-summary-list")
        .control_size(ControlSize::Small)
        .label_width(104.0)
        .dividers(false)
        .selectable(true)
        .item_mono("API", key.kind.api_version());

    if let Some(rec) = record {
        list = list.item_mono(
            "Age",
            format_record_age(lang, rec.created_at_epoch_ms, ctx.now_ms),
        );
    }

    match key.kind.kind.as_str() {
        "Pod" => {
            if let Some(node_name) = record.and_then(|r| r.node_name.as_deref()).or_else(|| {
                raw_json
                    .and_then(|v| v.pointer("/spec/nodeName"))
                    .and_then(|s| s.as_str())
            }) {
                let node_key = ObjectKey {
                    cluster_id: key.cluster_id.clone(),
                    kind: ResourceKindRef::node(),
                    namespace: None,
                    name: node_name.to_owned(),
                    uid: ResourceUid::new(String::new()),
                };
                list = list.item_el(
                    "Node",
                    Button::new(format!("{node_name} ↗"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: node_key.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k),
                );
            }
            let pod_ip = record.and_then(|r| r.pod_ip.as_deref()).or_else(|| {
                raw_json
                    .and_then(|v| v.pointer("/status/podIP"))
                    .and_then(|s| s.as_str())
            });
            let host_ip = raw_json
                .and_then(|v| v.pointer("/status/hostIP"))
                .and_then(|s| s.as_str());
            if let Some(ip) = pod_ip {
                let ip_val = match host_ip {
                    Some(h) if !h.is_empty() && h != ip => format!("{ip}  (Host {h})"),
                    _ => ip.to_owned(),
                };
                list = list.item_mono(tr(lang, "col.ip"), ip_val);
            }
            if let Some(qos) = raw_json
                .and_then(|v| v.pointer("/status/qosClass"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("QoS", qos);
            }
            if let Some(sa) = raw_json
                .and_then(|v| v.pointer("/spec/serviceAccountName"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("ServiceAccount", sa);
            }
        }
        "Deployment" | "StatefulSet" | "DaemonSet" => {
            if let Some(rec) = record
                && let Some((ready, desired)) = rec.ready_ratio
            {
                list = list.item_mono("Replicas", format!("{ready} / {desired} ready"));
            }
            if let Some(strategy) = raw_json
                .and_then(|v| {
                    v.pointer("/spec/strategy/type")
                        .or_else(|| v.pointer("/spec/updateStrategy/type"))
                })
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("Strategy", strategy);
            }
            if let Some(sel_obj) = raw_json
                .and_then(|v| v.pointer("/spec/selector/matchLabels"))
                .and_then(|v| v.as_object())
            {
                let sel_str: String = sel_obj
                    .iter()
                    .filter_map(|(sk, sv)| sv.as_str().map(|val| format!("{sk}={val}")))
                    .collect::<Vec<_>>()
                    .join(", ");
                if !sel_str.is_empty() {
                    list = list.item_mono("Selector", sel_str);
                }
            }
        }
        "Service" => {
            if let Some(st) = raw_json
                .and_then(|v| v.pointer("/spec/type"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("Type", st);
            }
            if let Some(cip) = raw_json
                .and_then(|v| v.pointer("/spec/clusterIP"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("Cluster IP", cip);
            }
            if let Some(ports) = raw_json
                .and_then(|v| v.pointer("/spec/ports"))
                .and_then(|v| v.as_array())
            {
                let summary: Vec<String> = ports
                    .iter()
                    .filter_map(|p| {
                        let port = p.get("port")?.as_u64()?;
                        let proto = p.get("protocol").and_then(|v| v.as_str()).unwrap_or("TCP");
                        let target = p
                            .get("targetPort")
                            .map(|t| match t {
                                serde_json::Value::Number(n) => n.to_string(),
                                serde_json::Value::String(s) => s.clone(),
                                _ => port.to_string(),
                            })
                            .unwrap_or_else(|| port.to_string());
                        Some(format!("{port}→{target}/{proto}"))
                    })
                    .collect();
                if !summary.is_empty() {
                    list = list.item_mono("Ports", summary.join(", "));
                }
            }
        }
        "Ingress" => {
            let live_class = raw_json
                .and_then(|v| v.pointer("/spec/ingressClassName"))
                .and_then(|s| s.as_str())
                .or_else(|| {
                    raw_json
                        .and_then(|v| {
                            v.pointer("/metadata/annotations/kubernetes.io~1ingress.class")
                        })
                        .and_then(|s| s.as_str())
                })
                .unwrap_or("—");
            list = list.item_mono("IngressClass", live_class);
            if let Some(rules) = raw_json
                .and_then(|v| v.pointer("/spec/rules"))
                .and_then(|v| v.as_array())
            {
                let hosts: Vec<&str> = rules
                    .iter()
                    .filter_map(|r| r.get("host").and_then(|h| h.as_str()))
                    .collect();
                if !hosts.is_empty() {
                    list = list.item_mono("Hosts", hosts.join(", "));
                }
            }
        }
        "IngressClass" => {
            if let Some(ctrl) = raw_json
                .and_then(|v| v.pointer("/spec/controller"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("Controller", ctrl);
            }
            let is_default = raw_json
                .and_then(|v| {
                    v.pointer("/metadata/annotations/ingressclass.kubernetes.io~1is-default-class")
                })
                .and_then(|s| s.as_str())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            list = list.item_mono("Default Class", if is_default { "Yes" } else { "No" });
        }
        "Node" => {
            if let Some(kubelet) = raw_json
                .and_then(|v| v.pointer("/status/nodeInfo/kubeletVersion"))
                .and_then(|s| s.as_str())
                .or_else(|| record.and_then(|r| r.extra_columns.get("Version").map(String::as_str)))
            {
                list = list.item_mono("Kubelet", kubelet);
            }
            if let Some(os_img) = raw_json
                .and_then(|v| v.pointer("/status/nodeInfo/osImage"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("OS", os_img);
            }
            if let Some(rt) = raw_json
                .and_then(|v| v.pointer("/status/nodeInfo/containerRuntimeVersion"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("Runtime", rt);
            }
            if let Some(rec) = record {
                if let Some(cpu_a) = rec.cpu_limit_m {
                    list = list.item_mono("Alloc CPU", format_millicores(lang, cpu_a));
                }
                if let Some(mem_a) = rec.mem_limit_bytes {
                    list = list.item_mono("Alloc Mem", format_bytes(lang, mem_a));
                }
            }
        }
        "PersistentVolumeClaim" => {
            if let Some(sc) = raw_json
                .and_then(|v| v.pointer("/spec/storageClassName"))
                .and_then(|s| s.as_str())
                .or_else(|| {
                    record.and_then(|r| r.extra_columns.get("StorageClass").map(String::as_str))
                })
            {
                list = list.item_mono("StorageClass", sc);
            }
            if let Some(cap) = raw_json
                .and_then(|v| v.pointer("/status/capacity/storage"))
                .and_then(|s| s.as_str())
                .or_else(|| {
                    record.and_then(|r| r.extra_columns.get("Capacity").map(String::as_str))
                })
            {
                list = list.item_mono("Capacity", cap);
            }
            if let Some(vol) = raw_json
                .and_then(|v| v.pointer("/spec/volumeName"))
                .and_then(|s| s.as_str())
            {
                list = list.item_mono("Volume", vol);
            }
        }
        "Secret" => {
            if let Some(sec_type) = raw_json
                .and_then(|v| v.get("type"))
                .and_then(|s| s.as_str())
                .or_else(|| record.and_then(|r| r.extra_columns.get("Type").map(String::as_str)))
            {
                list = list.item_mono("Type", sec_type);
            }
            if let Some(n_keys) = raw_json
                .and_then(|v| v.get("data"))
                .and_then(|d| d.as_object())
                .map(serde_json::Map::len)
            {
                list = list.item_mono("Keys", format!("{n_keys} keys"));
            }
        }
        _ => {}
    }

    if let Some(rec) = record {
        let mut res_parts = Vec::new();
        if let Some(cpu) = rec.cpu_usage_m {
            res_parts.push(format!("CPU {}", format_millicores(lang, cpu)));
        } else if let Some(cpu_req) = rec.cpu_request_m {
            res_parts.push(format!("CPU req {}", format_millicores(lang, cpu_req)));
        }
        if let Some(mem) = rec.mem_usage_bytes {
            res_parts.push(format!("Mem {}", format_bytes(lang, mem)));
        } else if let Some(mem_req) = rec.mem_request_bytes {
            res_parts.push(format!("Mem req {}", format_bytes(lang, mem_req)));
        }
        if !res_parts.is_empty() {
            list = list.item_mono("Resources", res_parts.join(" · "));
        }
    }

    if !key.uid.0.is_empty() {
        let uid_copy = key.uid.0.clone();
        let uid_short = if key.uid.0.len() > 18 {
            format!("{}…", &key.uid.0[..18])
        } else {
            key.uid.0.clone()
        };
        list = list.item_el(
            "UID",
            row()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .center_y()
                .child(
                    text(uid_short)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Button::new("⧉")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .help(key.uid.0.clone())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "UID".to_owned(),
                                    text: uid_copy.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k)
                        .label(format!("{}: UID", tr(lang, "action.copy"))),
                ),
        );
    }

    list.build(k)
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
        || matches!(
            ctype,
            "ReplicaFailure"
                | "NetworkUnavailable"
                | "KernelDeadlock"
                | "ReadonlyFilesystem"
                | "CorruptDockerOverlay2"
                | "DiskFull"
                | "ContainerRuntimeUnhealthy"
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

/// Structured Conditions section separating active issues, unknown states,
/// healthy positive conditions (`Ready = True`), and inactive negative conditions
/// (`MemoryPressure = False`, `DiskPressure = False`, etc.).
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

    let mut section = col()
        .key("inspector-conditions-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(h_divider(k.c.border_weak))
        .child(header);

    // 1. Active / Abnormal / Unknown conditions rendered as full-width alert rows with inline reason & message.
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
                top = top.child(
                    text(&cond.reason)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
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

    // 2. Healthy positive conditions (`Ready = True`, `PodScheduled = True`, etc.).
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

    // 3. Inactive negative conditions (`MemoryPressure = False`, `DiskPressure = False`, etc.)
    //    rendered quietly in neutral style so they are never confused with active faults or `Ready ✓`.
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

    Some(section)
}

struct PodContainerDetail {
    name: String,
    role: &'static str, // "main" | "sidecar" | "init"
    image: String,
    ready: bool,
    restarts: u64,
    state_label: String,
    state_health: HealthLevel,
    state_detail: Option<String>,
    ports: Vec<String>,
    requests_summary: Option<String>,
    limits_summary: Option<String>,
    probes: Vec<String>,
    mounts: Vec<String>,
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

    let parse_one = |c: &serde_json::Value,
                     role: &'static str,
                     statuses: &std::collections::HashMap<&str, &serde_json::Value>|
     -> Option<PodContainerDetail> {
        let name = c.get("name")?.as_str()?.to_owned();
        let image = c
            .get("image")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("—")
            .to_owned();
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

        let fmt_res = |ptr: &str| -> Option<String> {
            let cpu = c.pointer(&format!("{ptr}/cpu")).and_then(|v| v.as_str());
            let mem = c.pointer(&format!("{ptr}/memory")).and_then(|v| v.as_str());
            match (cpu, mem) {
                (Some(cp), Some(mm)) => Some(format!("CPU {cp} · Mem {mm}")),
                (Some(cp), None) => Some(format!("CPU {cp}")),
                (None, Some(mm)) => Some(format!("Mem {mm}")),
                (None, None) => None,
            }
        };
        let requests_summary = fmt_res("/resources/requests");
        let limits_summary = fmt_res("/resources/limits");

        let mut probes = Vec::new();
        for (label, field) in [
            ("Liveness", "livenessProbe"),
            ("Readiness", "readinessProbe"),
            ("Startup", "startupProbe"),
        ] {
            if let Some(p) = c.get(field) {
                let desc = if let Some(http) = p.get("httpGet") {
                    let path = http.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                    let port = http
                        .get("port")
                        .map(|v| v.to_string().trim_matches('"').to_owned())
                        .unwrap_or_default();
                    format!("{label}: HTTP :{port}{path}")
                } else if let Some(tcp) = p.get("tcpSocket") {
                    let port = tcp
                        .get("port")
                        .map(|v| v.to_string().trim_matches('"').to_owned())
                        .unwrap_or_default();
                    format!("{label}: TCP :{port}")
                } else if p.get("exec").is_some() {
                    format!("{label}: exec")
                } else if p.get("grpc").is_some() {
                    format!("{label}: gRPC")
                } else {
                    format!("{label}: configured")
                };
                probes.push(desc);
            }
        }

        let mounts = c
            .get("volumeMounts")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| {
                        let vn = m.get("name")?.as_str()?;
                        let mp = m.get("mountPath")?.as_str()?;
                        let ro = m
                            .get("readOnly")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        Some(if ro {
                            format!("{vn} → {mp} (ro)")
                        } else {
                            format!("{vn} → {mp}")
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Some(PodContainerDetail {
            name,
            role,
            image,
            ready,
            restarts,
            state_label,
            state_health,
            state_detail,
            ports,
            requests_summary,
            limits_summary,
            probes,
            mounts,
        })
    };

    let mut out = Vec::new();
    if let Some(mains) = spec.get("containers").and_then(serde_json::Value::as_array) {
        for c in mains {
            if let Some(det) = parse_one(c, "main", &main_statuses) {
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
            if let Some(det) = parse_one(c, role, &init_statuses) {
                out.push(det);
            }
        }
    }
    out
}

/// Kind-specific primary interactive section: Pod Containers, Workload Derived Health, or Service Quick Ops.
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
        let ready_cnt = containers.iter().filter(|c| c.ready).count();
        let total_cnt = containers.len();
        let exec_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ExecPods, true);
        let pf_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::PortForward, false);

        let resize_key = key.clone();
        let intercept_key = key.clone();
        let mut body = col()
            .key("inspector-f20-f23-quick-bar")
            .w_full()
            .min_w(0.0)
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
                        Button::new(tr(lang, "resize.btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenPodResizeModal(resize_key.clone()));
                            })
                            .build(k)
                            .key("inspector-pod-resize-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "intercept.btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                let sh_key = key.clone();
                let dot_col = theme.status_colors(&c.state_label, c.state_health).fg;
                let image_short = c.image.rsplit('/').next().unwrap_or(&c.image).to_owned();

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
                            .min_w(120.0)
                            .gap(6.0)
                            .center_y()
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ToggleInspectorContainerRow(toggle_name.clone()),
                                );
                            })
                            .child(
                                text(if expanded { "▾" } else { "▸" })
                                    .font(k.ty.small)
                                    .color(k.c.text_faint),
                            )
                            .child(
                                el().size(7.0, 7.0)
                                    .radius(4.0)
                                    .fill(dot_col)
                                    .shrink_by(0.0)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(c.name.clone())
                                    .font(theme.ty_mono_num)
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
                }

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

                c_hdr = c_hdr
                    .child(
                        text(image_short)
                            .font(k.ty.small)
                            .color(k.c.text_faint)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("Logs")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                if c.role != "init" {
                    c_hdr = c_hdr.child(
                        Button::new("Sh")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(exec_gate.is_some())
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

                let mut c_box = col()
                    .key(format!("inspector-container-row-{}", c.name))
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(6.0)
                    .gap(5.0)
                    .radius(6.0)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_weak)
                    .child(c_hdr);

                if expanded {
                    let mut det = col()
                        .w_full()
                        .min_w(0.0)
                        .pl(12.0)
                        .gap(4.0)
                        .child(kv_row("State", &c.state_label, theme))
                        .child(kv_row("Image", &c.image, theme));
                    if let Some(msg) = &c.state_detail {
                        det = det.child(
                            text(msg.clone())
                                .font(k.ty.small)
                                .color(theme.k8s.failed.fg)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        );
                    }
                    if let Some(req) = &c.requests_summary {
                        det = det.child(kv_row(tr(lang, "overview.requests"), req, theme));
                    }
                    if let Some(lim) = &c.limits_summary {
                        det = det.child(kv_row(tr(lang, "overview.limits"), lim, theme));
                    }
                    if !c.ports.is_empty() {
                        let pf_key = key.clone();
                        let mut p_row = row()
                            .w_full()
                            .min_w(0.0)
                            .gap(5.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(text("Ports:").font(k.ty.small).color(k.c.text_muted));
                        for p in &c.ports {
                            p_row = p_row.child(chip_pill(p, theme));
                        }
                        p_row = p_row.child(
                            Button::new("PF")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(pf_gate.is_some())
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    if !c.probes.is_empty() {
                        det = det.child(kv_row("Probes", &c.probes.join(" · "), theme));
                    }
                    if !c.mounts.is_empty() {
                        det = det.child(kv_row("Mounts", &c.mounts.join(", "), theme));
                    }
                    c_box = c_box.child(h_divider(k.c.border_muted)).child(det);
                }

                body = body.child(c_box);
            }
        }

        let title = if total_cnt > 0 {
            format!(
                "{} ({ready_cnt}/{total_cnt})",
                tr(lang, "inspector.containers")
            )
        } else {
            tr(lang, "inspector.containers").to_owned()
        };
        return Some(flat_collapsible_section(
            ctx,
            "containers",
            &title,
            true,
            None,
            body,
        ));
    }

    if let Some(rec) = record
        && let Some(derived) = &rec.derived_pod_health
    {
        let mut pod_body = col().w_full().min_w(0.0).gap(6.0);
        pod_body = pod_body
            .child(kv_row("Worst State", &derived.compact_label(), theme))
            .child(kv_row(
                "Ready Pods",
                &format!("{}/{}", derived.ready_pods, derived.total_pods),
                theme,
            ))
            .child(kv_row(
                "Total Restarts",
                &derived.total_restarts.to_string(),
                theme,
            ));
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
        if matches!(
            key.kind.kind.as_str(),
            "Deployment" | "StatefulSet" | "DaemonSet" | "Service"
        ) {
            let intercept_key = key.clone();
            pod_body = pod_body.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .child(
                        Button::new(tr(lang, "intercept.btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        }
        return Some(flat_collapsible_section(
            ctx,
            "derived_pods",
            tr(lang, "inspector.derived_pod_health"),
            true,
            None,
            pod_body,
        ));
    }

    if matches!(
        key.kind.kind.as_str(),
        "Deployment" | "StatefulSet" | "DaemonSet" | "Service"
    ) {
        let intercept_key = key.clone();
        return Some(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(h_divider(k.c.border_weak))
                .child(
                    row()
                        .key("inspector-f20-f23-quick-bar")
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .py(4.0)
                        .child(
                            Button::new(tr(lang, "intercept.btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    None
}

/// Pod Startup Latency Waterfall (auto-opened only when unhealthy/NotReady or slow >10s).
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

    let pod_unhealthy = record.is_some_and(|r| {
        matches!(
            r.health,
            HealthLevel::Error | HealthLevel::Warning | HealthLevel::Pending
        )
    });
    let wf_slow_or_unready = gui
        .inspector
        .startup_waterfall
        .as_ref()
        .is_some_and(|wf| !wf.is_ready || wf.total_duration_ms > 10_000);
    let default_open = pod_unhealthy || wf_slow_or_unready;

    let trailing = gui
        .inspector
        .startup_waterfall
        .as_ref()
        .map(|wf| chip_pill(&format!("{} ms", wf.total_duration_ms), theme));

    let mut wf_body = col().w_full().min_w(0.0).gap(6.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                Button::new(tr(lang, "shell.refresh"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ComputePodStartupWaterfall(wf_key.clone()));
                    })
                    .build(k)
                    .key("inspector-waterfall-refresh-btn"),
            ),
    );

    if let Some(wf) = &gui.inspector.startup_waterfall {
        let total_ms = wf.total_duration_ms.max(1);
        wf_body = wf_body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(chip_pill(
                    &format!(
                        "{}: {} ms",
                        tr(lang, "waterfall.total"),
                        wf.total_duration_ms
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
                )),
        );
        for phase in &wf.phases {
            let frac = (phase.duration_ms as f32 / total_ms as f32).clamp(0.04, 1.0);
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
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("{} ms", phase.duration_ms), theme));
            if phase.bottleneck {
                ph_hdr = ph_hdr.child(status_pill(
                    tr(lang, "waterfall.bottleneck"),
                    theme.k8s.failed,
                    theme,
                ));
            }
            wf_body = wf_body.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .gap(3.0)
                    .child(ph_hdr)
                    .child(
                        row()
                            .w_full()
                            .h(5.0)
                            .radius(3.0)
                            .fill(k.c.layer_03)
                            .child(
                                el().grow(frac)
                                    .h_full()
                                    .radius(3.0)
                                    .fill(bar_col)
                                    .a11y_hidden(),
                            )
                            .child(el().grow((1.0 - frac).max(0.0)).h_full().a11y_hidden()),
                    )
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
        wf_body = wf_body.child(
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                let compact_val = if av.len() > 80 {
                    format!("{}…", &av[..80])
                } else {
                    av.clone()
                };
                ann_col = ann_col.child(kv_row(ak, &compact_val, theme));
            }
            body = body.child(ann_col);
        }
    }

    flat_collapsible_section(
        ctx,
        "labels_annotations",
        tr(lang, "inspector.labels_annotations"),
        false,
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                Button::new(format!("🗺 {}", tr(lang, "inspector.open_object_map")))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::EgoMap));
                    })
                    .build(k)
                    .key("inspector-open-object-map-btn"),
            ),
    );

    let default_open =
        !owners.is_empty() || !gui.inspector.used_by.is_empty() || is_orphan_candidate;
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

/// External Deep Links section (collapsed by default; suppresses fake `grafana.local`/`jaeger.local`).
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        false,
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

    let mut body = col().w_full().min_w(0.0).gap(5.0);
    if events.is_empty() {
        body = body.child(
            text(tr(lang, "inspector.no_events"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for ev in events {
            let colors = theme.status_colors(&ev.status_phase, ev.health);
            let msg = ev
                .extra_columns
                .get("Message")
                .or_else(|| ev.extra_columns.get("message"))
                .cloned()
                .unwrap_or_else(|| ev.key.name.clone());
            body = body.child(
                col()
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(5.0)
                    .gap(3.0)
                    .radius(5.0)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_weak)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .child(status_pill(&ev.status_phase, colors, theme))
                            .child(spacer())
                            .child(
                                text(format_record_age(lang, ev.created_at_epoch_ms, ctx.now_ms))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        text(msg)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
    }
    body = body.child(
        Button::new(format!("{} →", tr(lang, "inspector.events")))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetInspectorTab(InspectorTab::Events));
            })
            .build(k),
    );

    flat_collapsible_section(
        ctx,
        "wide_recent_events",
        tr(lang, "inspector.events"),
        true,
        None,
        body,
    )
}

/// Sub-mode switcher mounted inside YAML / Form / Diff views (`Manifest | Form | Diff | Blame`).
/// Keeps `Form`, `Diff`, and `Blame` cleanly accessible under the `YAML` tab with zero dead-end tabs.
fn render_yaml_sub_mode_bar<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &ObjectKey) -> El {
    let gui = ctx.gui;
    let k = &ctx.theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let active_mode = match gui.inspector.tab {
        InspectorTab::Form => InspectorYamlSubMode::Form,
        InspectorTab::Diff => InspectorYamlSubMode::Diff,
        _ if gui.inspector.blame_enabled => InspectorYamlSubMode::Blame,
        _ => InspectorYamlSubMode::Manifest,
    };

    let has_form = supports_structured_form(&key.kind.kind);
    let mut modes: Vec<(InspectorYamlSubMode, String)> = vec![(
        InspectorYamlSubMode::Manifest,
        tr(lang, "inspector.yaml_mode_manifest").to_owned(),
    )];
    if has_form {
        modes.push((
            InspectorYamlSubMode::Form,
            tr(lang, "inspector.form").to_owned(),
        ));
    }
    modes.push((
        InspectorYamlSubMode::Diff,
        tr(lang, "inspector.diff").to_owned(),
    ));
    modes.push((
        InspectorYamlSubMode::Blame,
        tr(lang, "inspector.yaml_mode_blame").to_owned(),
    ));

    let labels: Vec<String> = modes.iter().map(|(_, l)| l.clone()).collect();
    let mode_ids: Vec<InspectorYamlSubMode> = modes.iter().map(|(m, _)| *m).collect();
    let selected = mode_ids.iter().position(|m| *m == active_mode).unwrap_or(0);

    let seg = SegmentedControl::new(&labels, Some(selected))
        .label(tr(lang, "inspector.yaml"))
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            if let Some(&m) = mode_ids.get(idx) {
                dispatch(s, tx, GuiAction::SetInspectorYamlSubMode(m));
            }
        })
        .build(k)
        .key("inspector-yaml-submode-segmented");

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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SyncFormToYaml);
                })
                .build(k)
                .key("form-sync-to-yaml-btn"),
        )
        .child(
            Button::new(tr(lang, "form.sync_from_yaml"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            content = content.child(empty_state(
                tr(lang, "inspector.form"),
                tr(lang, "form.unsupported_kind"),
                theme,
            ));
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveFormKeyValue(idx));
                        })
                        .build(k)
                        .label(tr(ctx.lang, "action.delete")),
                ),
        );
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
            Button::new(if gui.inspector.strip_managed_fields {
                format!("✓ {}", tr(lang, "inspector.hide_managed_fields"))
            } else {
                tr(lang, "inspector.hide_managed_fields").to_owned()
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleManagedFields);
            })
            .build(k)
            .key("inspector-managed-fields-btn"),
        )
        .child(
            Button::new(if gui.inspector.blame_enabled {
                format!("{} ●", tr(lang, "blame.toggle"))
            } else {
                tr(lang, "blame.toggle").to_owned()
            })
            .variant(if gui.inspector.blame_enabled {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleYamlBlame);
            })
            .build(k)
            .key("inspector-yaml-blame-btn"),
        )
        .child(
            Button::new(if gui.inspector.yaml_find_open {
                "Find ●"
            } else {
                "Find"
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleYamlFindBar);
            })
            .build(k)
            .key("inspector-yaml-find-btn"),
        )
        .child(
            Button::new(if gui.inspector.openapi_open {
                "OpenAPI ●"
            } else {
                "OpenAPI Docs"
            })
            .variant(if gui.inspector.openapi_open {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleOpenApiDocs);
            })
            .build(k)
            .key("inspector-openapi-btn"),
        )
        .child(
            Button::new(if gui.inspector.templates_open {
                "+ Templates ●"
            } else {
                "+ Templates"
            })
            .variant(if gui.inspector.templates_open {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleYamlTemplates);
            })
            .build(k)
            .key("inspector-templates-btn"),
        )
        .child(
            Button::new(if gui.inspector.export_neat_yaml {
                format!("✓ {}", tr(lang, "export.neat_toggle"))
            } else {
                tr(lang, "export.neat_toggle").to_owned()
            })
            .variant(if gui.inspector.export_neat_yaml {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleNeatYamlExport);
            })
            .build(k)
            .key("inspector-neat-export-btn"),
        )
        .child(
            Button::new(if gui.inspector.export_neat_yaml {
                tr(lang, "action.export_neat_yaml")
            } else {
                tr(lang, "action.save_yaml")
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SaveYamlToFile);
            })
            .build(k)
            .key("inspector-save-yaml-btn"),
        )
        .child(
            Button::new(format!("✨ {}", tr(lang, "inspector.ask_ai")))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    // Clickable YAML Cross-Resource Jump Links (`F-06.3`: configMapRef, secretKeyRef, claimName, serviceAccountName)
    let active_yaml_text = if editing {
        gui.widgets.yaml_editor_edit.text.clone()
    } else if gui.inspector.export_neat_yaml && !gui.inspector.yaml.is_empty() {
        gui.format_inspector_yaml_for_export(&gui.inspector.yaml)
    } else {
        gui.inspector.yaml.clone()
    };
    let cross_refs = extract_yaml_cross_refs(&active_yaml_text);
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
    } else {
        let src = if active_yaml_text.is_empty() {
            "# Fetching live manifest…\n"
        } else {
            &active_yaml_text
        };
        CodeView::new(src)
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
        content = content.child(
            text("Loading /openapi/v3 schema documentation…")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            Button::new("Manifest & 409 Conflict Diff")
                .variant(
                    if gui.inspector.diff_sub_mode == DiffSubMode::ManifestDiff {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    },
                )
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        Button::new("Keep Mine & Force SSA Apply")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ResolveConflictUseMine);
                            })
                            .build(k)
                            .key("conflict-resolve-mine-btn"),
                    )
                    .child(
                        Button::new("Accept Latest Live")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ResolveConflictUseLive);
                            })
                            .build(k)
                            .key("conflict-resolve-live-btn"),
                    )
                    .child(
                        Button::new("Dismiss")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        // Cross-Resource Drift Diff Picker (`F-06.5`)
        let canonical = key.kind.canonical_key();
        let mut peers = Vec::new();
        for cid in &gui.cluster_order {
            if let Some(cs) = gui.clusters.get(cid)
                && let Some(recs) = cs.resources_by_kind.get(&canonical)
            {
                for r in recs {
                    if r.key != *key {
                        peers.push(r.key.clone());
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        empty_state(
            "No Active Manifest Diff",
            if gui.inspector.diff_sub_mode == DiffSubMode::LocalDrift {
                "Enter a local Git / Kustomize / Helm directory path above and click Diff Against Cluster."
            } else {
                "Pick a peer resource above for Cross-Resource Drift Diff, or edit YAML and click Dry-Run Diff."
            },
            theme,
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .child(
                            text(if is_center {
                                format!("★ {}", node.key.name)
                            } else {
                                node.key.name.clone()
                            })
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                        )
                        .child(
                            Button::new("Inspect")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        empty_state(
            "Building Object Ego Map…",
            "Click 1-Hop or 2-Hop above to map owners, services, configmaps, secrets, and pods.",
            theme,
        )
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
            Button::new("↑ ..")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(exec_gate.is_some())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ListContainerFiles {
                            path: parent_path.clone(),
                        },
                    );
                })
                .build(k),
        )
        .child(path_input)
        .child(
            Button::new("List")
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(exec_gate.is_some())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            m_row = m_row.child(
                Button::new(format!("📁 {vol_name}: {mount_path}"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

    if fb.entries.is_empty() {
        content = content.child(empty_state(
            tr(lang, "files.title"),
            "Click List to browse container filesystem paths via opt-in Pod exec.",
            theme,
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
                        text(if is_dir {
                            format!("📁 {}", entry.name)
                        } else {
                            format!("📄 {}", entry.name)
                        })
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .child(chip_pill(&format_bytes(lang, entry.size_bytes), theme))
                    .child(
                        Button::new(if is_dir { "Open" } else { "Preview" })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        return empty_state("No Events", "Connect to the cluster to view events.", theme);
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
        return empty_state(
            tr(ctx.lang, "inspector.no_events"),
            "Kubernetes events expire after 1 hour. Switch to `:ev` for all cluster events.",
            theme,
        );
    }

    let mut list = col().w_full().min_w(0.0).padding(10.0).gap(8.0);
    for ev in events {
        let colors = theme.status_colors(&ev.status_phase, ev.health);
        // T4-16: Read capitalized "Message" first (with lowercase fallback)
        let message_text = ev
            .extra_columns
            .get("Message")
            .or_else(|| ev.extra_columns.get("message"))
            .cloned()
            .unwrap_or_else(|| ev.key.name.clone());
        list = list.child(
            card_shell(theme)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(status_pill(&ev.status_phase, colors, theme))
                        .child(spacer())
                        .child(
                            text(format_record_age(
                                ctx.lang,
                                ev.created_at_epoch_ms,
                                ctx.now_ms,
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted),
                        ),
                )
                .child(
                    text(message_text)
                        .font(k.ty.small)
                        .color(k.c.text_base)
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
        return empty_state(
            "Not a Secret Resource",
            "Select a Kubernetes Secret (`:sec`) to decode, copy with auto-clear, or edit keys in place.",
            theme,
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                                    .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                                        s.gui_mut().widgets.secret_new_key_edit =
                                            rune::TextEdit::new(edit_k.clone());
                                        s.gui_mut().widgets.secret_new_val_edit =
                                            rune::TextEdit::new(edit_v.clone());
                                    })
                                    .build(k),
                            )
                            .child(
                                Button::new(if row_item.deleted {
                                    tr(lang, "secret.undo_delete")
                                } else {
                                    "🗑"
                                })
                                .variant(if row_item.deleted {
                                    ButtonVariant::Outline
                                } else {
                                    ButtonVariant::Danger
                                })
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleSecretRowDeleted(idx));
                                })
                                .build(k)
                                .label(if row_item.deleted {
                                    tr(lang, "secret.undo_delete")
                                } else {
                                    tr(lang, "action.delete")
                                }),
                            ),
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        Button::new(if is_masked { "👁" } else { "🙈" })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                                let buf = &mut s.gui_mut().widgets.secret_edit_scratch;
                                if buf.contains(&toggle_token) {
                                    *buf = buf.replace(&toggle_token, "");
                                } else {
                                    buf.push_str(&toggle_token);
                                }
                            })
                            .build(k)
                            .label(if is_masked {
                                tr(lang, "action.reveal_secret")
                            } else {
                                tr(lang, "action.hide_secret")
                            }),
                    )
                    .child(
                        Button::new(tr(lang, "action.copy"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            Button::new(if dd.ignore_daemonsets {
                                format!("✓ {}", tr(lang, "node.drain_ignore_daemonsets"))
                            } else {
                                tr(lang, "node.drain_ignore_daemonsets").to_owned()
                            })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleDrainIgnoreDaemonSets);
                            })
                            .build(k),
                        )
                        .child(
                            Button::new(if dd.delete_emptydir_data {
                                format!("✓ {}", tr(lang, "node.drain_delete_emptydir"))
                            } else {
                                tr(lang, "node.drain_delete_emptydir").to_owned()
                            })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::PreviewNodeDrain);
                                })
                                .build(k),
                        )
                        .child(
                            Button::new("Execute Drain")
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .disabled(write_disabled)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        text(format!(
                            "⚠ {}/{}: {}",
                            risk.namespace, risk.pod_name, risk.reason
                        ))
                        .font(k.ty.small)
                        .color(theme.k8s.pending.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        return card_shell(theme).child(
            text("Computing managedFields ownership blame…")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                text(format!("⚠ {path}"))
                    .font(theme.ty_mono_num)
                    .color(theme.k8s.failed.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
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

    for (idx, raw_line) in report.canonical_yaml.lines().enumerate() {
        let line_no = idx + 1;
        let blame = line_map.get(&line_no).copied();
        if let Some(f_mgr) = filter
            && blame.is_none_or(|b| b.manager != f_mgr)
        {
            continue;
        }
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
                    .child(
                        text(if is_conflict {
                            format!("⚠ {mgr_name}")
                        } else {
                            mgr_name.to_owned()
                        })
                        .font(theme.ty_overline)
                        .color(mgr_color)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    ),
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
        assert_eq!(pod_tabs.len(), 5);
        assert!(pod_tabs.contains(&InspectorTab::Files));
        assert!(!pod_tabs.contains(&InspectorTab::Secrets));
        assert!(!pod_tabs.contains(&InspectorTab::Form));

        let sec_tabs = visible_inspector_tabs("Secret");
        assert_eq!(sec_tabs.len(), 5);
        assert!(sec_tabs.contains(&InspectorTab::Secrets));
        assert!(!sec_tabs.contains(&InspectorTab::Files));

        let deploy_tabs = visible_inspector_tabs("Deployment");
        assert_eq!(deploy_tabs.len(), 4);
        assert!(!deploy_tabs.contains(&InspectorTab::Secrets));
        assert!(!deploy_tabs.contains(&InspectorTab::Files));
        assert!(supports_structured_form("Deployment"));
        assert!(!supports_structured_form("Pod"));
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
    }
}

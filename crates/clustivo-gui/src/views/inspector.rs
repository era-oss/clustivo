//! Complete Track E Right Inspector Drawer with Overview/Triage, YAML (`CodeView`/`CodeEditor`),
//! Diff (`DiffView`), Events, Secrets Decode/Mask, Actions, and Minimize-to-Dock-Tab.

use clustivo_i18n::{format_bytes, format_millicores, tr};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::diff::DiffView;
use rune_kit::{Button, ButtonVariant, CodeEditor, CodeView, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{
    ConfirmActionKind, GuiAction, InspectorTab, MinimizedDrawerTab, effective_status_label,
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
        return col()
            .key("inspector-empty")
            .w_full()
            .h_full()
            .fill(k.c.bg_deep)
            .child(empty_state(
                "No Resource Selected",
                "Click any row in a table or press Enter / `d` to inspect its summary, triage card, YAML, diff, and actions.",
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

    // Drawer Header (Back button, Kind/Name, Status badge, Minimize-to-Dock, Close)
    let mut header_controls = row().gap(4.0).center_y().shrink();
    if !gui.inspector.back_stack.is_empty() {
        header_controls = header_controls.child(
            Button::new("Back")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectorNavigateBack);
                })
                .build(k)
                .key("inspector-back-btn"),
        );
    }
    header_controls = header_controls
        .child(
            Button::new(tr(lang, "inspector.minimize_to_dock"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::MinimizeInspectorToDock);
                })
                .build(k)
                .key("inspector-minimize-btn"),
        )
        .child(
            Button::new("×")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseInspector);
                })
                .build(k)
                .key("inspector-close-btn"),
        );

    let mut badge_strip = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(status_pill(&status_label, status_colors, theme))
        .child(chip_pill(&key.kind.api_version(), theme));
    if is_prod {
        badge_strip = badge_strip.child(status_pill(
            tr(lang, "shell.prod_badge"),
            theme.k8s.prod_lock,
            theme,
        ));
    }
    if ro {
        badge_strip = badge_strip.child(status_pill(
            tr(lang, "shell.read_only_badge"),
            theme.k8s.read_only,
            theme,
        ));
    }

    let header = col()
        .key("inspector-header")
        .w_full()
        .min_w(0.0)
        .padding(12.0)
        .gap(6.0)
        .fill(k.c.layer_01)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(format!("{} / {}", key.kind.kind, key.name))
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format!(
                                "{}  •  ns: {}",
                                gui.cluster_display_name(&key.cluster_id),
                                key.namespace.as_deref().unwrap_or("cluster-scoped")
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        ),
                )
                .child(header_controls),
        )
        .child(badge_strip);

    // Inspector Tabs (wrapping full-label pill buttons so zero labels ever truncate)
    let tab_defs: [(InspectorTab, &str); 6] = [
        (InspectorTab::Overview, tr(lang, "inspector.overview")),
        (InspectorTab::Yaml, tr(lang, "inspector.yaml")),
        (InspectorTab::Diff, tr(lang, "inspector.diff")),
        (InspectorTab::Events, tr(lang, "inspector.events")),
        (InspectorTab::Secrets, "Secrets"),
        (InspectorTab::Actions, "Actions"),
    ];
    let mut tab_bar = row()
        .key("inspector-tabs")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(4.0)
        .flex_wrap()
        .center_y()
        .fill(k.c.bg_deep);
    for (tab, label) in tab_defs {
        let active = gui.inspector.tab == tab;
        tab_bar = tab_bar.child(
            Button::new(label)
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
                .key(format!("inspector-tab-{tab:?}")),
        );
    }

    let body = match gui.inspector.tab {
        InspectorTab::Overview => render_overview(ctx, &key),
        InspectorTab::Yaml => render_yaml(ctx, ro),
        InspectorTab::Diff => render_diff(ctx),
        InspectorTab::Events => render_events(ctx, &key),
        InspectorTab::Secrets => render_secrets(ctx, &key),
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
            Button::new("Open as Drawer")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RestoreMinimizedDrawer(restore_id.clone()));
                })
                .build(k)
                .key("minimized-drawer-restore-btn"),
        )
        .child(
            Button::new("Close")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseMinimizedDrawer(close_id.clone()));
                })
                .build(k)
                .key("minimized-drawer-close-btn"),
        );

    let snippet = if tab.yaml.is_empty() {
        "Minimized inspector snapshot (click `Open as Drawer` to expand full inspector).".to_owned()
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

fn render_overview<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let record = gui.find_record(key);

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(10.0);

    // Deterministic Pod Triage Card (if unhealthy)
    if let Some(triage) = &gui.inspector.triage {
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
        content = content.child(triage_card);
    }

    // Derived Worst-Pod Health Breakdown Card (for Workloads)
    if let Some(rec) = record
        && let Some(derived) = &rec.derived_pod_health
    {
        let mut pod_card = card_shell(theme).child(
            text("Derived Child Pod Health")
                .font(theme.ty_section)
                .color(k.c.text_base),
        );
        pod_card = pod_card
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
            let mut pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
            for item in &derived.breakdown {
                let colors = theme.status_colors(&item.state, item.health);
                pills = pills.child(status_pill(
                    &format!("{} ({})", item.state, item.count),
                    colors,
                    theme,
                ));
            }
            pod_card = pod_card.child(pills);
        }
        content = content.child(pod_card);
    }

    // Metadata Card
    let mut meta_card =
        card_shell(theme).child(text("Metadata").font(theme.ty_section).color(k.c.text_base));
    meta_card = meta_card
        .child(kv_row("Name", &key.name, theme))
        .child(kv_row(
            "Namespace",
            key.namespace.as_deref().unwrap_or("cluster-scoped"),
            theme,
        ))
        .child(kv_row("UID", &key.uid.0, theme));

    if let Some(rec) = record {
        meta_card = meta_card
            .child(kv_row(
                "Age",
                &format_record_age(lang, rec.created_at_epoch_ms, ctx.now_ms),
                theme,
            ))
            .child(kv_row(
                "ResourceVersion",
                if rec.resource_version.is_empty() {
                    "—"
                } else {
                    &rec.resource_version
                },
                theme,
            ));
        if let Some(node) = &rec.node_name {
            meta_card = meta_card.child(kv_row("Node", node, theme));
        }
        if let Some(ip) = &rec.pod_ip {
            meta_card = meta_card.child(kv_row("Pod IP", ip, theme));
        }
        if let Some(cpu) = rec.cpu_usage_m {
            meta_card = meta_card.child(kv_row("CPU Usage", &format_millicores(lang, cpu), theme));
        }
        if let Some(mem) = rec.mem_usage_bytes {
            meta_card = meta_card.child(kv_row("Memory Usage", &format_bytes(lang, mem), theme));
        }
        if !rec.labels.is_empty() {
            let mut label_bar = row().w_full().min_w(0.0).gap(5.0).flex_wrap().pt(4.0);
            for (lk, lv) in &rec.labels {
                label_bar = label_bar.child(chip_pill(&format!("{lk}={lv}"), theme));
            }
            meta_card = meta_card.child(label_bar);
        }
    }
    content = content.child(meta_card);

    // Reverse Used-By Links (with Back navigation!)
    if !gui.inspector.used_by.is_empty() {
        let mut used_card = card_shell(theme).child(
            text(tr(lang, "inspector.used_by"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        );
        for target in &gui.inspector.used_by {
            let nav_key = target.clone();
            used_card = used_card.child(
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
        content = content.child(used_card);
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

fn render_yaml<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, read_only: bool) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let editing = gui.inspector.yaml_editing;

    let mut controls = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .flex_wrap()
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
                    .disabled(read_only)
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
                .disabled(read_only)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleYamlEditing(true));
                })
                .build(k)
                .key("inspector-edit-yaml-btn"),
        );
    }

    let mut body = col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(controls)
        .child(h_divider(k.c.border_weak));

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
            .build(k)
    } else {
        let src = if gui.inspector.yaml.is_empty() {
            "# Fetching live manifest…\n"
        } else {
            &gui.inspector.yaml
        };
        CodeView::new(src)
            .language("yaml")
            .line_numbers(true)
            .build(k)
    };

    body.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .padding(8.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(code_pane)
            .scroll_bar(k),
    )
}

fn render_diff<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;

    if gui.inspector.diff_left.is_empty() && gui.inspector.diff_right.is_empty() {
        return empty_state(
            "No Active Manifest Diff",
            "Edit YAML and click Dry-Run Diff, or compare two cluster resources to inspect unified/split changes here.",
            theme,
        );
    }

    let diff_el = DiffView::new(
        |s: &S| &s.gui().widgets.yaml_diff,
        |s: &mut S| &mut s.gui_mut().widgets.yaml_diff,
    )
    .key("inspector-diff-view")
    .build(ctx.host, k);

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .px(10.0)
                .py(6.0)
                .gap(8.0)
                .fill(k.c.layer_01)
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
}

fn render_events<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let Some(cs) = gui.clusters.get(&key.cluster_id) else {
        return empty_state("No Events", "Connect to the cluster to view events.", theme);
    };

    let events: Vec<_> = cs
        .resources_by_kind
        .get("/v1/Event")
        .into_iter()
        .flatten()
        .filter(|e| {
            e.key.namespace == key.namespace
                && (e.key.name.contains(&key.name)
                    || e.extra_columns.values().any(|v| v.contains(&key.name)))
        })
        .collect();

    if events.is_empty() {
        return empty_state(
            "No Recent Object Events",
            "Kubernetes events expire after 1 hour. Switch to `:ev` for all cluster events.",
            theme,
        );
    }

    let mut list = col().w_full().min_w(0.0).padding(10.0).gap(8.0);
    for ev in events {
        let colors = theme.status_colors(&ev.status_phase, ev.health);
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
                    text(
                        ev.extra_columns
                            .get("message")
                            .cloned()
                            .unwrap_or_else(|| ev.key.name.clone()),
                    )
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

fn render_secrets<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if key.kind.kind != "Secret" {
        return empty_state(
            "Not a Secret Resource",
            "Select a Kubernetes Secret (`:sec`) to decode and inspect masked keys safely.",
            theme,
        );
    }

    let toggle_label = if gui.inspector.secrets_revealed {
        tr(lang, "action.hide_secret")
    } else {
        tr(lang, "action.reveal_secret")
    };

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(10.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(
                text("Secret Data (masked by default; shortcut `x`)")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new(toggle_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSecretReveal);
                    })
                    .build(k)
                    .key("inspector-secret-reveal-btn"),
            ),
    );

    if gui.inspector.secrets_revealed {
        if gui.inspector.decoded_secrets.is_empty() {
            content = content.child(
                text("No decoded keys returned (check RBAC permissions).")
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (sk, sv) in &gui.inspector.decoded_secrets {
                content = content.child(card_shell(theme).child(kv_row(sk, sv, theme)));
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

    let k_logs = key.clone();
    let k_prev_logs = key.clone();
    let k_exec = key.clone();
    let k_pf = key.clone();
    let k_scale = key.clone();
    let k_restart = key.clone();
    let k_delete = key.clone();
    let k_force_delete = key.clone();
    let k_finalize = key.clone();
    let replicas = gui.inspector.scale_replicas_draft;

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(12.0);

    if read_only {
        content = content.child(
            row()
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .radius(6.0)
                .fill(theme.k8s.read_only.bg)
                .border(1.0, theme.k8s.read_only.border)
                .child(
                    text(tr(lang, "safety.read_only_blocked"))
                        .font(k.ty.small_medium)
                        .color(theme.k8s.read_only.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    // Read-only operational shortcuts (always permitted)
    let ops_card = card_shell(theme)
        .child(
            text("Inspection & Debugging")
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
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
                    Button::new("Previous Logs")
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
                )
                .child(
                    Button::new(tr(lang, "action.exec"))
                        .variant(ButtonVariant::Outline)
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
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "action.port_forward"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
                        })
                        .build(k),
                ),
        );

    // Workload Scale & Restart (SafetyGuard protected)
    let workload_card = card_shell(theme)
        .child(
            text("Lifecycle Mutations")
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .center_y()
                .child(
                    Button::new("−")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::AdjustScaleDraft(-1));
                        })
                        .build(k),
                )
                .child(
                    text(format!("Replicas: {replicas}"))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base),
                )
                .child(
                    Button::new("+")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::AdjustScaleDraft(1));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "action.scale"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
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
                )
                .child(
                    Button::new(tr(lang, "action.restart"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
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
                ),
        );

    // Destructive actions (require ConfirmModal / typed resource name in Prod)
    let danger_card = card_shell(theme)
        .child(
            text("Destructive Operations (SafetyGuard)")
                .font(theme.ty_section)
                .color(theme.k8s.failed.fg),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .child(
                    Button::new(tr(lang, "action.delete"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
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
                )
                .child(
                    Button::new("Force Delete")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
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
                )
                .child(
                    Button::new(tr(lang, "action.force_finalize"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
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
                ),
        );

    content = content
        .child(ops_card)
        .child(workload_card)
        .child(danger_card);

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

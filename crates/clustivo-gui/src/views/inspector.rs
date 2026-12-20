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
    ExternalLinkKind, ExternalLinkTemplate, LocalDriftStatus, ObjectKey, ResourceCategory,
    ResourceKindRef, ResourceUid, TlsCertStatus, YamlTemplateCategory,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::diff::DiffView;
use rune_kit::{
    Button, ButtonVariant, CodeEditor, CodeView, Collapsible, ControlSize, ScrollBar, TextInput,
};

use crate::host::GuiHost;
use crate::state::{
    ConfirmActionKind, DiffSubMode, GuiAction, InspectorTab, LARGE_YAML_DEBOUNCE_THRESHOLD_BYTES,
    MinimizedDrawerTab, RbacPerm, StructuredResourceForm, effective_status_label,
    expand_external_link_template_with_context, extract_node_taints, extract_pod_containers,
    extract_yaml_cross_refs,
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

    let mut header_controls = row().gap(4.0).center_y().shrink();
    if !gui.inspector.back_stack.is_empty() {
        header_controls = header_controls.child(
            Button::new(tr(lang, "inspector.back"))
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
            Button::new(if gui.inspector_click_outside_close {
                tr(lang, "inspector.pin_drawer")
            } else {
                tr(lang, "inspector.unpin_drawer")
            })
            .variant(if gui.inspector_click_outside_close {
                ButtonVariant::Ghost
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleInspectorPin);
            })
            .build(k)
            .key("inspector-pin-btn"),
        )
        .child(
            Button::new(tr(lang, "inspector.minimize_to_dock"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::MinimizeInspectorToDock);
                })
                .build(k)
                .key("inspector-minimize-btn")
                .label(tr(lang, "a11y.minimize_inspector")),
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
        );

    let mut badge_strip = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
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

    // 9 wrapping Inspector Tabs (including Bidirectional Form <-> YAML)
    let tab_defs: [(InspectorTab, &str); 9] = [
        (InspectorTab::Overview, tr(lang, "inspector.overview")),
        (InspectorTab::Form, tr(lang, "inspector.form")),
        (InspectorTab::Yaml, tr(lang, "inspector.yaml")),
        (InspectorTab::Diff, tr(lang, "inspector.diff")),
        (InspectorTab::Events, tr(lang, "inspector.events")),
        (InspectorTab::EgoMap, tr(lang, "inspector.ego_map")),
        (InspectorTab::Files, tr(lang, "inspector.files")),
        (InspectorTab::Secrets, tr(lang, "inspector.secrets")),
        (InspectorTab::Actions, tr(lang, "inspector.actions")),
    ];
    let mut tab_bar = row()
        .key("inspector-tabs")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(4.0)
        .flex_wrap()
        .shrink()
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

fn copyable_kv_row<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    label: &str,
    value: &str,
    sensitive: bool,
) -> El {
    let k = &ctx.theme.kit;
    let dispatch = ctx.dispatch;
    let copy_label = label.to_owned();
    let copy_val = value.to_owned();
    let a11y_copy = format!("{}: {label}", tr(ctx.lang, "action.copy"));
    row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .child(kv_row(label, value, ctx.theme)),
        )
        .child(
            Button::new("⧉")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            label: copy_label.clone(),
                            text: copy_val.clone(),
                            sensitive,
                        },
                    );
                })
                .build(k)
                .label(a11y_copy),
        )
}

fn render_tls_cert_card<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    key: &clustivo_types::ObjectKey,
) -> Option<El> {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let cs = gui.clusters.get(&key.cluster_id)?;
    let cert = cs
        .tls_certs
        .iter()
        .find(|c| c.key.name == key.name && c.key.namespace == key.namespace)?;

    let (st_label, st_colors) = match cert.status {
        TlsCertStatus::Valid => ("Valid", theme.k8s.running),
        TlsCertStatus::ExpiringSoon => ("Expiring Soon", theme.k8s.pending),
        TlsCertStatus::Expired => ("Expired", theme.k8s.failed),
        TlsCertStatus::ParseError => ("Parse Error", theme.k8s.failed),
    };
    let days_str = cert
        .days_remaining
        .map(|d| format!("{d} days remaining"))
        .unwrap_or_else(|| "Unknown expiry".to_owned());

    let mut card = card_shell(theme)
        .key("inspector-tls-cert-card")
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "inspector.tls_cert"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(status_pill(st_label, st_colors, theme))
                .child(chip_pill(&days_str, theme)),
        )
        .child(kv_row("Subject", &cert.subject, theme))
        .child(kv_row("Issuer", &cert.issuer, theme));

    if !cert.sans.is_empty() {
        let mut san_bar = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
        for san in cert.sans.iter().take(6) {
            san_bar = san_bar.child(chip_pill(san, theme));
        }
        card = card.child(san_bar);
    }
    Some(card)
}

fn render_overview<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, key: &clustivo_types::ObjectKey) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let record = gui.find_record(key);

    let mut content = col().w_full().min_w(0.0).padding(12.0).gap(10.0);

    // Deterministic Pod Triage Card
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

    // TLS Cert Expiry Card (`F-05.4`)
    if let Some(tls_card) = render_tls_cert_card(ctx, key) {
        content = content.child(collapsible_inspector_card(
            ctx,
            "tls_cert",
            tr(lang, "inspector.tls_cert"),
            tls_card,
        ));
    } else if key.kind.kind == "Secret" {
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
                        text(tr(lang, "inspector.tls_expiry"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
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
        );
    }

    // Derived Worst-Pod Health Breakdown Card (for Workloads)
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
        content = content.child(collapsible_inspector_card(
            ctx,
            "derived_pods",
            tr(lang, "inspector.derived_pod_health"),
            pod_body,
        ));
    }

    // Metadata Card w/ click-to-copy fields & chips (`F-06.1`)
    let mut meta_body = col().w_full().min_w(0.0).gap(4.0);
    meta_body = meta_body
        .child(copyable_kv_row(ctx, "Name", &key.name, false))
        .child(copyable_kv_row(
            ctx,
            "Namespace",
            key.namespace.as_deref().unwrap_or("cluster-scoped"),
            false,
        ))
        .child(copyable_kv_row(ctx, "UID", &key.uid.0, false));

    if let Some(rec) = record {
        meta_body = meta_body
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
            meta_body = meta_body.child(copyable_kv_row(ctx, "Node", node, false));
        }
        if let Some(ip) = &rec.pod_ip {
            meta_body = meta_body.child(copyable_kv_row(ctx, tr(lang, "col.ip"), ip, false));
        }
        if let Some(cpu) = rec.cpu_usage_m {
            meta_body = meta_body.child(kv_row("CPU Usage", &format_millicores(lang, cpu), theme));
        }
        if let Some(mem) = rec.mem_usage_bytes {
            meta_body = meta_body.child(kv_row("Memory Usage", &format_bytes(lang, mem), theme));
        }
        if !rec.labels.is_empty() {
            let mut label_bar = row()
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .flex_wrap()
                .shrink()
                .pt(4.0);
            for (lk, lv) in &rec.labels {
                let kv = format!("{lk}={lv}");
                let kv_copy = kv.clone();
                label_bar = label_bar.child(
                    Button::new(kv)
                        .variant(ButtonVariant::Ghost)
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
            meta_body = meta_body.child(label_bar);
        }
    }
    content = content.child(collapsible_inspector_card(
        ctx,
        "metadata",
        tr(lang, "inspector.metadata"),
        meta_body,
    ));

    // External Tracing & Log Platform Deep Links (`F-07.4`)
    let primary_container = extract_pod_containers(record, gui.inspector.raw_json.as_ref())
        .into_iter()
        .next();
    let links: Vec<ExternalLinkTemplate> = if !gui.config.external_links.is_empty() {
        gui.config.external_links.clone()
    } else {
        vec![
            ExternalLinkTemplate {
                id: "default-grafana".to_owned(),
                name: "Grafana Logs".to_owned(),
                kind: ExternalLinkKind::Grafana,
                url_template: "https://grafana.local/explore?namespace={namespace}&pod={pod}&from={from}&to={to}".to_owned(),
            },
            ExternalLinkTemplate {
                id: "default-jaeger".to_owned(),
                name: "Jaeger Traces".to_owned(),
                kind: ExternalLinkKind::Jaeger,
                url_template: "https://jaeger.local/search?service={workload}".to_owned(),
            },
        ]
    };
    let mut links_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for tpl in links {
        let expanded = expand_external_link_template_with_context(
            &tpl,
            key,
            primary_container.as_deref(),
            None,
            None,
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
    content = content.child(collapsible_inspector_card(
        ctx,
        "external_links",
        tr(lang, "settings.external_links"),
        links_row,
    ));

    // Reverse Used-By Links (with Back navigation!)
    let used_body = if gui.inspector.used_by.is_empty() {
        text(tr(lang, "inspector.no_used_by"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0)
    } else {
        let mut list = col().w_full().min_w(0.0).gap(4.0);
        for target in &gui.inspector.used_by {
            let nav_key = target.clone();
            list = list.child(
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
        list
    };
    content = content.child(collapsible_inspector_card(
        ctx,
        "used_by",
        tr(lang, "inspector.used_by"),
        used_body,
    ));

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

/// Remembered `Collapsible` section card inside the Right Inspector Drawer (`F-06.1`).
fn collapsible_inspector_card<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    card_id: &str,
    title: &str,
    body: El,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let open = !ctx.gui.collapsed_inspector_cards.contains(card_id);
    let cid = card_id.to_owned();
    card_shell(theme)
        .key(format!("inspector-card-{card_id}"))
        .child(
            Collapsible::new(title, open)
                .control_size(ControlSize::Small)
                .arrow_always()
                .arrow_end()
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleInspectorCard(cid.clone()));
                })
                .child(col().w_full().min_w(0.0).pt(6.0).child(body))
                .build(k),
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
                            .child(chip_pill(&format!("class: {ingress_class}"), theme))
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

    col()
        .key("inspector-form-tab")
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

    let mut body = col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(controls)
        .child(h_divider(k.c.border_weak));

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
    // stack vertically when the Inspector drawer is narrower than 520px so the YAML editor stays usable.
    if gui.inspector.openapi_open {
        let stack_vertically = ctx.inspector_width < 520.0;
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
            if !q.is_empty()
                && !field.name.to_ascii_lowercase().contains(&q)
                && !field.description.to_ascii_lowercase().contains(&q)
            {
                continue;
            }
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
            content = content.child(
                card_shell(theme).child(hdr).child(
                    text(field.description.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
            );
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
        col()
            .w(230.0)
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

    let mut top_section = col()
        .w_full()
        .min_w(0.0)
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
            let is_center = node.key.uid == key.uid || node.key.name == key.name;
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
            tr(ctx.lang, "inspector.no_events"),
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

    let read_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::ReadSecrets, false);
    let write_gate = gui.action_gate_reason(Some(&key.cluster_id), RbacPerm::MutateWorkloads, true);
    let can_edit = !read_only && read_gate.is_none() && write_gate.is_none();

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

        for (idx, row_item) in gui.inspector.secret_rows.iter().enumerate() {
            edit_card = edit_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .opacity(if row_item.deleted { 0.45 } else { 1.0 })
                    .child(
                        text(row_item.key.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent)
                            .w(110.0)
                            .truncate(),
                    )
                    .child(
                        text(if row_item.deleted {
                            "[marked for deletion]".to_owned()
                        } else {
                            row_item.value.clone()
                        })
                        .font(theme.ty_mono_code)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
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
            );
        }

        edit_card = edit_card.child(
            row().w_full().child(spacer()).child(
                Button::new("Save Secret (PatchSecretData)")
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SaveSecretEdits);
                    })
                    .build(k)
                    .key("inspector-secret-save-btn"),
            ),
        );
        content = content.child(edit_card);
    } else if gui.inspector.secrets_revealed {
        if gui.inspector.decoded_secrets.is_empty() {
            content = content.child(
                text("No decoded keys returned (check RBAC permissions).")
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (sk, sv) in &gui.inspector.decoded_secrets {
                content =
                    content.child(card_shell(theme).child(copyable_kv_row(ctx, sk, sv, true)));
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

    // Read-only operational & debugging shortcuts scoped by resource kind & RBAC (`GUI-10`, `GUI-22`)
    let kind_str = key.kind.kind.as_str();
    let supports_logs = matches!(
        kind_str,
        "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob"
    );
    let supports_exec = kind_str == "Pod";
    let supports_pf = matches!(kind_str, "Pod" | "Service" | "Deployment" | "StatefulSet");

    if supports_logs || supports_exec || supports_pf {
        let mut ops_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        if supports_logs {
            ops_row = ops_row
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
                );
        }
        if supports_exec {
            ops_row = ops_row
                .child(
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
                )
                .child(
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
                )
                .child(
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
                );
        }
        if supports_pf {
            ops_row = ops_row.child(
                Button::new(tr(lang, "action.port_forward"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(pf_gate.is_some())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StartPortForwardForKey(k_pf.clone()));
                    })
                    .build(k),
            );
        }
        let ops_card = card_shell(theme)
            .child(
                text("Inspection & Debugging")
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(ops_row);
        content = content.child(ops_card);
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
                for risk in rep.risks.iter().take(5) {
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

    // PVC Safe Resize Dialog (`F-05.2`)
    if key.kind.kind == "PersistentVolumeClaim" {
        let current_cap = gui
            .find_record(key)
            .and_then(|r| {
                r.extra_columns
                    .get("capacity")
                    .or_else(|| r.extra_columns.get("storage"))
                    .cloned()
            })
            .unwrap_or_else(|| "—".to_owned());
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
                    text(tr(lang, "pvc.resize"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(kv_row(
                    tr(lang, "pvc.current_capacity"),
                    &current_cap,
                    theme,
                ))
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
                                .disabled(write_disabled)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SubmitPvcResize);
                                })
                                .build(k),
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

    // IngressClass Set Default (`F-05.1`)
    if key.kind.kind == "IngressClass" {
        content = content.child(
            card_shell(theme).child(
                Button::new(tr(lang, "action.set_default_ingress_class"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(write_disabled)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestMutation(ConfirmActionKind::SetDefaultIngressClass {
                                key: k_ing_def.clone(),
                            }),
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
    let supports_evict = kind_str == "Pod";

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
                .shrink()
                .child(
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
                )
                .child(
                    Button::new("Force Delete")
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
                )
                .child(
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
                ),
        );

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

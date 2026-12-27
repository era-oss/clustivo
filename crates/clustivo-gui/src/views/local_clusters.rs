//! Local Kubernetes Clusters Lifecycle & Cluster API (`CAPI`) Inventory (`F-23.5`, `:local-clusters`).
//!
//! Shows provider cards (`k3d`, `kind`, `minikube`, `vcluster`) with Create / Start / Stop /
//! Reset / Delete / Import Kubeconfig actions guarded by typed-name confirmation on destructive
//! operations, plus the read-only Cluster API (`CAPI`) inventory table.

use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key};
use clustivo_types::{
    CapiClusterSummary, DevPodWorkspaceSummary, HealthLevel, LocalClusterActionKind,
    LocalClusterActionSpec, LocalClusterProvider, LocalClusterProviderStatus,
    shell_quote_if_needed,
};
use rune::{El, Icon, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::status::{
    SafetyPillKind, StatusGlyph, classify_status_glyph, safety_pill, status_pill,
};
use crate::components::workbench::{
    empty_state_with_action, persistent_error_banner, workbench_header,
};
use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static ICON_LOCAL_CLUSTER: Icon = Icon {
    name: "clustivo-local-cluster",
    view: 16.0,
    body: r#"<rect x="2.2" y="3" width="11.6" height="4" rx="1.2" stroke="currentColor" stroke-width="1.35" fill="none"/><rect x="2.2" y="9" width="11.6" height="4" rx="1.2" stroke="currentColor" stroke-width="1.35" fill="none"/><circle cx="4.8" cy="5" r="0.8" fill="currentColor"/><circle cx="4.8" cy="11" r="0.8" fill="currentColor"/>"#,
};

fn provider_name(provider: LocalClusterProvider) -> &'static str {
    match provider {
        LocalClusterProvider::K3d => "k3d",
        LocalClusterProvider::Kind => "kind",
        LocalClusterProvider::Minikube => "minikube",
        LocalClusterProvider::VCluster => "vcluster",
        LocalClusterProvider::DevPod => "devpod",
    }
}

fn health_colors(health: HealthLevel, theme: &ClustivoTheme) -> StateColors {
    match health {
        HealthLevel::Healthy => theme.k8s.running,
        HealthLevel::Warning | HealthLevel::Pending => theme.k8s.pending,
        HealthLevel::Error => theme.k8s.failed,
        HealthLevel::Unknown => theme.k8s.neutral,
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ProbeLocalClusterProviders);
            dispatch(s, tx, GuiAction::InspectClusterApi);
        })
        .build(k)
        .key("local-clusters-refresh-btn");

    let mut root = col()
        .key("view-local-clusters")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "local_clusters.title"),
            tr(lang, "local_clusters.nav"),
            Some(&ICON_LOCAL_CLUSTER),
            Some(refresh_btn),
            theme,
        ));

    // Shared cluster name + destructive typed confirm bar
    let target_name = {
        let n = gui.widgets.local_cluster_name_edit.text.trim();
        if n.is_empty() {
            "dev-local".to_owned()
        } else {
            n.to_owned()
        }
    };
    let typed_confirm = gui.widgets.confirm_input_edit.text.trim().to_owned();
    let delete_confirmed = !typed_confirm.is_empty() && typed_confirm == target_name;

    let wizard_card = card_shell(theme)
        .key("local-clusters-wizard-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(180.0)
                        .gap(4.0)
                        .child(
                            text(tr(lang, "local_clusters.name_label"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full()
                                .min_w(0.0),
                        )
                        .child(
                            TextInput::new(&gui.widgets.local_cluster_name_edit)
                                .placeholder("dev-local")
                                .label(tr(lang, "local_clusters.name_label"))
                                .on_edit(|s: &mut S| {
                                    &mut s.gui_mut().widgets.local_cluster_name_edit
                                })
                                .build(k)
                                .key("local-cluster-name-input")
                                .w_full(),
                        ),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(180.0)
                        .gap(4.0)
                        .child(
                            text(tr(lang, "local_clusters.confirm_delete"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full()
                                .min_w(0.0),
                        )
                        .child(
                            TextInput::new(&gui.widgets.confirm_input_edit)
                                .placeholder(&target_name)
                                .label(tr(lang, "local_clusters.confirm_delete"))
                                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.confirm_input_edit)
                                .build(k)
                                .key("local-cluster-confirm-input")
                                .w_full(),
                        ),
                ),
        );
    root = root.child(wizard_card);

    if let Some(res) = &gui.last_local_cluster_result {
        if res.exit_code != 0 {
            root = root.child(persistent_error_banner(
                "local-clusters-last-result",
                &tr_fmt(
                    lang,
                    "local_clusters.error_title",
                    &[("provider", provider_name(res.provider))],
                ),
                &res.summary,
                Some(tr(lang, "shell.refresh")),
                tr(lang, "action.close"),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ProbeLocalClusterProviders);
                    dispatch(s, tx, GuiAction::InspectClusterApi);
                }),
                move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().last_local_cluster_result = None;
                    s.gui_mut().bump_revision();
                },
            ));
        } else {
            root = root.child(
                card_shell(theme).key("local-clusters-last-result").child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            "OK",
                            StatusGlyph::CircleFilled,
                            theme.k8s.running,
                            theme,
                        ))
                        .child(chip_pill(provider_name(res.provider), theme))
                        .child(
                            text(res.summary.clone())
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

    let mut body = col().w_full().min_w(0.0).gap(12.0);

    // Local Providers Section
    let mut providers_card = card_shell(theme)
        .key("local-clusters-providers-card")
        .gap(8.0)
        .child(
            text(tr(lang, "local_clusters.providers"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    if gui.local_cluster_providers.is_empty() {
        providers_card = providers_card.child(empty_state_with_action(
            Some(&ICON_LOCAL_CLUSTER),
            tr(lang, "local_clusters.providers"),
            tr(lang, "local_clusters.empty_providers"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ProbeLocalClusterProviders);
                dispatch(s, tx, GuiAction::InspectClusterApi);
            }),
        ));
    } else {
        for (idx, p) in gui.local_cluster_providers.iter().enumerate() {
            providers_card = providers_card.child(render_provider_card(
                p,
                idx,
                &target_name,
                delete_confirmed,
                &typed_confirm,
                ctx,
            ));
        }
    }
    body = body.child(providers_card);

    // P1-4: DevPod Workspaces Bridge Card
    body = body.child(render_devpod_workspaces_card(
        gui.local_cluster_providers
            .iter()
            .find(|p| p.provider == LocalClusterProvider::DevPod),
        &target_name,
        delete_confirmed,
        &typed_confirm,
        ctx,
    ));

    // Cluster API (CAPI) Inventory Section
    let mut capi_card = card_shell(theme)
        .key("local-clusters-capi-card")
        .gap(8.0)
        .child(
            text(tr(lang, "capi.section_title"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    let capi_report = gui
        .active_cluster_state()
        .and_then(|cs| cs.capi_inventory.as_ref());

    match capi_report {
        Some(rep) if !rep.clusters.is_empty() => {
            for (idx, cluster) in rep.clusters.iter().enumerate() {
                capi_card = capi_card.child(render_capi_cluster_row(cluster, idx, ctx));
            }
        }
        Some(_) => {
            capi_card = capi_card.child(
                text(tr(lang, "local_clusters.capi_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        None => {
            capi_card = capi_card.child(
                text(tr(lang, "local_clusters.capi_not_scanned"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
    }
    body = body.child(capi_card);

    // vCluster Host <-> Virtual Lineage Section (`F-22.3`)
    let mut lineage_card = card_shell(theme)
        .key("local-clusters-vcluster-lineage-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "vcluster.lineage_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "local_clusters.scan_lineage"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::InspectVClusterLineage);
                        })
                        .build(k)
                        .key("vcluster-scan-lineage-btn"),
                ),
        );

    let lineage_report = gui
        .active_cluster_state()
        .and_then(|cs| cs.vcluster_lineage.as_ref());

    match lineage_report {
        Some(rep) if !rep.entries.is_empty() => {
            for (idx, entry) in rep.entries.iter().enumerate() {
                let mut r = row()
                    .key(format!("vcluster-lineage-row-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_weak)
                    .child(status_pill(
                        &entry.status,
                        classify_status_glyph(&entry.status, entry.health),
                        health_colors(entry.health, theme),
                        theme,
                    ))
                    .child(
                        text(format!("{}/{}", entry.host_namespace, entry.vcluster_name))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "local_clusters.synced_pods",
                            &[("count", &entry.synced_pod_count.to_string())],
                        ),
                        theme,
                    ));
                if let Some(ctx_name) = &entry.virtual_context_name {
                    r = r.child(chip_pill(
                        &tr_fmt(lang, "local_clusters.virtual_ctx", &[("ctx", ctx_name)]),
                        theme,
                    ));
                }
                if let Some(wk) = &entry.host_workload_key {
                    r = r.child(chip_pill(
                        &tr_fmt(lang, "local_clusters.host_chip", &[("name", &wk.name)]),
                        theme,
                    ));
                }
                lineage_card = lineage_card.child(r);
            }
        }
        Some(_) => {
            lineage_card = lineage_card.child(
                text(tr(lang, "local_clusters.vcluster_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        None => {
            lineage_card = lineage_card.child(
                text(tr(lang, "local_clusters.vcluster_not_scanned"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
    }
    body = body.child(lineage_card);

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

fn render_provider_card<S: GuiHost>(
    p: &LocalClusterProviderStatus,
    idx: usize,
    target_name: &str,
    delete_confirmed: bool,
    typed_confirm: &str,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let provider = p.provider;
    let name_base = target_name.to_owned();
    let confirm_opt = delete_confirmed.then(|| typed_confirm.to_owned());
    let is_vcluster = provider == LocalClusterProvider::VCluster;
    let is_devpod = provider == LocalClusterProvider::DevPod;
    let host_is_ro = ctx.gui.is_read_only(ctx.gui.active_cluster.as_ref());
    // DR-02 & BUG-P5-16: Bind VCluster actions to the active host cluster, block mutations when
    // no active cluster is selected or the active host cluster is Read-Only, and honor SafetyGuard
    // Production typed-confirmation parity on Create / Start / Stop / Reset / Delete!
    let vcluster_host_cluster_id = is_vcluster
        .then(|| ctx.gui.active_cluster.clone())
        .flatten();
    let vcluster_host_is_ro = is_vcluster && host_is_ro;
    let vcluster_host_is_prod = is_vcluster
        && vcluster_host_cluster_id.is_some()
        && ctx.gui.is_production(ctx.gui.active_cluster.as_ref());
    let vcluster_host_label = vcluster_host_cluster_id
        .as_ref()
        .map(|cid| ctx.gui.cluster_display_name(cid))
        .unwrap_or_default();
    let vcluster_blocked =
        is_vcluster && (vcluster_host_cluster_id.is_none() || vcluster_host_is_ro);
    let devpod_blocked = is_devpod && host_is_ro;
    let vcluster_prod_needs_confirm = vcluster_host_is_prod && !delete_confirmed;
    let mutate_disabled = !p.available || vcluster_blocked || devpod_blocked;
    let vcluster_lifecycle_disabled = mutate_disabled || vcluster_prod_needs_confirm;
    let lifecycle_confirm = if vcluster_host_is_prod {
        confirm_opt.clone()
    } else {
        None
    };

    let mk_action = |kind: LocalClusterActionKind, conf: Option<String>| LocalClusterActionSpec {
        provider,
        action: kind,
        cluster_name: name_base.clone(),
        workers: 1,
        k8s_image_or_version: None,
        host_cluster_id: vcluster_host_cluster_id.clone(),
        host_namespace: is_vcluster
            .then(|| ctx.gui.selected_single_namespace())
            .flatten(),
        confirmation_name: conf,
    };

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            if p.available {
                tr(lang, "local_clusters.installed")
            } else {
                tr(lang, "local_clusters.missing")
            },
            if p.available {
                StatusGlyph::CircleFilled
            } else {
                StatusGlyph::CircleDashed
            },
            if p.available {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(
            text(provider_name(provider))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );

    if is_vcluster && !vcluster_host_label.is_empty() {
        header = header.child(chip_pill(
            &tr_fmt(
                lang,
                "local_clusters.host_label",
                &[("host", &vcluster_host_label)],
            ),
            theme,
        ));
    }
    if vcluster_host_is_prod {
        header = header.child(safety_pill(
            SafetyPillKind::ProdLocked,
            tr(lang, "shell.prod_badge"),
            theme,
        ));
    }
    if vcluster_host_is_ro {
        header = header.child(safety_pill(
            SafetyPillKind::ClusterReadOnly,
            tr(lang, "shell.read_only_badge"),
            theme,
        ));
    }
    if let Some(ver) = &p.version {
        header = header.child(chip_pill(ver, theme));
    }
    if !p.existing_clusters.is_empty() {
        let joined = p.existing_clusters.join(", ");
        header = header.child(chip_pill(
            &tr_fmt(lang, "local_clusters.clusters_chip", &[("list", &joined)]),
            theme,
        ));
    }

    let create_spec = mk_action(LocalClusterActionKind::Create, lifecycle_confirm.clone());
    let start_spec = mk_action(LocalClusterActionKind::Start, lifecycle_confirm.clone());
    let stop_spec = mk_action(LocalClusterActionKind::Stop, lifecycle_confirm.clone());
    let sleep_spec = mk_action(LocalClusterActionKind::Sleep, lifecycle_confirm.clone());
    let wakeup_spec = mk_action(LocalClusterActionKind::WakeUp, lifecycle_confirm.clone());
    let reset_spec = mk_action(LocalClusterActionKind::Reset, confirm_opt.clone());
    let delete_spec = mk_action(LocalClusterActionKind::Delete, confirm_opt);
    let import_spec = mk_action(LocalClusterActionKind::ImportKubeconfig, None);

    let mut actions_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(tr(lang, "local_clusters.create"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(vcluster_lifecycle_disabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunLocalClusterAction(create_spec.clone()));
                })
                .build(k)
                .key(format!("local-provider-{idx}-create-btn")),
        )
        .child(
            Button::new(tr(lang, "local_clusters.start"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(vcluster_lifecycle_disabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunLocalClusterAction(start_spec.clone()));
                })
                .build(k)
                .key(format!("local-provider-{idx}-start-btn")),
        )
        .child(
            Button::new(tr(lang, "local_clusters.stop"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(vcluster_lifecycle_disabled)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunLocalClusterAction(stop_spec.clone()));
                })
                .build(k)
                .key(format!("local-provider-{idx}-stop-btn")),
        );
    if is_vcluster {
        actions_row = actions_row
            .child(
                Button::new(tr_key(lang, MsgKey::LocalClustersVclusterSleep))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(vcluster_lifecycle_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunLocalClusterAction(sleep_spec.clone()));
                    })
                    .build(k)
                    .key(format!("local-provider-{idx}-sleep-btn")),
            )
            .child(
                Button::new(tr_key(lang, MsgKey::LocalClustersVclusterWakeup))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(vcluster_lifecycle_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunLocalClusterAction(wakeup_spec.clone()));
                    })
                    .build(k)
                    .key(format!("local-provider-{idx}-wakeup-btn")),
            );
    }
    let actions_row = actions_row
        .child(
            Button::new(tr(lang, "local_clusters.import_kubeconfig"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!p.available || (is_vcluster && vcluster_host_cluster_id.is_none()))
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunLocalClusterAction(import_spec.clone()));
                })
                .build(k)
                .key(format!("local-provider-{idx}-import-btn")),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "local_clusters.reset"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(mutate_disabled || !delete_confirmed)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunLocalClusterAction(reset_spec.clone()));
                })
                .build(k)
                .key(format!("local-provider-{idx}-reset-btn")),
        )
        .child(
            Button::new(tr(lang, "local_clusters.delete"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(mutate_disabled || !delete_confirmed)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunLocalClusterAction(delete_spec.clone()));
                })
                .build(k)
                .key(format!("local-provider-{idx}-delete-btn")),
        );

    let mut card = col()
        .key(format!("local-provider-{idx}"))
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(6.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(
            if vcluster_host_is_prod { 1.5 } else { 1.0 },
            if vcluster_host_is_prod {
                theme.k8s.prod_lock.border
            } else {
                k.c.border_weak
            },
        )
        .child(header)
        .child(actions_row);
    if is_vcluster && !p.sleep_statuses.is_empty() {
        for (sidx, vs) in p.sleep_statuses.iter().enumerate() {
            let row_sleep_spec = LocalClusterActionSpec {
                provider: LocalClusterProvider::VCluster,
                action: if vs.sleeping {
                    LocalClusterActionKind::WakeUp
                } else {
                    LocalClusterActionKind::Sleep
                },
                cluster_name: vs.name.clone(),
                workers: 1,
                k8s_image_or_version: None,
                host_cluster_id: vcluster_host_cluster_id.clone(),
                host_namespace: Some(vs.namespace.clone()),
                confirmation_name: lifecycle_confirm.clone(),
            };
            card = card.child(
                row()
                    .key(format!("vcluster-sleep-row-{sidx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_weak)
                    .child(status_pill(
                        if vs.sleeping {
                            tr_key(lang, MsgKey::LocalClustersVclusterSleeping)
                        } else {
                            vs.status.as_str()
                        },
                        if vs.sleeping {
                            StatusGlyph::CircleDashed
                        } else {
                            StatusGlyph::CircleFilled
                        },
                        if vs.sleeping {
                            theme.k8s.pending
                        } else {
                            theme.k8s.running
                        },
                        theme,
                    ))
                    .child(
                        text(format!("{}/{}", vs.namespace, vs.name))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(tr_key(
                            lang,
                            if vs.sleeping {
                                MsgKey::LocalClustersVclusterWakeup
                            } else {
                                MsgKey::LocalClustersVclusterSleep
                            },
                        ))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(vcluster_lifecycle_disabled)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RunLocalClusterAction(row_sleep_spec.clone()),
                            );
                        })
                        .build(k)
                        .key(format!("vcluster-sleep-toggle-{sidx}")),
                    ),
            );
        }
    }
    if vcluster_blocked {
        card = card.child(
            text(if vcluster_host_is_ro {
                format!(
                    "{} — {}",
                    tr(lang, "safety.read_only_blocked"),
                    tr(lang, "local_clusters.vcluster_host_hint")
                )
            } else {
                tr(lang, "local_clusters.vcluster_host_hint").to_owned()
            })
            .font(k.ty.small)
            .color(theme.k8s.failed.fg)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    } else if vcluster_host_is_prod {
        let prod_msg = if delete_confirmed {
            tr_fmt(
                lang,
                "local_clusters.vcluster_prod_confirmed",
                &[("host", &vcluster_host_label), ("target", target_name)],
            )
        } else {
            tr_fmt(
                lang,
                "local_clusters.vcluster_prod_guardrail",
                &[("host", &vcluster_host_label), ("target", target_name)],
            )
        };
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(if delete_confirmed {
                    theme.k8s.running.bg
                } else {
                    theme.k8s.prod_lock.bg
                })
                .border(
                    1.0,
                    if delete_confirmed {
                        theme.k8s.running.border
                    } else {
                        theme.k8s.prod_lock.border
                    },
                )
                .child(
                    text(prod_msg)
                        .font(k.ty.small)
                        .color(if delete_confirmed {
                            theme.k8s.running.fg
                        } else {
                            theme.k8s.prod_lock.fg
                        })
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }
    card
}

fn render_devpod_workspaces_card<S: GuiHost>(
    devpod_status: Option<&LocalClusterProviderStatus>,
    _target_name: &str,
    delete_confirmed: bool,
    typed_confirm: &str,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let ro_blocked = ctx.gui.is_read_only(ctx.gui.active_cluster.as_ref());
    let is_prod = ctx.gui.is_production(ctx.gui.active_cluster.as_ref());
    let available = devpod_status.is_some_and(|p| p.available);

    let mut card = card_shell(theme)
        .key("local-clusters-devpod-card")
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
                    text(tr_key(lang, MsgKey::LocalClustersDevpodSection))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(status_pill(
                    if available {
                        tr(lang, "local_clusters.installed")
                    } else {
                        tr(lang, "local_clusters.missing")
                    },
                    if available {
                        StatusGlyph::CircleFilled
                    } else {
                        StatusGlyph::CircleDashed
                    },
                    if available {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                )),
        );

    if ro_blocked {
        card = card.child(safety_pill(
            SafetyPillKind::ClusterReadOnly,
            tr(lang, "shell.read_only_badge"),
            theme,
        ));
    }

    if !available {
        return card.child(
            text(tr_key(lang, MsgKey::LocalClustersDevpodNotFound))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    let workspaces: &[DevPodWorkspaceSummary] = devpod_status
        .map(|p| p.devpod_workspaces.as_slice())
        .unwrap_or(&[]);
    if workspaces.is_empty() {
        return card.child(
            text(tr_key(lang, MsgKey::LocalClustersDevpodEmpty))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    for (idx, ws) in workspaces.iter().enumerate() {
        let needs_confirm = is_prod && (!delete_confirmed || typed_confirm != ws.id);
        let action_disabled = ro_blocked || needs_confirm;
        let conf = (is_prod && typed_confirm == ws.id).then(|| typed_confirm.to_owned());
        let up_spec = LocalClusterActionSpec {
            provider: LocalClusterProvider::DevPod,
            action: LocalClusterActionKind::Start,
            cluster_name: ws.id.clone(),
            workers: 1,
            k8s_image_or_version: None,
            host_cluster_id: ctx.gui.active_cluster.clone(),
            host_namespace: None,
            confirmation_name: conf.clone(),
        };
        let stop_spec = LocalClusterActionSpec {
            provider: LocalClusterProvider::DevPod,
            action: LocalClusterActionKind::Stop,
            cluster_name: ws.id.clone(),
            workers: 1,
            k8s_image_or_version: None,
            host_cluster_id: ctx.gui.active_cluster.clone(),
            host_namespace: None,
            confirmation_name: conf,
        };
        let ssh_id = ws.id.clone();
        let copy_cmd = format!("devpod ssh {}", shell_quote_if_needed(&ws.id));
        let is_running = ws.status.eq_ignore_ascii_case("running");

        let mut ws_row = row()
            .key(format!("devpod-workspace-row-{idx}"))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .radius(6.0)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(status_pill(
                &ws.status,
                if is_running {
                    StatusGlyph::CircleFilled
                } else {
                    StatusGlyph::CircleDashed
                },
                if is_running {
                    theme.k8s.running
                } else {
                    theme.k8s.neutral
                },
                theme,
            ))
            .child(
                text(ws.id.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        if !ws.provider.is_empty() {
            ws_row = ws_row.child(chip_pill(&ws.provider, theme));
        }
        if !ws.ide.is_empty() {
            ws_row = ws_row.child(chip_pill(&ws.ide, theme));
        }
        ws_row = ws_row
            .child(spacer())
            .child(
                Button::new(tr_key(lang, MsgKey::LocalClustersDevpodUp))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(action_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunLocalClusterAction(up_spec.clone()));
                    })
                    .build(k)
                    .key(format!("devpod-up-{idx}")),
            )
            .child(
                Button::new(tr_key(lang, MsgKey::LocalClustersDevpodStop))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(action_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunLocalClusterAction(stop_spec.clone()));
                    })
                    .build(k)
                    .key(format!("devpod-stop-{idx}")),
            )
            .child(
                Button::new(tr_key(lang, MsgKey::LocalClustersDevpodSsh))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(action_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenDevPodSshPty {
                                name: ssh_id.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key(format!("devpod-ssh-{idx}")),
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
                                label: tr_key(lang, MsgKey::LocalClustersDevpodSshCopied)
                                    .to_owned(),
                                text: copy_cmd.clone(),
                                sensitive: false,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("devpod-ssh-copy-{idx}")),
            );
        card = card.child(ws_row);
    }

    card
}

fn render_capi_cluster_row<S: GuiHost>(
    cluster: &CapiClusterSummary,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            &format!("{}: {}", tr(lang, "capi.phase"), cluster.phase),
            classify_status_glyph(&cluster.phase, cluster.health),
            health_colors(cluster.health, theme),
            theme,
        ))
        .child(
            text(cluster.key.name.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr(lang, "capi.control_plane"),
                if cluster.control_plane_ready {
                    tr(lang, "col.ready")
                } else {
                    tr(lang, "alerts.pending")
                }
            ),
            theme,
        ))
        .child(chip_pill(
            &format!(
                "{}: {}/{}",
                tr(lang, "capi.machines"),
                cluster.ready_machines,
                cluster.desired_machines
            ),
            theme,
        ));
    if let Some(ver) = &cluster.k8s_version {
        header = header.child(chip_pill(ver, theme));
    }

    let mut card = col()
        .key(format!("capi-cluster-{idx}"))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(header);

    if !cluster.machines.is_empty() {
        card = card.child(h_divider(k.c.border_weak));
        for m in &cluster.machines {
            card = card.child(
                text(format!(
                    "{} • {} • {}",
                    m.key.name,
                    m.phase,
                    m.node_name
                        .as_deref()
                        .unwrap_or(tr(lang, "local_clusters.capi_unassigned"))
                ))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        }
    }

    card
}

//! Local Kubernetes Clusters Lifecycle & Cluster API (`CAPI`) Inventory (`F-23.5`, `:local-clusters`).
//!
//! Shows provider cards (`k3d`, `kind`, `minikube`, `vcluster`) with Create / Start / Stop /
//! Reset / Delete / Import Kubeconfig actions guarded by typed-name confirmation on destructive
//! operations, plus the read-only Cluster API (`CAPI`) inventory table.

use clustivo_i18n::tr;
use clustivo_types::{
    CapiClusterSummary, HealthLevel, Language, LocalClusterActionKind, LocalClusterActionSpec,
    LocalClusterProvider, LocalClusterProviderStatus,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

fn provider_name(provider: LocalClusterProvider) -> &'static str {
    match provider {
        LocalClusterProvider::K3d => "k3d",
        LocalClusterProvider::Kind => "kind",
        LocalClusterProvider::Minikube => "minikube",
        LocalClusterProvider::VCluster => "vcluster",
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .child(view_header(
            tr(lang, "local_clusters.title"),
            tr(lang, "local_clusters.nav"),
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
                    TextInput::new(&gui.widgets.local_cluster_name_edit)
                        .placeholder("dev-local")
                        .label(tr(lang, "local_clusters.name_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.local_cluster_name_edit)
                        .build(k)
                        .key("local-cluster-name-input")
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.confirm_input_edit)
                        .placeholder(&target_name)
                        .label(tr(lang, "local_clusters.confirm_delete"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.confirm_input_edit)
                        .build(k)
                        .key("local-cluster-confirm-input")
                        .grow(1.0)
                        .min_w(180.0),
                ),
        );
    root = root.child(wizard_card);

    if let Some(res) = &gui.last_local_cluster_result {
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
                        if res.exit_code == 0 { "OK" } else { "Error" },
                        if res.exit_code == 0 {
                            theme.k8s.running
                        } else {
                            theme.k8s.failed
                        },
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
        providers_card = providers_card.child(empty_state(
            tr(lang, "local_clusters.providers"),
            "Click Refresh to probe k3d, kind, minikube, and vcluster binaries.",
            theme,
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
                text(
                    "No Cluster API (CAPI) workload clusters detected on this management cluster.",
                )
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        }
        None => {
            capi_card = capi_card.child(
                text("Cluster API inventory not scanned yet. Click Refresh.")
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
                    Button::new("Scan Lineage")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                        &format!("{} synced pods", entry.synced_pod_count),
                        theme,
                    ));
                if let Some(ctx_name) = &entry.virtual_context_name {
                    r = r.child(chip_pill(&format!("virtual ctx: {ctx_name}"), theme));
                }
                if let Some(wk) = &entry.host_workload_key {
                    r = r.child(chip_pill(&format!("host: {}", wk.name), theme));
                }
                lineage_card = lineage_card.child(r);
            }
        }
        Some(_) => {
            lineage_card = lineage_card.child(
                text("No vCluster StatefulSets/Pods detected on the active host cluster.")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        None => {
            lineage_card = lineage_card.child(
                text("Click Scan Lineage to correlate host vCluster workloads with virtual cluster contexts.")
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
    // DR-02 & BUG-P5-16: Bind VCluster actions to the active host cluster, block mutations when
    // no active cluster is selected or the active host cluster is Read-Only, and honor SafetyGuard
    // Production typed-confirmation parity on Create / Start / Stop / Reset / Delete!
    let vcluster_host_cluster_id = is_vcluster
        .then(|| ctx.gui.active_cluster.clone())
        .flatten();
    let vcluster_host_is_ro = is_vcluster && ctx.gui.is_read_only(ctx.gui.active_cluster.as_ref());
    let vcluster_host_is_prod = is_vcluster
        && vcluster_host_cluster_id.is_some()
        && ctx.gui.is_production(ctx.gui.active_cluster.as_ref());
    let vcluster_host_label = vcluster_host_cluster_id
        .as_ref()
        .map(|cid| ctx.gui.cluster_display_name(cid))
        .unwrap_or_default();
    let vcluster_blocked =
        is_vcluster && (vcluster_host_cluster_id.is_none() || vcluster_host_is_ro);
    let vcluster_prod_needs_confirm = vcluster_host_is_prod && !delete_confirmed;
    let mutate_disabled = !p.available || vcluster_blocked;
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
            if p.available { "Installed" } else { "Missing" },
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
        header = header.child(chip_pill(&format!("Host: {vcluster_host_label}"), theme));
    }
    if vcluster_host_is_prod {
        header = header.child(status_pill(
            tr(lang, "shell.prod_badge"),
            theme.k8s.prod_lock,
            theme,
        ));
    }
    if vcluster_host_is_ro {
        header = header.child(status_pill(
            tr(lang, "shell.read_only_badge"),
            theme.k8s.failed,
            theme,
        ));
    }
    if let Some(ver) = &p.version {
        header = header.child(chip_pill(ver, theme));
    }
    if !p.existing_clusters.is_empty() {
        header = header.child(chip_pill(
            &format!("clusters: {}", p.existing_clusters.join(", ")),
            theme,
        ));
    }

    let create_spec = mk_action(LocalClusterActionKind::Create, lifecycle_confirm.clone());
    let start_spec = mk_action(LocalClusterActionKind::Start, lifecycle_confirm.clone());
    let stop_spec = mk_action(LocalClusterActionKind::Stop, lifecycle_confirm);
    let reset_spec = mk_action(LocalClusterActionKind::Reset, confirm_opt.clone());
    let delete_spec = mk_action(LocalClusterActionKind::Delete, confirm_opt);
    let import_spec = mk_action(LocalClusterActionKind::ImportKubeconfig, None);

    let actions_row = row()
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunLocalClusterAction(stop_spec.clone()));
                })
                .build(k)
                .key(format!("local-provider-{idx}-stop-btn")),
        )
        .child(
            Button::new(tr(lang, "local_clusters.import_kubeconfig"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!p.available || (is_vcluster && vcluster_host_cluster_id.is_none()))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
            if lang == Language::Vi {
                format!(
                    "Đã xác nhận SafetyGuard cho cụm Sản xuất `{vcluster_host_label}` (tên vcluster: `{target_name}`)."
                )
            } else {
                format!(
                    "SafetyGuard confirmed for Production host `{vcluster_host_label}` (vcluster: `{target_name}`)."
                )
            }
        } else if lang == Language::Vi {
            format!(
                "Cảnh báo Sản xuất: cụm chủ `{vcluster_host_label}` là Production. Nhập chính xác `{target_name}` vào ô xác nhận phía trên để mở khóa Tạo/Chạy/Dừng/Đặt Lại/Xóa vcluster."
            )
        } else {
            format!(
                "Production Host Guardrail: `{vcluster_host_label}` is a Production cluster. Type `{target_name}` in the confirmation input above to unlock vcluster Create/Start/Stop/Reset/Delete."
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
                    "Ready"
                } else {
                    "Pending"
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
                    m.node_name.as_deref().unwrap_or("unassigned")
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

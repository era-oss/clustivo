//! Cluster Catalog view (`F-01.2`, `F-01.13`, `F-01.14`):
//! Nested folders, `Exec plugin` / `TLS not verified` / `Read-Only` / Local Dev Cluster
//! (`k3d`, `kind`, `minikube`, `OrbStack`, `Colima`, `Docker Desktop`, `vCluster`) badges,
//! hotbar pinning, and cross-namespace / multi-cluster Application Projects management.

use std::collections::BTreeSet;

use clustivo_i18n::tr;
use clustivo_types::{ClusterConnectionState, ClusterEnvironment, HealthLevel};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, strip_distro_version};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Collect distinct folder names from cluster overrides
    let mut folders = BTreeSet::new();
    for cid in &gui.cluster_order {
        if let Some(ov) = gui.config.cluster_overrides.get(cid)
            && let Some(folder) = &ov.folder
            && !folder.trim().is_empty()
        {
            folders.insert(folder.trim().to_owned());
        }
    }

    let connected_count = gui
        .cluster_order
        .iter()
        .filter(|cid| {
            gui.clusters.get(*cid).is_some_and(|cs| {
                matches!(cs.entry.connection_state, ClusterConnectionState::Connected)
            })
        })
        .count();

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(status_pill(tr(lang, "shell.all_clusters"), k.c.info, theme))
        .child(
            Button::new(tr(lang, "nav.fleet"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Fleet));
                })
                .build(k)
                .key("catalog-open-fleet-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveView);
                })
                .build(k),
        );

    let header = view_header(
        tr(lang, "nav.catalog"),
        &format!(
            "{}  •  {connected_count}/{} connected  •  {} local  •  {} projects",
            tr(lang, "shell.all_clusters"),
            gui.cluster_order.len(),
            gui.local_dev_clusters.len(),
            gui.app_projects.len()
        ),
        Some(trailing),
        theme,
    );

    // Search + Folder Filter Strip
    let search_input = TextInput::new(&gui.widgets.catalog_search_edit)
        .placeholder(tr(lang, "catalog.search_placeholder"))
        .label("Search clusters")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.catalog_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.catalog_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetCatalogSearch(val));
        })
        .build(k)
        .key("catalog-search-input")
        .w(240.0)
        .min_w(160.0);

    let mut folder_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(search_input)
        .child(
            Button::new(tr(lang, "catalog.folders"))
                .variant(if gui.catalog_folder_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCatalogFolderFilter(None));
                })
                .build(k),
        );

    for folder in &folders {
        let active = gui.catalog_folder_filter.as_deref() == Some(folder.as_str());
        let f_clone = folder.clone();
        folder_bar = folder_bar.child(
            Button::new(format!("📁 {folder}"))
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
                        GuiAction::SetCatalogFolderFilter(Some(f_clone.clone())),
                    );
                })
                .build(k),
        );
    }

    let query = gui.catalog_search.trim().to_ascii_lowercase();
    let mut cluster_cards = col().w_full().min_w(0.0).gap(10.0);
    let mut matched = 0usize;

    for cid in &gui.cluster_order {
        let Some(cs) = gui.clusters.get(cid) else {
            continue;
        };
        let entry = &cs.entry;
        let display_name = gui.cluster_display_name(cid);
        let folder = gui
            .config
            .cluster_overrides
            .get(cid)
            .and_then(|o| o.folder.clone())
            .unwrap_or_else(|| "Default".to_owned());

        if let Some(ref filter_folder) = gui.catalog_folder_filter
            && &folder != filter_folder
        {
            continue;
        }
        if !query.is_empty()
            && !display_name.to_ascii_lowercase().contains(&query)
            && !entry.context_name.to_ascii_lowercase().contains(&query)
            && !folder.to_ascii_lowercase().contains(&query)
            && !entry.server_url.to_ascii_lowercase().contains(&query)
        {
            continue;
        }
        matched += 1;

        let is_active = gui.active_cluster.as_ref() == Some(cid);
        let is_pinned = gui.config.hotbar_cluster_ids.contains(cid);
        let is_ro = gui.is_read_only(Some(cid));
        let env = gui.cluster_environment(cid);
        let local_dev = gui.local_dev_badge(cid);

        let (conn_label, conn_health) = match &entry.connection_state {
            ClusterConnectionState::Connected => {
                (tr(lang, "cluster.connected"), HealthLevel::Healthy)
            }
            ClusterConnectionState::Connecting => {
                (tr(lang, "cluster.connecting"), HealthLevel::Pending)
            }
            ClusterConnectionState::SignInNeeded(_) => {
                (tr(lang, "cluster.sign_in_needed"), HealthLevel::Error)
            }
            ClusterConnectionState::Error(_) => ("Error", HealthLevel::Error),
            ClusterConnectionState::Disconnected => {
                (tr(lang, "cluster.disconnected"), HealthLevel::Unknown)
            }
        };

        let mut badges = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(
                conn_label,
                theme.status_colors(conn_label, conn_health),
                theme,
            ))
            .child(chip_pill(&format!("📁 {folder}"), theme));

        match env {
            ClusterEnvironment::Production => {
                badges = badges.child(status_pill(
                    tr(lang, "shell.prod_badge"),
                    theme.k8s.prod_lock,
                    theme,
                ));
            }
            ClusterEnvironment::Staging => {
                badges = badges.child(status_pill("STAGING", theme.k8s.pending, theme));
            }
            ClusterEnvironment::Development => {
                badges = badges.child(chip_pill("DEV", theme));
            }
        }

        if is_ro {
            badges = badges.child(status_pill(
                tr(lang, "shell.read_only_badge"),
                theme.k8s.read_only,
                theme,
            ));
        }

        if let Some(auth) = &entry.auth_provider
            && !auth.trim().is_empty()
        {
            let trimmed = auth.trim();
            let is_exec = trimmed.to_ascii_lowercase().contains("exec");
            if is_exec {
                badges = badges.child(status_pill(trimmed, theme.k8s.pending, theme));
            } else {
                badges = badges.child(chip_pill(trimmed, theme));
            }
        }

        if entry.insecure_skip_tls_verify {
            badges = badges.child(status_pill(
                tr(lang, "catalog.tls_insecure_badge"),
                theme.k8s.pending,
                theme,
            ));
        }

        if let Some(dev_info) = local_dev {
            badges = badges.child(status_pill(
                &format!(
                    "⚡ {} · {}",
                    tr(lang, "catalog.local_dev_badge"),
                    dev_info.badge_label
                ),
                theme.k8s.running,
                theme,
            ));
        }

        if let Some(ver) = &entry.server_version {
            badges = badges.child(chip_pill(&strip_distro_version(ver), theme));
        }

        let cid_open = cid.clone();
        let cid_conn = cid.clone();
        let cid_pin = cid.clone();
        let cid_ro = cid.clone();
        let is_connected = matches!(entry.connection_state, ClusterConnectionState::Connected);
        let needs_signin = matches!(
            entry.connection_state,
            ClusterConnectionState::SignInNeeded(_)
        );

        let mut actions = row()
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .min_w(0.0)
            .center_y()
            .child(
                Button::new(if is_active {
                    tr(lang, "catalog.open_active")
                } else {
                    tr(lang, "catalog.open")
                })
                .variant(if is_active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .help(tr(lang, "nav.cluster_overview"))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    // Global -> Cluster Scope transition: enters Cluster Overview (`ActiveView::Pulse`)
                    // or that cluster's remembered view via `SelectCluster`.
                    dispatch(s, tx, GuiAction::SelectCluster(cid_open.clone()));
                })
                .build(k),
            );

        if needs_signin {
            let cid_reauth = cid.clone();
            actions = actions.child(
                Button::new(tr(lang, "cluster.reauth"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ReauthCluster(cid_reauth.clone()));
                    })
                    .build(k),
            );
        } else {
            actions = actions.child(
                Button::new(if is_connected {
                    tr(lang, "cluster.disconnect")
                } else {
                    tr(lang, "cluster.connect")
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if is_connected {
                        dispatch(s, tx, GuiAction::DisconnectCluster(cid_conn.clone()));
                    } else {
                        dispatch(s, tx, GuiAction::ConnectCluster(cid_conn.clone()));
                    }
                })
                .build(k),
            );
        }

        actions = actions
            .child(
                Button::new(if is_pinned {
                    tr(lang, "catalog.unpin")
                } else {
                    tr(lang, "catalog.pin")
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePinHotbar(cid_pin.clone()));
                })
                .build(k),
            )
            .child(
                Button::new(if is_ro {
                    tr(lang, "catalog.unlock_rw")
                } else {
                    tr(lang, "catalog.lock_ro")
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleClusterReadOnly(cid_ro.clone()));
                })
                .build(k),
            );

        let card = card_shell(theme)
            .key(format!("catalog-cluster-card-{}", cid.0))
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
                            .gap(2.0)
                            .child(
                                text(display_name)
                                    .font(theme.ty_section)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .w_full()
                                    .min_w(0.0),
                            )
                            .child(
                                text(format!("{}  •  {}", entry.context_name, entry.server_url))
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .w_full()
                                    .min_w(0.0),
                            ),
                    )
                    .child(actions),
            )
            .child(badges);

        cluster_cards = cluster_cards.child(card);
    }

    if matched == 0 {
        cluster_cards = cluster_cards.child(empty_state(
            "No Matching Clusters",
            "Clear the search filter or add a kubeconfig path in Settings.",
            theme,
        ));
    }

    // Application Projects Section (F-01.13 — cross-namespace / multi-cluster logical grouping, zero CRDs)
    let proj_name_input = TextInput::new(&gui.widgets.project_name_edit)
        .placeholder("Project name (e.g. Payments Platform)")
        .label("New Project Name")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.project_name_edit)
        .build(k)
        .w(210.0)
        .min_w(140.0);
    let proj_desc_input = TextInput::new(&gui.widgets.project_desc_edit)
        .placeholder("Description (optional)")
        .label("Project Description")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.project_desc_edit)
        .build(k)
        .grow(1.0)
        .min_w(140.0);

    let mut projects_card = card_shell(theme)
        .key("catalog-app-projects-card")
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "projects.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(chip_pill(tr(lang, "nav.projects"), theme))
                .child(chip_pill("Zero CRDs • Local SQLite", theme))
                .child(spacer()),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(proj_name_input)
                .child(proj_desc_input)
                .child(
                    Button::new(tr(lang, "projects.new"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CreateAppProject);
                        })
                        .build(k)
                        .key("catalog-create-project-btn"),
                ),
        );

    if gui.app_projects.is_empty() {
        projects_card = projects_card.child(
            text("No Application Projects yet. Create one to group namespaces across clusters without installing CRDs.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for proj in &gui.app_projects {
            let del_id = proj.id.clone();
            let scope_summary = if proj.selectors.is_empty() {
                "No cluster selectors".to_owned()
            } else {
                proj.selectors
                    .iter()
                    .map(|sel| {
                        let ns = if sel.namespaces.is_empty() {
                            "*".to_owned()
                        } else {
                            sel.namespaces.join(",")
                        };
                        format!("{}:[{ns}]", sel.cluster_id.0)
                    })
                    .collect::<Vec<_>>()
                    .join("  •  ")
            };
            projects_card = projects_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(8.0)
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
                            .child(
                                text(proj.name.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .w_full()
                                    .min_w(0.0),
                            )
                            .child(
                                text(if proj.description.is_empty() {
                                    scope_summary
                                } else {
                                    format!("{}  •  {scope_summary}", proj.description)
                                })
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                            ),
                    )
                    .child(
                        Button::new("Remove")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DeleteAppProject(del_id.clone()));
                            })
                            .build(k),
                    ),
            );
        }
    }

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(folder_bar)
        .child(cluster_cards)
        .child(projects_card);

    col()
        .key("catalog-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k)
}

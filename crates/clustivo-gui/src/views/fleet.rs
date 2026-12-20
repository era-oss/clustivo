//! Multi-Cluster Fleet Overview Health Cards Dashboard (`F-01.11`):
//! Displays live health summary cards across every configured cluster with K8s version,
//! Control Plane status, Node/Pod readiness, Popeye Sanitizer score ring, and active warnings.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{ClusterConnectionState, HealthLevel};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, strip_distro_version};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, score_ring, status_pill,
    view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let total_clusters = gui.cluster_order.len();
    let mut healthy_clusters = 0usize;
    let mut total_nodes = 0usize;
    let mut total_pods = 0usize;
    let mut total_warnings = 0usize;
    let mut fed_controllers = std::collections::BTreeSet::new();
    let mut fed_members_ready = 0usize;
    let mut fed_members_total = 0usize;
    let mut fed_bindings_total = 0usize;

    for cid in &gui.cluster_order {
        if let Some(cs) = gui.clusters.get(cid) {
            let connected = matches!(cs.entry.connection_state, ClusterConnectionState::Connected);
            let pods = cs
                .resources_by_kind
                .get("/v1/Pod")
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let nodes = cs
                .resources_by_kind
                .get("/v1/Node")
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let events = cs
                .resources_by_kind
                .get("/v1/Event")
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            total_nodes += nodes.len();
            total_pods += pods.len();
            let degraded_pods = pods
                .iter()
                .filter(|p| matches!(p.health, HealthLevel::Error | HealthLevel::Warning))
                .count();
            let not_ready_nodes = nodes
                .iter()
                .filter(|n| n.health != HealthLevel::Healthy)
                .count();
            let warning_events = events
                .iter()
                .filter(|ev| {
                    ev.status_phase.eq_ignore_ascii_case("warning")
                        || matches!(ev.health, HealthLevel::Warning | HealthLevel::Error)
                })
                .count();
            let degraded_cp = cs
                .control_plane
                .as_ref()
                .is_some_and(|cp| !cp.livez_ok || !cp.readyz_ok);
            let cluster_warnings =
                degraded_pods + not_ready_nodes + warning_events + usize::from(degraded_cp);
            total_warnings += cluster_warnings;
            if connected && cluster_warnings == 0 {
                healthy_clusters += 1;
            }
            if let Some(fed) = cs.federation.as_ref() {
                for ctrl in &fed.detected_controllers {
                    fed_controllers.insert(format!("{ctrl:?}"));
                }
                fed_members_total += fed.member_clusters.len();
                fed_members_ready += fed.member_clusters.iter().filter(|m| m.ready).count();
                fed_bindings_total += fed.bindings.len();
            }
        }
    }

    let summary_text = tr_fmt(
        lang,
        "fleet.healthy_clusters",
        &[
            ("healthy", &healthy_clusters.to_string()),
            ("total", &total_clusters.to_string()),
        ],
    );

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(
            Button::new(tr(lang, "nav.catalog"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Catalog));
                })
                .build(k)
                .key("fleet-open-catalog-btn"),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshFleet);
                })
                .build(k)
                .key("fleet-refresh-btn"),
        );

    let header = view_header(tr(lang, "nav.fleet"), &summary_text, Some(trailing), theme);

    // Top KPI summary strip
    let kpi_strip = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .shrink()
        .child(fleet_kpi_tile(
            tr(lang, "shell.hotbar"),
            &format!("{healthy_clusters}/{total_clusters}"),
            tr(lang, "cluster.connected"),
            theme.k8s.running.fg,
            theme,
        ))
        .child(fleet_kpi_tile(
            "Nodes",
            &total_nodes.to_string(),
            "discovered across fleet",
            k.c.text_accent,
            theme,
        ))
        .child(fleet_kpi_tile(
            tr(lang, "nav.pods"),
            &total_pods.to_string(),
            "watched across fleet",
            k.c.text_base,
            theme,
        ))
        .child(fleet_kpi_tile(
            "Active Warnings",
            &total_warnings.to_string(),
            "pods, nodes, events & CP",
            if total_warnings > 0 {
                theme.k8s.failed.fg
            } else {
                theme.k8s.running.fg
            },
            theme,
        ));

    // F-23.9 Multi-Cluster Federation summary strip
    let federation_strip = {
        let ctrl_summary = if fed_controllers.is_empty() {
            "No federation controllers scanned yet".to_owned()
        } else {
            fed_controllers
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(" · ")
        };
        card_shell(theme).key("fleet-federation-strip").child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    tr(lang, "federation.nav"),
                    if fed_members_total > 0 {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                ))
                .child(chip_pill(&ctrl_summary, theme))
                .child(chip_pill(
                    &format!(
                        "{}: {fed_members_ready}/{fed_members_total}",
                        tr(lang, "federation.ready_clusters")
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!("{}: {fed_bindings_total}", tr(lang, "federation.bindings")),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "federation.nav"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Federation));
                            dispatch(s, tx, GuiAction::InspectFederation);
                        })
                        .build(k)
                        .key("fleet-open-federation-btn"),
                ),
        )
    };

    let mut cards_grid = row().w_full().min_w(0.0).gap(12.0).flex_wrap().shrink();

    if gui.cluster_order.is_empty() {
        cards_grid = cards_grid.child(empty_state(
            "No Clusters in Fleet",
            "Discover clusters via kubeconfig or launch in --demo mode to inspect Fleet Overview.",
            theme,
        ));
    } else {
        for cid in &gui.cluster_order {
            let Some(cs) = gui.clusters.get(cid) else {
                continue;
            };
            let name = gui.cluster_display_name(cid);
            let is_prod = gui.is_production(Some(cid));
            let is_ro = gui.is_read_only(Some(cid));
            let local_dev = gui.local_dev_badge(cid);

            let (conn_label, conn_health) = match &cs.entry.connection_state {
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

            let nodes = cs
                .resources_by_kind
                .get("/v1/Node")
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let ready_nodes = nodes
                .iter()
                .filter(|n| n.health == HealthLevel::Healthy)
                .count();
            let pods = cs
                .resources_by_kind
                .get("/v1/Pod")
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let ready_pods = pods
                .iter()
                .filter(|p| p.health == HealthLevel::Healthy)
                .count();
            let warn_pods = pods
                .iter()
                .filter(|p| matches!(p.health, HealthLevel::Error | HealthLevel::Warning))
                .count();
            let not_ready_nodes = nodes
                .iter()
                .filter(|n| n.health != HealthLevel::Healthy)
                .count();
            let warning_events = cs
                .resources_by_kind
                .get("/v1/Event")
                .map(|evs| {
                    evs.iter()
                        .filter(|ev| {
                            ev.status_phase.eq_ignore_ascii_case("warning")
                                || matches!(ev.health, HealthLevel::Warning | HealthLevel::Error)
                        })
                        .count()
                })
                .unwrap_or(0);
            let degraded_cp = cs
                .control_plane
                .as_ref()
                .is_some_and(|cp| !cp.livez_ok || !cp.readyz_ok);
            let cluster_warnings =
                warn_pods + not_ready_nodes + warning_events + usize::from(degraded_cp);

            let (cp_label, cp_health) = match cs.control_plane.as_ref() {
                Some(cp) if cp.livez_ok && cp.readyz_ok => ("CP Healthy", HealthLevel::Healthy),
                Some(cp) if cp.livez_ok || cp.readyz_ok => ("CP Degraded", HealthLevel::Warning),
                Some(_) => ("CP Unhealthy", HealthLevel::Error),
                None => ("CP N/A", HealthLevel::Unknown),
            };

            let popeye_score = cs.sanitizer_report.as_ref().map(|r| r.score);
            let ring_color = match popeye_score {
                Some(s) if s >= 85 => theme.k8s.running.fg,
                Some(s) if s >= 70 => theme.k8s.pending.fg,
                Some(_) => theme.k8s.failed.fg,
                None => theme.k8s.neutral.fg,
            };
            let score_value_label = popeye_score
                .map(|s| format!("{s}%"))
                .unwrap_or_else(|| "—".to_owned());

            let ver_text = cs
                .entry
                .server_version
                .as_deref()
                .map(strip_distro_version)
                .unwrap_or_else(|| "v?.??".to_owned());

            let active_bg = gui.active_break_glass_for(cid);
            let cid_pulse = cid.clone();
            let cid_san = cid.clone();
            let cid_conn = cid.clone();
            let conn_state_copy = cs.entry.connection_state.clone();

            let mut pills = row()
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    conn_label,
                    theme.status_colors(conn_label, conn_health),
                    theme,
                ))
                .child(status_pill(
                    cp_label,
                    theme.status_colors(cp_label, cp_health),
                    theme,
                ))
                .child(chip_pill(&ver_text, theme));

            if is_prod {
                pills = pills.child(status_pill(
                    tr(lang, "shell.prod_badge"),
                    theme.k8s.prod_lock,
                    theme,
                ));
            }
            if is_ro {
                pills = pills.child(status_pill("RO", theme.k8s.read_only, theme));
            }
            if let Some(dev) = local_dev {
                pills = pills.child(chip_pill(&dev.badge_label, theme));
            }

            let pod_ratio = if pods.is_empty() {
                1.0
            } else {
                (ready_pods as f32 / pods.len() as f32).clamp(0.0, 1.0)
            };

            let card = card_shell(theme)
                .key(format!("fleet-cluster-card-{}", cid.0))
                .grow(1.0)
                .min_w(280.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .center_y()
                        .child(
                            col()
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(
                                    text(name)
                                        .font(theme.ty_section)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .w_full()
                                        .min_w(0.0),
                                )
                                .child(
                                    text(cs.entry.context_name.clone())
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_muted)
                                        .truncate()
                                        .w_full()
                                        .min_w(0.0),
                                ),
                        )
                        .child(
                            row()
                                .gap(6.0)
                                .center_y()
                                .shrink_by(0.0)
                                .child(score_ring(
                                    popeye_score.map_or(0.0, |s| s as f32 / 100.0),
                                    30.0,
                                    ring_color,
                                    k.c.text_muted,
                                    tr(lang, "sanitizer.score"),
                                ))
                                .child(
                                    text(score_value_label)
                                        .font(theme.ty_mono_num)
                                        .color(ring_color),
                                ),
                        ),
                )
                .child(pills)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .flex_wrap()
                        .shrink()
                        .child(chip_pill(
                            &format!("Nodes {ready_nodes}/{}", nodes.len()),
                            theme,
                        ))
                        .child(chip_pill(
                            &format!("Pods {ready_pods}/{}", pods.len()),
                            theme,
                        ))
                        .child(chip_pill(&format!("Warnings {cluster_warnings}"), theme)),
                )
                // Pod readiness mini-bar
                .child(
                    row()
                        .w_full()
                        .h(5.0)
                        .radius(3.0)
                        .fill(k.c.layer_03)
                        .child(
                            el().grow(pod_ratio.max(0.01))
                                .h_full()
                                .radius(3.0)
                                .fill(if cluster_warnings > 0 {
                                    theme.k8s.pending.fg
                                } else {
                                    theme.k8s.running.fg
                                })
                                .a11y_hidden(),
                        )
                        .child(el().grow((1.0 - pod_ratio).max(0.0)).h_full().a11y_hidden()),
                )
                .child({
                    let mut action_row = row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            Button::new(tr(lang, "nav.pulse"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SelectCluster(cid_pulse.clone()));
                                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "nav.sanitizer"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SelectCluster(cid_san.clone()));
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SetActiveView(ActiveView::Sanitizer),
                                    );
                                })
                                .build(k),
                        );

                    // F-20.8 Break-Glass Prod Unlock trigger / Re-lock control
                    if let Some(bg) = active_bg {
                        let rem_secs =
                            ((bg.expires_at_epoch_ms - ctx.now_ms).max(0) / 1_000) as u64;
                        let cid_relock = cid.clone();
                        action_row = action_row.child(
                            Button::new(format!(
                                "{} {:02}:{:02}",
                                tr(lang, "break_glass.relock_now"),
                                rem_secs / 60,
                                rem_secs % 60
                            ))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RelockCluster(cid_relock.clone()));
                            })
                            .build(k)
                            .key(format!("fleet-relock-btn-{}", cid.0)),
                        );
                    } else if is_prod && is_ro && !gui.config.global_read_only {
                        let cid_bg = cid.clone();
                        action_row = action_row.child(
                            Button::new(tr(lang, "break_glass.unlock_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::OpenBreakGlassModal(cid_bg.clone()));
                                })
                                .build(k)
                                .key(format!("fleet-break-glass-btn-{}", cid.0)),
                        );
                    }

                    // T4-08: State-aware Connect / Disconnect / Sign in again button
                    let conn_btn = match conn_state_copy {
                        ClusterConnectionState::Connected => {
                            Button::new(tr(lang, "cluster.disconnect"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DisconnectCluster(cid_conn.clone()));
                                })
                                .build(k)
                        }
                        ClusterConnectionState::SignInNeeded(_) => {
                            Button::new(tr(lang, "cluster.reauth"))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ReauthCluster(cid_conn.clone()));
                                })
                                .build(k)
                        }
                        ClusterConnectionState::Connecting => {
                            Button::new(tr(lang, "cluster.connecting"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .disabled(true)
                                .build(k)
                        }
                        ClusterConnectionState::Disconnected | ClusterConnectionState::Error(_) => {
                            Button::new(tr(lang, "cluster.connect"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ConnectCluster(cid_conn.clone()));
                                })
                                .build(k)
                        }
                    };

                    action_row.child(spacer()).child(conn_btn)
                });

            cards_grid = cards_grid.child(card);
        }
    }

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(kpi_strip)
        .child(federation_strip)
        .child(cards_grid);

    col()
        .key("fleet-view")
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

fn fleet_kpi_tile(
    title: &str,
    value: &str,
    subtitle: &str,
    accent: rune::Color,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let k = &theme.kit;
    card_shell(theme)
        .grow(1.0)
        .min_w(165.0)
        .child(
            text(title)
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .w_full()
                .min_w(0.0),
        )
        .child(text(value).font(theme.ty_kpi).color(accent))
        .child(
            text(subtitle)
                .font(k.ty.small)
                .color(k.c.text_faint)
                .truncate()
                .w_full()
                .min_w(0.0),
        )
}

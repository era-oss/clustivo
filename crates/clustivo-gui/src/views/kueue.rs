//! Unified Kueue (`kueue.x-k8s.io`) & JobSet (`jobset.x-k8s.io`) AI/ML GPU Queue View (`P0-5`, `:kueue`).
//!
//! Displays ClusterQueues with resource flavor quota bars, LocalQueues, Workloads with
//! dual-coded admission status pills and prominent `Why Pending / Status` explanations, and
//! JobSets with `replicatedJobs` rollout summaries. Gracefully renders a Not Installed state
//! when neither CRD group is detected.

use clustivo_i18n::{MsgKey, tr, tr_key};
use clustivo_types::{
    HealthLevel, JobSetRow, KueueClusterQueueRow, KueueDashboardReport, KueueLocalQueueRow,
    KueueWorkloadRow, KueueWorkloadState,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar, StateColors};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{
    KpiItem, empty_state_with_action, kpi_strip, persistent_error_banner, workbench_header,
};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_DRA;
use crate::state::{ActiveView, GuiAction, InspectorTab, KueueSubTab};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn is_report_empty(report: &KueueDashboardReport) -> bool {
    !report.kueue_detected
        && !report.jobset_detected
        && report.cluster_queues.is_empty()
        && report.local_queues.is_empty()
        && report.workloads.is_empty()
        && report.jobsets.is_empty()
}

fn workload_state_meta(
    lang: clustivo_types::Language,
    state: KueueWorkloadState,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match state {
        KueueWorkloadState::Pending => (
            tr_key(lang, MsgKey::KueueStatePending),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        KueueWorkloadState::QuotaReserved => (
            tr_key(lang, MsgKey::KueueStateQuotaReserved),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
        ),
        KueueWorkloadState::Admitted => (
            tr_key(lang, MsgKey::KueueStateAdmitted),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        KueueWorkloadState::Evicted => (
            tr_key(lang, MsgKey::KueueStateEvicted),
            StatusGlyph::Square,
            theme.k8s.failed,
        ),
        KueueWorkloadState::Preempted => (
            tr_key(lang, MsgKey::KueueStatePreempted),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        KueueWorkloadState::Finished => (
            tr_key(lang, MsgKey::KueueStateFinished),
            StatusGlyph::CircleFilled,
            theme.k8s.neutral,
        ),
        KueueWorkloadState::Suspended => (
            tr_key(lang, MsgKey::KueueStateSuspended),
            StatusGlyph::CircleDashed,
            theme.k8s.terminating,
        ),
    }
}

fn health_colors_and_glyph(
    health: HealthLevel,
    theme: &ClustivoTheme,
) -> (StatusGlyph, StateColors) {
    match health {
        HealthLevel::Healthy => (StatusGlyph::CircleFilled, theme.k8s.running),
        HealthLevel::Warning | HealthLevel::Pending => (StatusGlyph::Triangle, theme.k8s.pending),
        HealthLevel::Error => (StatusGlyph::Diamond, theme.k8s.failed),
        HealthLevel::Unknown => (StatusGlyph::CircleDashed, theme.k8s.neutral),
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
        .disabled(gui.active_cluster.is_none() || gui.kueue_loading)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectKueueAndJobSet);
        })
        .build(k)
        .key("kueue-refresh-btn");

    let mut root = col()
        .key("view-kueue")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr_key(lang, MsgKey::KueueTitle),
            tr_key(lang, MsgKey::KueueSubtitle),
            Some(&ICON_DRA),
            Some(refresh_btn),
            theme,
        ));

    if let Some(err) = gui.kueue_error.as_deref() {
        root = root.child(persistent_error_banner(
            "kueue-error-banner",
            tr_key(lang, MsgKey::KueueTitle),
            err,
            Some(tr(lang, "shell.refresh")),
            tr_key(lang, MsgKey::InspectorDismiss),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectKueueAndJobSet);
            }),
            move |s: &mut S, _tx: &mut Tx| {
                s.gui_mut().kueue_error = None;
                s.gui_mut().bump_revision();
            },
        ));
    }

    let Some(active_cid) = gui.active_cluster.as_ref() else {
        return root.child(empty_state_with_action(
            Some(&ICON_DRA),
            tr_key(lang, MsgKey::KueueNotInstalledTitle),
            tr_key(lang, MsgKey::KueueNotInstalledDetail),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        ));
    };

    if gui.kueue_loading {
        return root
            .child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr_key(lang, MsgKey::KueueTitle),
            ))
            .child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr_key(lang, MsgKey::KueueTitle),
            ));
    }

    let report_opt = gui.kueue_report_by_cluster.get(active_cid);
    let Some(report) = report_opt.filter(|r| !is_report_empty(r)) else {
        let show_overview_btn = report_opt.is_some();
        return root.child(empty_state_with_action(
            Some(&ICON_DRA),
            tr_key(lang, MsgKey::KueueNotInstalledTitle),
            tr_key(lang, MsgKey::KueueNotInstalledDetail),
            Some(if show_overview_btn {
                tr(lang, "module.open_overview")
            } else {
                tr(lang, "shell.refresh")
            }),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                if show_overview_btn {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Pulse));
                } else {
                    dispatch(s, tx, GuiAction::InspectKueueAndJobSet);
                }
            }),
        ));
    };

    // 4-tile KPI strip (ClusterQueues / LocalQueues / Admitted / Pending).
    let cq_s = report.cluster_queues.len().to_string();
    let lq_s = report.local_queues.len().to_string();
    let admitted_s = report.total_admitted_workloads.to_string();
    let pending_s = report.total_pending_workloads.to_string();

    // Place KPI strip and sub-tab bar inside the scroll container so narrow panes never collapse
    // the scroll viewport to 0 pt height (`qa` #4).
    let scroll_content = col().w_full().min_w(0.0).gap(spacing::LG).child(
        kpi_strip(
            &[
                KpiItem {
                    key: "kueue-kpi-cluster-queues",
                    label: tr_key(lang, MsgKey::KueueClusterQueues),
                    value: &cq_s,
                    value_color: Some(k.c.text_base),
                    active: gui.kueue_sub_tab == KueueSubTab::ClusterQueues,
                },
                KpiItem {
                    key: "kueue-kpi-local-queues",
                    label: tr_key(lang, MsgKey::KueueLocalQueues),
                    value: &lq_s,
                    value_color: Some(k.c.text_base),
                    active: gui.kueue_sub_tab == KueueSubTab::LocalQueues,
                },
                KpiItem {
                    key: "kueue-kpi-admitted",
                    label: tr_key(lang, MsgKey::KueueKpiAdmitted),
                    value: &admitted_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
                KpiItem {
                    key: "kueue-kpi-pending",
                    label: tr_key(lang, MsgKey::KueueKpiPending),
                    value: &pending_s,
                    value_color: Some(if report.total_pending_workloads > 0 {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
            ],
            theme,
        )
        .key("kueue-kpi-strip"),
    );

    // 4 Sub-tabs + secondary summary chips (Evicted/Preempted, JobSets).
    let mut tab_bar = row()
        .key("kueue-subtab-bar")
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y();

    let tabs = [
        (
            KueueSubTab::ClusterQueues,
            format!(
                "{} ({})",
                tr_key(lang, MsgKey::KueueClusterQueues),
                report.cluster_queues.len()
            ),
            "cluster-queues",
        ),
        (
            KueueSubTab::LocalQueues,
            format!(
                "{} ({})",
                tr_key(lang, MsgKey::KueueLocalQueues),
                report.local_queues.len()
            ),
            "local-queues",
        ),
        (
            KueueSubTab::Workloads,
            format!(
                "{} ({})",
                tr_key(lang, MsgKey::KueueWorkloads),
                report.workloads.len()
            ),
            "workloads",
        ),
        (
            KueueSubTab::JobSets,
            format!(
                "{} ({})",
                tr_key(lang, MsgKey::KueueJobSets),
                report.jobsets.len()
            ),
            "jobsets",
        ),
    ];

    for (tab, label, suffix) in tabs {
        let active = gui.kueue_sub_tab == tab;
        tab_bar = tab_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetKueueSubTab(tab));
                })
                .build(k)
                .key(format!("kueue-tab-{suffix}")),
        );
    }

    tab_bar = tab_bar
        .child(spacer())
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr_key(lang, MsgKey::KueueKpiEvicted),
                report.total_evicted_or_preempted
            ),
            theme,
        ))
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr_key(lang, MsgKey::KueueKpiJobSets),
                report.total_jobsets
            ),
            theme,
        ));

    let body = match gui.kueue_sub_tab {
        KueueSubTab::ClusterQueues => render_cluster_queues(&report.cluster_queues, ctx),
        KueueSubTab::LocalQueues => render_local_queues(&report.local_queues, ctx),
        KueueSubTab::Workloads => render_workloads(&report.workloads, ctx),
        KueueSubTab::JobSets => render_jobsets(&report.jobsets, ctx),
    };

    let scroll_content = scroll_content.child(tab_bar).child(body);

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(scroll_content)
            .scroll_bar(k),
    )
}

fn render_cluster_queues<S: GuiHost>(
    queues: &[KueueClusterQueueRow],
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if queues.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr_key(lang, MsgKey::KueueClusterQueues),
            tr_key(lang, MsgKey::KueueNotInstalledDetail),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut list = col()
        .key("kueue-cluster-queues-list")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD);

    for (idx, cq) in queues.iter().enumerate() {
        let (h_glyph, h_colors) = health_colors_and_glyph(cq.health, theme);
        let key_cb = cq.key.clone();
        let mut header = row()
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                Button::new(&cq.name)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: key_cb.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("kueue-cq-btn-{idx}")),
            )
            .child(ds_status_pill(
                if cq.active {
                    tr_key(lang, MsgKey::KueueStateAdmitted)
                } else {
                    tr_key(lang, MsgKey::KueueInactive)
                },
                if cq.active {
                    h_glyph
                } else {
                    StatusGlyph::CircleDashed
                },
                if cq.active {
                    h_colors
                } else {
                    theme.k8s.neutral
                },
                theme,
            ));

        if let Some(cohort) = cq.cohort.as_deref() {
            header = header.child(chip_pill(
                &format!("{}: {cohort}", tr_key(lang, MsgKey::KueueColCohort)),
                theme,
            ));
        }

        header = header
            .child(spacer())
            .child(chip_pill(
                &format!(
                    "{}: {}",
                    tr_key(lang, MsgKey::KueueKpiAdmitted),
                    cq.admitted_workloads
                ),
                theme,
            ))
            .child(chip_pill(
                &format!(
                    "{}: {}",
                    tr_key(lang, MsgKey::KueueKpiPending),
                    cq.pending_workloads
                ),
                theme,
            ));

        let mut card = card_shell(theme)
            .key(format!("kueue-cq-card-{idx}"))
            .gap(spacing::MD)
            .child(header);

        if !cq.quotas.is_empty() {
            card = card.child(h_divider(k.c.border_weak));
            for (q_idx, q) in cq.quotas.iter().enumerate() {
                let ratio = (f32::from(q.utilization_pct) / 100.0).clamp(0.0, 1.0);
                let mut q_meta = row()
                    .key(format!("kueue-cq-{idx}-quota-{q_idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::SM)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(format!("{} ({})", q.resource_name, q.flavor_name))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(chip_pill(
                        &format!("{}: {}", tr_key(lang, MsgKey::KueueColUsed), q.used),
                        theme,
                    ))
                    .child(chip_pill(
                        &format!(
                            "{}: {}",
                            tr_key(lang, MsgKey::KueueColNominal),
                            q.nominal_quota
                        ),
                        theme,
                    ));
                if let Some(borrow) = q.borrowing_limit.as_deref() {
                    q_meta = q_meta.child(chip_pill(
                        &format!("{}: {borrow}", tr_key(lang, MsgKey::KueueColBorrowing)),
                        theme,
                    ));
                }
                let fill_color = if q.utilization_pct >= 90 {
                    theme.k8s.failed.fg
                } else if q.utilization_pct >= 70 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                };
                let bar_a11y = format!(
                    "{} ({}): {}%",
                    q.resource_name, q.flavor_name, q.utilization_pct
                );
                q_meta = q_meta.child(spacer()).child(
                    row()
                        .shrink()
                        .min_w(0.0)
                        .gap(spacing::SM)
                        .center_y()
                        .child(
                            el().w(96.0).shrink_by(0.0).child(
                                Progress::new(Some(ratio))
                                    .height(6.0)
                                    .color(fill_color)
                                    .track_color(k.c.layer_03)
                                    .build(k)
                                    .label(bar_a11y),
                            ),
                        )
                        .child(
                            text(format!("{}%", q.utilization_pct))
                                .font(theme.ty_mono_num)
                                .color(if q.utilization_pct >= 90 {
                                    theme.k8s.failed.fg
                                } else if q.utilization_pct >= 70 {
                                    theme.k8s.pending.fg
                                } else {
                                    k.c.text_base
                                })
                                .shrink_by(0.0),
                        ),
                );
                card = card.child(q_meta);
            }
        }

        list = list.child(card);
    }

    list
}

fn render_local_queues<S: GuiHost>(
    queues: &[KueueLocalQueueRow],
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if queues.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr_key(lang, MsgKey::KueueLocalQueues),
            tr_key(lang, MsgKey::KueueNotInstalledDetail),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut list = col()
        .key("kueue-local-queues-list")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD);

    for (idx, lq) in queues.iter().enumerate() {
        let (h_glyph, h_colors) = health_colors_and_glyph(lq.health, theme);
        let key_cb = lq.key.clone();
        list = list.child(
            card_shell(theme)
                .key(format!("kueue-lq-card-{idx}"))
                .gap(spacing::SM)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(spacing::SM)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            Button::new(format!("{}/{}", lq.namespace, lq.name))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::OpenInspector {
                                            key: key_cb.clone(),
                                            tab: InspectorTab::Overview,
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("kueue-lq-btn-{idx}")),
                        )
                        .child(ds_status_pill(&lq.cluster_queue, h_glyph, h_colors, theme))
                        .child(spacer())
                        .child(chip_pill(
                            &format!(
                                "{}: {}",
                                tr_key(lang, MsgKey::KueueKpiAdmitted),
                                lq.admitted_workloads
                            ),
                            theme,
                        ))
                        .child(chip_pill(
                            &format!(
                                "{}: {}",
                                tr_key(lang, MsgKey::KueueKpiPending),
                                lq.pending_workloads
                            ),
                            theme,
                        )),
                ),
        );
    }

    list
}

fn render_workloads<S: GuiHost>(workloads: &[KueueWorkloadRow], ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if workloads.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr_key(lang, MsgKey::KueueWorkloads),
            tr_key(lang, MsgKey::KueueNotInstalledDetail),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut list = col()
        .key("kueue-workloads-list")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD);

    for (idx, wl) in workloads.iter().enumerate() {
        let (st_lbl, st_glyph, st_colors) = workload_state_meta(lang, wl.state, theme);
        let key_cb = wl.key.clone();

        let mut top = row()
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                Button::new(format!("{}/{}", wl.namespace, wl.name))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: key_cb.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("kueue-wl-btn-{idx}")),
            )
            .child(ds_status_pill(st_lbl, st_glyph, st_colors, theme))
            .child(chip_pill(
                &format!("{}: {}", tr_key(lang, MsgKey::KueueColQueue), wl.queue_name),
                theme,
            ))
            .child(chip_pill(
                &format!(
                    "{}: {}",
                    tr_key(lang, MsgKey::KueueColGpus),
                    wl.requested_gpus
                ),
                theme,
            ))
            .child(chip_pill(
                &format!(
                    "{}: {}",
                    tr_key(lang, MsgKey::KueueColPriority),
                    wl.priority
                ),
                theme,
            ));

        if let Some(cq) = wl.cluster_queue.as_deref() {
            top = top.child(chip_pill(cq, theme));
        }

        let mut card = card_shell(theme)
            .key(format!("kueue-wl-card-{idx}"))
            .gap(spacing::SM)
            .child(top);

        if !wl.requested_summary.trim().is_empty() {
            let mut req_row = row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::SM)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(&wl.requested_summary)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(140.0),
                );
            if let (Some(ok), Some(on)) = (wl.owner_kind.as_deref(), wl.owner_name.as_deref()) {
                req_row = req_row.child(chip_pill(&format!("{ok}/{on}"), theme));
            }
            card = card.child(req_row);
        }

        // Prominent "Why Pending / Status" explanation panel.
        if !wl.admission_explanation.trim().is_empty() {
            let exp_colors = match wl.state {
                KueueWorkloadState::Pending => theme.k8s.pending,
                KueueWorkloadState::Evicted | KueueWorkloadState::Preempted => theme.k8s.failed,
                KueueWorkloadState::Admitted => theme.k8s.running,
                _ => theme.k8s.neutral,
            };
            card = card.child(
                col()
                    .key(format!("kueue-wl-why-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .px(spacing::MD)
                    .py(spacing::SM)
                    .gap(spacing::XS)
                    .radius(radius::MD)
                    .fill(exp_colors.bg)
                    .border(1.0, exp_colors.border)
                    .child(
                        text(tr_key(lang, MsgKey::KueueWhyPending))
                            .font(theme.ty_overline)
                            .color(exp_colors.fg)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(&wl.admission_explanation)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }

        list = list.child(card);
    }

    list
}

fn render_jobsets<S: GuiHost>(jobsets: &[JobSetRow], ctx: &ViewRenderCtx<'_, S>) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if jobsets.is_empty() {
        return empty_state_with_action(
            Some(&ICON_DRA),
            tr_key(lang, MsgKey::KueueJobSets),
            tr_key(lang, MsgKey::KueueNotInstalledDetail),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        );
    }

    let mut list = col()
        .key("kueue-jobsets-list")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD);

    for (idx, js) in jobsets.iter().enumerate() {
        let (h_glyph, h_colors) = health_colors_and_glyph(js.health, theme);
        let key_cb = js.key.clone();
        let mut header = row()
            .w_full()
            .min_w(0.0)
            .gap(spacing::SM)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                Button::new(format!("{}/{}", js.namespace, js.name))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: key_cb.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("kueue-jobset-btn-{idx}")),
            )
            .child(ds_status_pill(&js.status, h_glyph, h_colors, theme));

        if js.suspended {
            header = header.child(ds_status_pill(
                tr_key(lang, MsgKey::KueueStateSuspended),
                StatusGlyph::CircleDashed,
                theme.k8s.terminating,
                theme,
            ));
        }
        if let Some(q) = js.kueue_queue_name.as_deref() {
            header = header.child(chip_pill(
                &format!("{}: {q}", tr_key(lang, MsgKey::KueueColQueue)),
                theme,
            ));
        }

        let mut card = card_shell(theme)
            .key(format!("kueue-jobset-card-{idx}"))
            .gap(spacing::SM)
            .child(header);

        if !js.replicated_jobs.is_empty() {
            let mut rj_col = col()
                .w_full()
                .min_w(0.0)
                .gap(spacing::XS)
                .child(h_divider(k.c.border_weak))
                .child(
                    text(tr_key(lang, MsgKey::KueueColReplicatedJobs))
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );
            let mut rj_wrap = row()
                .w_full()
                .min_w(0.0)
                .gap(spacing::SM)
                .flex_wrap()
                .shrink();
            for (rj_idx, rj) in js.replicated_jobs.iter().enumerate() {
                let ratio = if rj.replicas > 0 {
                    (rj.ready.max(rj.succeeded) as f32 / rj.replicas as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                rj_wrap = rj_wrap.child(
                    col()
                        .key(format!("kueue-jobset-{idx}-rj-{rj_idx}"))
                        .min_w(160.0)
                        .grow(1.0)
                        .px(spacing::MD)
                        .py(spacing::SM)
                        .gap(spacing::XS)
                        .radius(radius::MD)
                        .fill(k.c.layer_02)
                        .border(
                            1.0,
                            if rj.failed > 0 {
                                theme.k8s.failed.border
                            } else {
                                k.c.border_weak
                            },
                        )
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(spacing::SM)
                                .center_y()
                                .child(
                                    text(&rj.name)
                                        .font(k.ty.small_medium)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .shrink()
                                        .min_w(0.0),
                                )
                                .child(spacer())
                                .child(
                                    text(format!("{}/{}", rj.ready, rj.replicas))
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_base)
                                        .shrink_by(0.0),
                                ),
                        )
                        .child(
                            Progress::new(Some(ratio))
                                .height(6.0)
                                .color(if rj.failed > 0 {
                                    theme.k8s.failed.fg
                                } else if rj.ready >= rj.replicas && rj.replicas > 0 {
                                    theme.k8s.running.fg
                                } else {
                                    k.c.text_accent
                                })
                                .track_color(k.c.layer_03)
                                .build(k)
                                .label(format!("{}: {}/{}", rj.name, rj.ready, rj.replicas)),
                        )
                        .child(
                            text(format!(
                                "active {} · ok {} · fail {}",
                                rj.active, rj.succeeded, rj.failed
                            ))
                            .font(theme.ty_mono_num)
                            .color(if rj.failed > 0 {
                                theme.k8s.failed.fg
                            } else {
                                k.c.text_muted
                            })
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        ),
                );
            }
            rj_col = rj_col.child(rj_wrap);
            card = card.child(rj_col);
        }

        list = list.child(card);
    }

    list
}

//! Lens-Style Cluster Overview & Control Plane Health view (`ActiveView::Pulse`).
//!
//! Renders:
//! - Control Plane & Nodes health strip (`BUG-P2-05`: RBAC `NotVisible` neutral pill)
//! - 3 side-by-side Resource Allocation cards (`CPU`, `Memory`, `Pods`) with 5-metric
//!   (`Usage / Requests / Limits / Allocatable / Capacity`) breakdowns and clean
//!   metrics-less fallback when `metrics-server` / Prometheus has not reported live usage yet
//! - Interactive Cluster Events feed card (`Warnings & Errors` default ON vs `All Events`)
//!   with accurately windowed Event Burst Histogram (`BUG-P2-17`) and clickable involved objects
//! - CPU/Memory Time-Series trend, Workload Health & Sanitizer score, Active Alerts,
//!   Correlated Incidents, and Degraded Workloads Triage

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

type PulseEventsCacheKey = (String, u64, usize, u64, bool, i64, usize);
type PulseEventsCacheVal = (PulseEventBurst, Vec<OverviewEventRow>);

thread_local! {
    static PULSE_EVENTS_CACHE: RefCell<Option<(PulseEventsCacheKey, PulseEventsCacheVal)>> =
        const { RefCell::new(None) };
}

fn cached_pulse_events_and_burst(
    cs: &ClusterRuntimeState,
    ns_scope: &NamespaceScope,
    warnings_only: bool,
    now_ms: i64,
    limit: usize,
) -> (PulseEventBurst, Vec<OverviewEventRow>) {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match ns_scope {
        NamespaceScope::All => 0u8.hash(&mut h),
        NamespaceScope::Named(ns) => {
            1u8.hash(&mut h);
            ns.hash(&mut h);
        }
        NamespaceScope::Multiple(list) => {
            2u8.hash(&mut h);
            list.hash(&mut h);
        }
    }
    if let Some(last) = cs.timeline_entries.last() {
        last.id.hash(&mut h);
        last.timestamp_epoch_ms.hash(&mut h);
    }
    let key: PulseEventsCacheKey = (
        cs.entry.cluster_id.0.clone(),
        cs.resources_revision,
        cs.timeline_entries.len(),
        h.finish(),
        warnings_only,
        now_ms.div_euclid(15_000),
        limit,
    );
    PULSE_EVENTS_CACHE.with(|slot| {
        if let Some((cached_key, cached_val)) = slot.borrow().as_ref()
            && *cached_key == key
        {
            return cached_val.clone();
        }
        let burst = compute_pulse_event_burst(cs, ns_scope, warnings_only, now_ms);
        let rows = collect_overview_events(cs, ns_scope, warnings_only, limit);
        let out = (burst, rows);
        *slot.borrow_mut() = Some((key, out.clone()));
        out
    })
}

use clustivo_i18n::{
    MsgKey, format_age, format_bytes, format_millicores, tr, tr_fmt, tr_key, tr_key_fmt,
};
use clustivo_types::{
    ClusterConnectionState, ControlPlaneComponentStatus, ControlPlaneProbeState, HealthLevel,
    MetricUnit, MetricsSourceKind, NamespaceScope, ObjectKey, RcaPlaybookKind, RcaPlaybookRequest,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
};
use rune::{
    Color, El, LineCap, Path, ScrollSpec, Shape, Tx, canvas_with, col, el, row, spacer, text,
};
use rune_kit::{
    BarChart, Button, ButtonVariant, CodeView, ControlSize, LineChart, ScrollBar, StateColors,
};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{
    StatusGlyph, classify_status_glyph, rbac_not_visible_badge, status_pill as ds_status_pill,
};
use crate::components::workbench::{KpiItem, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_PULSE;
use crate::state::{
    ActiveView, ClusterRuntimeState, GuiAction, InspectorTab, effective_status_label,
};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, format_record_age, h_divider, score_ring,
};

fn status_pill(label: &str, colors: StateColors, theme: &ClustivoTheme) -> El {
    ds_status_pill(
        label,
        classify_status_glyph(label, HealthLevel::Unknown),
        colors,
        theme,
    )
}

fn pulse_pill(label: &str, glyph: StatusGlyph, colors: StateColors, theme: &ClustivoTheme) -> El {
    ds_status_pill(label, glyph, colors, theme)
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let Some(cs) = gui.active_cluster_state() else {
        return empty_state(
            tr(lang, "nav.cluster_overview"),
            tr(lang, "overview.empty_select_cluster"),
            theme,
        );
    };

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshActiveView);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr(lang, "nav.cluster_overview"),
            &format!(
                "{}  •  {}  •  {}",
                gui.cluster_display_name(&cs.entry.cluster_id),
                cs.entry.server_version.as_deref().unwrap_or("K8s"),
                cs.control_plane
                    .as_ref()
                    .map_or(tr(lang, "overview.control_plane_pending"), |cp| cp
                        .api_server_url
                        .as_str(),)
            ),
            Some(&ICON_PULSE),
            Some(refresh_btn),
            theme,
        ));

    let pods = cs
        .resources_by_kind
        .get("/v1/Pod")
        .map_or(&[][..], Vec::as_slice);
    let nodes = cs
        .resources_by_kind
        .get("/v1/Node")
        .map_or(&[][..], Vec::as_slice);

    let nodes_ready = nodes
        .iter()
        .filter(|n| n.health == HealthLevel::Healthy)
        .count();
    let nodes_unschedulable = nodes
        .iter()
        .filter(|n| n.status_phase.contains("SchedulingDisabled"))
        .count();
    let nodes_pressure = nodes
        .iter()
        .filter(|n| {
            n.extra_columns
                .get("Conditions")
                .is_some_and(|c| !c.trim().is_empty())
        })
        .count();
    let pods_healthy = pods
        .iter()
        .filter(|p| p.health == HealthLevel::Healthy)
        .count();
    let pods_degraded = pods
        .iter()
        .filter(|p| matches!(p.health, HealthLevel::Warning | HealthLevel::Pending))
        .count();
    let pods_failed = pods
        .iter()
        .filter(|p| p.health == HealthLevel::Error)
        .count();
    let total_restarts: u64 = pods
        .iter()
        .map(|p| u64::from(p.restarts.unwrap_or(0)))
        .sum();
    let warnings_only = gui.pulse_events_warnings_only;
    let (ev_burst, ev_feed_rows) =
        cached_pulse_events_and_burst(cs, &gui.namespace_scope, warnings_only, ctx.now_ms, 12);

    // Triage-First KPI Strip: Unhealthy / Warnings / Restarts / Warning Events / Nodes Ready
    let unhealthy_val = pods_failed.to_string();
    let warnings_val = pods_degraded.to_string();
    let restarts_val = total_restarts.to_string();
    let warn_events_val = ev_burst.total_warning.to_string();
    let nodes_val = format!("{nodes_ready}/{}", nodes.len());
    let kpis = [
        KpiItem {
            key: "pulse-kpi-unhealthy",
            label: tr(lang, "overview.kpi_unhealthy_pods"),
            value: &unhealthy_val,
            value_color: Some(if pods_failed > 0 {
                theme.k8s.failed.fg
            } else {
                theme.k8s.running.fg
            }),
            active: pods_failed > 0,
        },
        KpiItem {
            key: "pulse-kpi-warnings",
            label: tr(lang, "overview.kpi_pending_warn"),
            value: &warnings_val,
            value_color: Some(if pods_degraded > 0 {
                theme.k8s.pending.fg
            } else {
                k.c.text_base
            }),
            active: false,
        },
        KpiItem {
            key: "pulse-kpi-restarts",
            label: tr(lang, "overview.kpi_restarts"),
            value: &restarts_val,
            value_color: Some(if total_restarts > 0 {
                theme.k8s.pending.fg
            } else {
                k.c.text_base
            }),
            active: false,
        },
        KpiItem {
            key: "pulse-kpi-events",
            label: tr(lang, "overview.kpi_warn_events_6m"),
            value: &warn_events_val,
            value_color: Some(if ev_burst.total_warning > 0 {
                theme.k8s.failed.fg
            } else {
                k.c.text_base
            }),
            active: ev_burst.burst_detected,
        },
        KpiItem {
            key: "pulse-kpi-nodes",
            label: tr(lang, "overview.kpi_nodes_ready"),
            value: &nodes_val,
            value_color: Some(if !nodes.is_empty() && nodes_ready == nodes.len() {
                theme.k8s.running.fg
            } else if nodes.is_empty() {
                k.c.text_muted
            } else {
                theme.k8s.pending.fg
            }),
            active: false,
        },
    ];
    content = content.child(kpi_strip(&kpis, theme));

    // PulseWidgetSlot: P0 quick-jump chips to :compare, :rca, :kueue when relevant
    let has_multi_clusters = gui.clusters.len() >= 2;
    let rca_urgent =
        !cs.incidents.is_empty() || pods_failed > 0 || !cs.prometheus_alerts.is_empty();
    let show_kueue = gui.detected_modules().show_kueue_section()
        || gui
            .kueue_report_by_cluster
            .contains_key(&cs.entry.cluster_id);
    let mut quick_jumps = row()
        .key("pulse-widget-slot-quick-jumps")
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(format!("{} →", tr(lang, "nav.rca")))
                .variant(if rca_urgent {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Rca));
                })
                .build(k)
                .key("pulse-quick-jump-rca"),
        );
    if has_multi_clusters {
        quick_jumps = quick_jumps.child(
            Button::new(format!("{} →", tr(lang, "nav.compare")))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Compare));
                })
                .build(k)
                .key("pulse-quick-jump-compare"),
        );
    }
    if show_kueue {
        quick_jumps = quick_jumps.child(
            Button::new(format!("{} →", tr(lang, "nav.kueue")))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Kueue));
                    dispatch(s, tx, GuiAction::InspectKueueAndJobSet);
                })
                .build(k)
                .key("pulse-quick-jump-kueue"),
        );
    }
    if !gui.is_active_cluster_replay() {
        quick_jumps = quick_jumps.child(
            Button::new(tr_key(lang, MsgKey::CaseReplayExportBtn))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenCaseExportModal);
                })
                .build(k)
                .key("pulse-quick-jump-export-case"),
        );
    }
    quick_jumps = quick_jumps.child(
        Button::new(tr_key(lang, MsgKey::CaseReplayOpenBtn))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::OpenCaseOpenModal);
            })
            .build(k)
            .key("pulse-quick-jump-open-case"),
    );
    content = content.child(quick_jumps);

    // P2-3: Case Provenance & Redacted Logs Summary Card when viewing an Offline Case Replay
    if let Some(summary) = gui.active_case_replay() {
        let stripped_s = summary.redaction_report.stripped_secret_objects.to_string();
        let captured_age = format_age(
            lang,
            summary.exported_at_epoch_ms,
            ctx.now_ms.max(summary.exported_at_epoch_ms),
        );
        let captured_str = tr_fmt(lang, "enum.time.ago", &[("age", &captured_age)]);
        let mut summary_card = card_shell(theme)
            .key("pulse-case-replay-summary-card")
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
                        text(tr_key(lang, MsgKey::CaseReplaySummaryCardTitle))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(pulse_pill(
                        tr_key(lang, MsgKey::CaseReplaySecretsExcludedBadge),
                        StatusGlyph::CircleFilled,
                        theme.k8s.running,
                        theme,
                    ))
                    .child(pulse_pill(
                        &tr_key_fmt(
                            lang,
                            MsgKey::CaseReplayStrippedSecretsFmt,
                            &[("count", &stripped_s)],
                        ),
                        StatusGlyph::CircleFilled,
                        k.c.info,
                        theme,
                    )),
            )
            .child(
                text(summary.title.clone())
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        if !summary.notes.trim().is_empty() {
            summary_card = summary_card.child(
                text(summary.notes.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        summary_card = summary_card.child(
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
                        tr_key(lang, MsgKey::CaseReplaySourceCluster),
                        summary.source_cluster_name
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {captured_str}",
                        tr_key(lang, MsgKey::CaseReplayCapturedAt)
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &tr_key_fmt(
                        lang,
                        MsgKey::CaseReplaySummaryCounts,
                        &[
                            ("resources", &summary.resource_count.to_string()),
                            ("events", &summary.event_count.to_string()),
                            ("logs", &summary.log_excerpt_count.to_string()),
                        ],
                    ),
                    theme,
                )),
        );
        content = content.child(summary_card);

        if let Some(excerpts) = gui.case_replay_logs.get(&cs.entry.cluster_id)
            && !excerpts.is_empty()
        {
            let mut logs_card = card_shell(theme)
                .key("pulse-case-replay-logs-card")
                .gap(spacing::SM)
                .child(
                    text(tr_key(lang, MsgKey::CaseReplayLogsCardTitle))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );
            for (idx, excerpt) in excerpts.iter().take(5).enumerate() {
                let hdr = format!(
                    "{}/{} · {}",
                    excerpt.namespace, excerpt.pod_name, excerpt.container_name
                );
                let body = excerpt.lines.join("\n");
                logs_card = logs_card.child(
                    col()
                        .key(format!("pulse-case-replay-log-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(4.0)
                        .child(chip_pill(&hdr, theme))
                        .child(
                            CodeView::new(&body)
                                .language("log")
                                .line_numbers(true)
                                .build(k),
                        ),
                );
            }
            content = content.child(logs_card);
        }
    }

    // Layout-stable skeleton loading cards while connecting with empty cache
    let is_initial_loading = matches!(
        cs.entry.connection_state,
        ClusterConnectionState::Connecting
    ) && pods.is_empty()
        && nodes.is_empty();
    if is_initial_loading {
        let loading_lbl = tr(lang, "cluster.connecting");
        content = content.child(
            row()
                .key("pulse-loading-skeleton-row")
                .w_full()
                .min_w(0.0)
                .gap(spacing::LG)
                .flex_wrap()
                .shrink()
                .child(col().grow(1.0).min_w(220.0).child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    loading_lbl,
                )))
                .child(col().grow(1.0).min_w(220.0).child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    loading_lbl,
                )))
                .child(col().grow(1.0).min_w(220.0).child(skeleton_card(
                    ctx.reduced_motion,
                    theme,
                    loading_lbl,
                ))),
        );
    }

    // 1. Control Plane & Nodes Health Strip (`BUG-P2-05`: RBAC `NotVisible` neutral pill)
    if let Some(cp) = &cs.control_plane {
        let livez_state = cp.effective_livez_state();
        let readyz_state = cp.effective_readyz_state();
        let (livez_label, livez_colors) =
            probe_pill_spec_localized("/livez", livez_state, lang, theme);
        let (readyz_label, readyz_colors) =
            probe_pill_spec_localized("/readyz", readyz_state, lang, theme);

        let livez_el = if livez_state == ControlPlaneProbeState::NotVisible {
            rbac_not_visible_badge(&livez_label, tr(lang, "cluster.not_visible"), theme)
        } else {
            pulse_pill(
                &livez_label,
                if livez_state == ControlPlaneProbeState::Ok {
                    StatusGlyph::CircleFilled
                } else {
                    StatusGlyph::Diamond
                },
                livez_colors,
                theme,
            )
        };
        let readyz_el = if readyz_state == ControlPlaneProbeState::NotVisible {
            rbac_not_visible_badge(&readyz_label, tr(lang, "cluster.not_visible"), theme)
        } else {
            pulse_pill(
                &readyz_label,
                if readyz_state == ControlPlaneProbeState::Ok {
                    StatusGlyph::CircleFilled
                } else {
                    StatusGlyph::Diamond
                },
                readyz_colors,
                theme,
            )
        };

        let mut comp_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(livez_el)
            .child(readyz_el);

        for comp in &cp.components {
            let pill_el = match comp.status {
                ControlPlaneComponentStatus::Healthy => pulse_pill(
                    &tr_fmt(lang, "overview.comp_healthy", &[("name", &comp.name)]),
                    StatusGlyph::CircleFilled,
                    theme.k8s.running,
                    theme,
                ),
                ControlPlaneComponentStatus::Degraded => pulse_pill(
                    &tr_fmt(lang, "overview.comp_degraded", &[("name", &comp.name)]),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ),
                ControlPlaneComponentStatus::Unhealthy => pulse_pill(
                    &tr_fmt(lang, "overview.comp_unhealthy", &[("name", &comp.name)]),
                    StatusGlyph::Diamond,
                    theme.k8s.failed,
                    theme,
                ),
                ControlPlaneComponentStatus::NotVisible => rbac_not_visible_badge(
                    &tr_fmt(lang, "overview.comp_not_visible", &[("name", &comp.name)]),
                    tr(lang, "cluster.not_visible"),
                    theme,
                ),
            };
            comp_row = comp_row.child(pill_el);
        }

        comp_row = comp_row.child(pulse_pill(
            &tr_fmt(
                lang,
                "overview.nodes_ready_pill",
                &[
                    ("ready", &nodes_ready.to_string()),
                    ("total", &nodes.len().to_string()),
                ],
            ),
            if nodes_ready == nodes.len() && !nodes.is_empty() {
                StatusGlyph::CircleFilled
            } else if nodes.is_empty() {
                StatusGlyph::CircleDashed
            } else {
                StatusGlyph::Triangle
            },
            if nodes_ready == nodes.len() && !nodes.is_empty() {
                theme.k8s.running
            } else if nodes.is_empty() {
                theme.k8s.neutral
            } else {
                theme.k8s.pending
            },
            theme,
        ));
        if nodes_unschedulable > 0 {
            comp_row = comp_row.child(pulse_pill(
                &tr_fmt(
                    lang,
                    "overview.nodes_unschedulable",
                    &[("count", &nodes_unschedulable.to_string())],
                ),
                StatusGlyph::Triangle,
                theme.k8s.pending,
                theme,
            ));
        }
        if nodes_pressure > 0 {
            comp_row = comp_row.child(pulse_pill(
                &tr_fmt(
                    lang,
                    "overview.nodes_pressure",
                    &[("count", &nodes_pressure.to_string())],
                ),
                StatusGlyph::Diamond,
                theme.k8s.failed,
                theme,
            ));
        }

        let any_not_visible = livez_state == ControlPlaneProbeState::NotVisible
            || readyz_state == ControlPlaneProbeState::NotVisible
            || cp
                .components
                .iter()
                .any(|c| c.status == ControlPlaneComponentStatus::NotVisible);

        let mut header_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "cluster.control_plane"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(chip_pill(&cp.version, theme))
            .child(spacer());
        if any_not_visible {
            header_row = header_row.child(
                text(tr(lang, "cluster.not_visible"))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        }
        header_row = header_row.child(
            Button::new(format!("{} →", tr(lang, "nav.cluster")))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectResourceKind(ResourceKindRef::node()),
                    );
                    dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
                })
                .build(k)
                .key("pulse-jump-nodes-btn"),
        );

        let mut strip = card_shell(theme)
            .key("control-plane-health-strip")
            .child(header_row)
            .child(comp_row);

        let mut cp_notes: Vec<(&str, &str, bool)> = Vec::new();
        for comp in &cp.components {
            if let Some(detail) = comp
                .detail
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let is_skew = detail.to_ascii_lowercase().contains("skew");
                if is_skew || comp.status != ControlPlaneComponentStatus::Healthy {
                    cp_notes.push((comp.name.as_str(), detail, is_skew));
                }
            }
        }
        if !cp_notes.is_empty() {
            let mut detail_col = col().w_full().min_w(0.0).gap(4.0);
            for (cname, detail, is_skew) in cp_notes {
                let c = if is_skew {
                    theme.k8s.pending
                } else {
                    theme.k8s.neutral
                };
                detail_col = detail_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            if is_skew {
                                tr(lang, "overview.ha_version_skew")
                            } else {
                                cname
                            },
                            c,
                            theme,
                        ))
                        .child(
                            text(format!("{cname}: {detail}"))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .grow(1.0)
                                .min_w(140.0),
                        ),
                );
            }
            strip = strip.child(detail_col);
        }

        if !cp.failing_checks.is_empty() {
            strip = strip.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(8.0)
                    .py(5.0)
                    .radius(6.0)
                    .fill(theme.k8s.failed.bg)
                    .border(1.0, theme.k8s.failed.border)
                    .child(
                        text(tr_fmt(
                            lang,
                            "overview.failing_probes",
                            &[("probes", &cp.failing_checks.join(", "))],
                        ))
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    ),
            );
        }
        content = content.child(strip);
    }

    // 2. Lens-Style 3-Card Cluster Resource Allocation Summary (CPU, Memory, Pods)
    let cluster_cap = gui
        .capacity_rows
        .iter()
        .find(|r| r.cluster_id == cs.entry.cluster_id && r.depth == 0);
    let cpu_series = cs
        .metrics
        .iter()
        .find(|s| s.unit == MetricUnit::Millicores || s.id.to_ascii_lowercase().contains("cpu"));
    let mem_series = cs
        .metrics
        .iter()
        .find(|s| s.unit == MetricUnit::Bytes || s.id.to_ascii_lowercase().contains("mem"));

    let overview =
        compute_overview_allocation(cs, cluster_cap, nodes, pods, cpu_series, mem_series);

    let allocation_cards = row()
        .key("pulse-overview-allocation-row")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .flex_wrap()
        .shrink()
        .child(render_cpu_allocation_card(&overview, lang, theme))
        .child(render_memory_allocation_card(&overview, lang, theme))
        .child(render_pods_allocation_card(&overview, ctx));
    content = content.child(allocation_cards);

    // Active Prometheus Alerts Strip
    if !cs.prometheus_alerts.is_empty() {
        let mut alert_strip = card_shell(theme).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr_fmt(
                        lang,
                        "overview.active_prom_alerts",
                        &[("count", &cs.prometheus_alerts.len().to_string())],
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "overview.open_promql_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::PromQl));
                        })
                        .build(k),
                ),
        );
        let mut pills = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        for a in cs.prometheus_alerts.iter().take(6) {
            let h = if a.severity.eq_ignore_ascii_case("critical") {
                HealthLevel::Error
            } else {
                HealthLevel::Warning
            };
            let val_suffix = a
                .labels
                .get("value")
                .map(|v| format!(" = {v}"))
                .unwrap_or_default();
            let mut alert_chip = row()
                .shrink()
                .min_w(0.0)
                .gap(4.0)
                .flex_wrap()
                .center_y()
                .child(status_pill(
                    &format!("{} ({}){val_suffix}", a.name, a.severity),
                    theme.status_colors(&a.severity, h),
                    theme,
                ));
            if let Some(runbook) = a
                .labels
                .get("runbook_url")
                .filter(|u| !u.trim().is_empty())
                .cloned()
            {
                alert_chip = alert_chip.child(
                    Button::new(tr(lang, "overview.runbook_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(runbook.clone()));
                        })
                        .build(k),
                );
            }
            pills = pills.child(alert_chip);
        }
        alert_strip = alert_strip.child(pills);
        content = content.child(alert_strip);
    }

    // 4. Time-Series Charts (`rune-kit::LineChart` + `BarChart`) & Sanitizer Score
    let mut charts_row = row().w_full().min_w(0.0).gap(12.0).flex_wrap().shrink();

    let cpu_alloc_m = (overview.cpu_allocatable_m > 0).then_some(overview.cpu_allocatable_m);
    let mem_alloc_bytes =
        (overview.mem_allocatable_bytes > 0).then_some(overview.mem_allocatable_bytes);

    let cpu_mem_card = if cpu_series.is_some() || mem_series.is_some() {
        let max_len = cpu_series
            .map_or(0, |s| s.points.len())
            .max(mem_series.map_or(0, |s| s.points.len()));
        let labels: Vec<String> = (0..max_len)
            .map(|i| {
                let mins_ago = (max_len.saturating_sub(1).saturating_sub(i)) * 5;
                if mins_ago == 0 {
                    "now".to_owned()
                } else {
                    format!("-{mins_ago}m")
                }
            })
            .collect();

        let source_badge = cpu_series
            .or(mem_series)
            .map_or("metrics.k8s.io", |s| source_label(lang, s.source))
            .to_owned();

        let cpu_can_pct =
            cpu_series.is_none_or(|s| s.unit == MetricUnit::Percent || cpu_alloc_m.is_some());
        let mem_can_pct =
            mem_series.is_none_or(|s| s.unit == MetricUnit::Percent || mem_alloc_bytes.is_some());
        let use_normalized_pct = cpu_can_pct && mem_can_pct;

        let chart_el = if use_normalized_pct {
            let mut chart = LineChart::new("pulse-cpu-mem-chart")
                .label(tr(lang, "overview.chart_cpu_mem_label"))
                .labels(labels)
                .range(0.0, 100.0)
                .height(168.0)
                .max_x_labels(6)
                .format(|v| format!("{v:.0}%"));
            if let Some(s) = cpu_series {
                let vals = normalize_series_against_allocatable(s, cpu_alloc_m);
                chart = chart.series_colored(
                    tr(lang, "overview.series_cpu_pct"),
                    vals,
                    k.c.text_accent,
                );
            }
            if let Some(s) = mem_series {
                let vals = normalize_series_against_allocatable(s, mem_alloc_bytes);
                chart = chart.series_colored(
                    tr(lang, "overview.series_mem_pct"),
                    vals,
                    theme.k8s.running.fg,
                );
            }
            chart.build(k)
        } else {
            let mut abs_col = col().w_full().min_w(0.0).gap(8.0);
            if let Some(s) = cpu_series {
                let vals: Vec<f32> = s.points.iter().map(|p| p.value as f32).collect();
                let is_pct = s.unit == MetricUnit::Percent;
                let cpu_chart = LineChart::new("pulse-cpu-abs-chart")
                    .label(tr(lang, "overview.chart_cpu_abs_label"))
                    .labels(labels.clone())
                    .height(if mem_series.is_some() { 112.0 } else { 168.0 })
                    .max_x_labels(6)
                    .format(move |v| {
                        if is_pct {
                            format!("{v:.0}%")
                        } else if v >= 1000.0 {
                            format!("{:.1}c", v / 1000.0)
                        } else {
                            format!("{v:.0}m")
                        }
                    })
                    .series_colored(
                        if is_pct {
                            tr(lang, "overview.series_cpu_pct")
                        } else {
                            tr(lang, "overview.series_cpu_abs")
                        },
                        vals,
                        k.c.text_accent,
                    )
                    .build(k);
                abs_col = abs_col.child(cpu_chart);
            }
            if let Some(s) = mem_series {
                let is_pct = s.unit == MetricUnit::Percent;
                let vals: Vec<f32> = s
                    .points
                    .iter()
                    .map(|p| {
                        if is_pct {
                            p.value as f32
                        } else {
                            (p.value / (1024.0 * 1024.0)) as f32
                        }
                    })
                    .collect();
                let mem_chart = LineChart::new("pulse-mem-abs-chart")
                    .label(tr(lang, "overview.chart_mem_abs_label"))
                    .labels(labels)
                    .height(if cpu_series.is_some() { 112.0 } else { 168.0 })
                    .max_x_labels(6)
                    .format(move |v| {
                        if is_pct {
                            format!("{v:.0}%")
                        } else if v >= 1024.0 {
                            format!("{:.1}Gi", v / 1024.0)
                        } else {
                            format!("{v:.0}Mi")
                        }
                    })
                    .series_colored(
                        if is_pct {
                            tr(lang, "overview.series_mem_pct")
                        } else {
                            tr(lang, "overview.series_mem_abs")
                        },
                        vals,
                        theme.k8s.running.fg,
                    )
                    .build(k);
                abs_col = abs_col.child(mem_chart);
            }
            abs_col
        };

        card_shell(theme)
            .grow(2.0)
            .min_w(300.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr(lang, "overview.trend_title"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(chip_pill(&source_badge, theme))
                    .child(chip_pill(
                        if use_normalized_pct {
                            tr(lang, "overview.pct_of_alloc")
                        } else {
                            tr(lang, "overview.absolute_units")
                        },
                        theme,
                    ))
                    .child(
                        row()
                            .shrink_by(0.0)
                            .gap(2.0)
                            .padding(2.0)
                            .radius(radius::MD)
                            .fill(k.c.bg_deep)
                            .border(1.0, k.c.border_muted)
                            .center_y()
                            .child(
                                Button::new(tr(lang, "pf.chart_btn"))
                                    .variant(if !gui.pulse_chart_table_view {
                                        ButtonVariant::Submit
                                    } else {
                                        ButtonVariant::Ghost
                                    })
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        if s.gui().pulse_chart_table_view {
                                            dispatch(s, tx, GuiAction::TogglePulseChartTableView);
                                        }
                                    })
                                    .build(k)
                                    .key("pulse-chart-mode-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "catalog.view_table"))
                                    .variant(if gui.pulse_chart_table_view {
                                        ButtonVariant::Submit
                                    } else {
                                        ButtonVariant::Ghost
                                    })
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        if !s.gui().pulse_chart_table_view {
                                            dispatch(s, tx, GuiAction::TogglePulseChartTableView);
                                        }
                                    })
                                    .build(k)
                                    .key("pulse-chart-table-toggle"),
                            ),
                    ),
            )
            .child(if gui.pulse_chart_table_view {
                let mut tbl = col()
                    .key("pulse-metrics-accessible-table")
                    .role("table")
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::SM)
                    .padding(spacing::MD)
                    .radius(radius::MD)
                    .fill(k.c.bg_base)
                    .border(1.0, k.c.border_muted)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(spacing::MD)
                            .center_y()
                            .child(
                                text(tr(lang, "overview.col_series"))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_faint)
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(
                                text(tr(lang, "overview.col_points"))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_faint)
                                    .shrink_by(0.0),
                            )
                            .child(
                                text(tr(lang, "overview.col_min_max"))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_faint)
                                    .shrink_by(0.0),
                            )
                            .child(
                                text(tr(lang, "overview.col_latest"))
                                    .font(theme.ty_overline)
                                    .color(k.c.text_faint)
                                    .shrink_by(0.0),
                            ),
                    )
                    .child(h_divider(k.c.border_muted));
                for (name, series_opt) in [
                    (tr(lang, "overview.cpu"), cpu_series),
                    (tr(lang, "overview.memory"), mem_series),
                ] {
                    if let Some(s) = series_opt {
                        let last = s
                            .points
                            .last()
                            .map(|p| format_series_point(lang, s.unit, p.value))
                            .unwrap_or_else(|| "—".to_owned());
                        let (min_v, max_v) = s
                            .points
                            .iter()
                            .fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), p| {
                                (lo.min(p.value), hi.max(p.value))
                            });
                        let range_str = if s.points.is_empty() {
                            "—".to_owned()
                        } else {
                            format!(
                                "{} / {}",
                                format_series_point(lang, s.unit, min_v),
                                format_series_point(lang, s.unit, max_v)
                            )
                        };
                        tbl = tbl.child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(spacing::MD)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(
                                    text(format!("{name} ({})", s.label))
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_base)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(0.0),
                                )
                                .child(chip_pill(
                                    &tr_fmt(
                                        lang,
                                        "overview.pts_count",
                                        &[("count", &s.points.len().to_string())],
                                    ),
                                    theme,
                                ))
                                .child(
                                    text(range_str)
                                        .font(theme.ty_mono_num)
                                        .color(k.c.text_muted)
                                        .shrink_by(0.0),
                                )
                                .child(pulse_pill(
                                    &last,
                                    StatusGlyph::CircleFilled,
                                    theme.k8s.running,
                                    theme,
                                )),
                        );
                    }
                }
                tbl
            } else {
                // Softened low-contrast chart container frame for readability in Dark/Light/AAA
                col()
                    .w_full()
                    .min_w(0.0)
                    .padding(spacing::MD)
                    .radius(radius::MD)
                    .fill(k.c.bg_base)
                    .border(1.0, k.c.border_muted)
                    .child(chart_el)
            })
    } else {
        card_shell(theme)
            .grow(2.0)
            .min_w(300.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text(tr(lang, "overview.trend_title"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(chip_pill(tr(lang, "overview.req_lim_fallback"), theme)),
            )
            .child(
                text(tr(lang, "overview.metrics_fallback_body"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
    };

    let failing_pods: Vec<_> = pods
        .iter()
        .filter(|p| {
            matches!(
                p.health,
                HealthLevel::Error | HealthLevel::Warning | HealthLevel::Pending
            )
        })
        .collect();

    let pod_bar_chart = BarChart::new("pulse-pod-health-bars")
        .label(tr(lang, "overview.pod_health_label"))
        .horizontal()
        .bar(
            tr(lang, "inspector.conditions.healthy"),
            pods_healthy as f32,
        )
        .bar(
            tr(lang, "autoscaling.status_degraded"),
            pods_degraded as f32,
        )
        .bar(tr(lang, "helm.kpi_failed"), pods_failed as f32)
        .color(k.c.text_accent)
        .format(|v| format!("{v:.0}"))
        .build(k);

    let sanitizer_widget = if let Some(report) = &cs.sanitizer_report {
        let sc = if report.score >= 85 {
            theme.k8s.running
        } else if report.score >= 65 {
            theme.k8s.pending
        } else {
            theme.k8s.failed
        };
        row()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .center_y()
            .child(score_ring(
                report.score as f32 / 100.0,
                40.0,
                sc.fg,
                k.c.icon_muted,
                tr(lang, "overview.sanitizer_score_a11y"),
            ))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        row()
                            .gap(6.0)
                            .center_y()
                            .child(
                                text(format!("{}/100", report.score))
                                    .font(theme.ty_section)
                                    .color(sc.fg),
                            )
                            .child(status_pill(
                                &tr_fmt(
                                    lang,
                                    "overview.sanitizer_grade",
                                    &[("grade", &report.grade.to_string())],
                                ),
                                sc,
                                theme,
                            )),
                    )
                    .child(
                        text(tr_fmt(
                            lang,
                            "overview.sanitizer_findings",
                            &[("count", &report.findings.len().to_string())],
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    ),
            )
            .child(
                Button::new(tr(lang, "catalog.open"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Sanitizer));
                    })
                    .build(k),
            )
    } else {
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(
                text(tr(lang, "overview.sanitizer_not_run"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new(tr(lang, "overview.sanitizer_scan_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Sanitizer));
                    })
                    .build(k),
            )
    };

    let side_card = card_shell(theme)
        .grow(1.0)
        .min_w(260.0)
        .child(
            text(tr(lang, "overview.workload_health_title"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(pod_bar_chart)
        .child(h_divider(k.c.border_muted))
        .child(sanitizer_widget);

    charts_row = charts_row.child(cpu_mem_card).child(side_card);
    content = content.child(charts_row);

    // 5. Lower Triage Split: Degraded Workloads + Correlated Incidents
    let mut lower_row = row().w_full().min_w(0.0).gap(12.0).flex_wrap().shrink();

    let mut problem_card = card_shell(theme).grow(1.0).min_w(280.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(
                text(tr(lang, "overview.degraded_triage_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(chip_pill(&format!("{}", failing_pods.len()), theme)),
    );
    if failing_pods.is_empty() {
        problem_card = problem_card.child(
            text(tr(lang, "overview.all_pods_healthy"))
                .font(k.ty.small)
                .color(theme.k8s.running.fg),
        );
    } else {
        for rec in failing_pods.into_iter().take(6) {
            let nav_key = rec.key.clone();
            let log_key = rec.key.clone();
            let status = effective_status_label(rec);
            let colors = theme.status_colors(&status, rec.health);
            problem_card = problem_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .py(3.0)
                    .child(
                        text(rec.key.display_qualified())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(&status, colors, theme))
                    .child(
                        Button::new(tr(lang, "nav.logs"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::StartLogsForKey {
                                        key: log_key.clone(),
                                        previous: true,
                                    },
                                );
                            })
                            .build(k),
                    )
                    .child(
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
                    ),
            );
        }
    }

    // F-20.6 Alert / Event Correlated Incidents Card
    let mut incidents_card = card_shell(theme)
        .key("pulse-correlated-incidents-card")
        .grow(1.0)
        .min_w(280.0)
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
                    text(tr(lang, "incidents.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("{}", cs.incidents.len()), theme))
                .child(
                    Button::new(tr(lang, "shell.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::BuildIncidents);
                        })
                        .build(k)
                        .key("pulse-incidents-refresh-btn"),
                ),
        );
    if cs.incidents.is_empty() {
        incidents_card = incidents_card.child(
            text(tr(lang, "overview.incidents_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for inc in &cs.incidents {
            let sev_colors = theme.status_colors(&inc.title, inc.severity);
            let alerts_label = tr_fmt(
                lang,
                "incidents.alerts_count",
                &[("count", &inc.alert_names.len().to_string())],
            );
            let events_label = tr_fmt(
                lang,
                "incidents.events_count",
                &[("count", &inc.warning_event_count.to_string())],
            );
            let mut inc_hdr = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    match inc.severity {
                        HealthLevel::Error => tr(lang, "overview.severity_critical"),
                        HealthLevel::Warning => tr(lang, "overview.severity_warning"),
                        HealthLevel::Pending => tr(lang, "alerts.pending"),
                        HealthLevel::Healthy => tr(lang, "inspector.conditions.healthy"),
                        HealthLevel::Unknown => "INFO",
                    },
                    sev_colors,
                    theme,
                ))
                .child(
                    text(inc.title.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                )
                .child(chip_pill(&alerts_label, theme))
                .child(chip_pill(&events_label, theme))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "overview.inc_resources_count",
                        &[("count", &inc.affected_resources.len().to_string())],
                    ),
                    theme,
                ));
            if let Some(root_key) = &inc.root_candidate {
                let nav_root = root_key.clone();
                let root_label = format!(
                    "{}: {}",
                    tr(lang, "incidents.root_candidate"),
                    root_key.display_qualified()
                );
                inc_hdr = inc_hdr.child(
                    Button::new(root_label)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenInspector {
                                    key: nav_root.clone(),
                                    tab: InspectorTab::Overview,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("pulse-incident-root-{}", inc.id)),
                );
            }
            let rca_cluster_id = cs.entry.cluster_id.clone();
            let rca_target = inc.root_candidate.clone();
            let rca_alert = inc.alert_names.first().cloned();
            let rca_incident_id = Some(inc.id.clone());
            inc_hdr = inc_hdr.child(
                Button::new(tr(lang, "nav.rca"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        let req = RcaPlaybookRequest {
                            cluster_id: rca_cluster_id.clone(),
                            playbook: RcaPlaybookKind::AutoDetect,
                            target: rca_target.clone(),
                            namespace: rca_target.as_ref().and_then(|rk| rk.namespace.clone()),
                            alert_name: rca_alert.clone(),
                            incident_id: rca_incident_id.clone(),
                            max_log_lines: 50,
                        };
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetRcaTarget {
                                target: rca_target.clone(),
                                alert_name: rca_alert.clone(),
                            },
                        );
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Rca));
                        dispatch(s, tx, GuiAction::RunRcaPlaybook(req));
                    })
                    .build(k)
                    .key(format!("pulse-incident-rca-{}", inc.id)),
            );
            let mut inc_box = col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, sev_colors.border.alpha(0.6))
                .child(inc_hdr);
            if !inc.summary.trim().is_empty() {
                inc_box = inc_box.child(
                    text(inc.summary.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            incidents_card = incidents_card.child(inc_box);
        }
    }

    lower_row = lower_row.child(problem_card).child(incidents_card);
    content = content.child(lower_row);

    // 6. Embedded Cluster Events Feed Card (`Warnings & Errors` vs `All Events`)
    // Placed below CPU & Memory Utilization Trend, Workload Health & Sanitizer,
    // Degraded Workloads Triage, and Correlated Incidents (`#109`).
    content = content.child(render_cluster_events_card(
        ctx,
        warnings_only,
        ev_burst,
        ev_feed_rows,
    ));

    col()
        .key("pulse-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

/// Maps `/livez` or `/readyz` [`ControlPlaneProbeState`] to an honest label + semantic colors (`BUG-P2-05`).
#[must_use]
fn probe_pill_spec_localized(
    endpoint: &str,
    state: ControlPlaneProbeState,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> (String, StateColors) {
    match state {
        ControlPlaneProbeState::Ok => (
            tr_fmt(lang, "overview.probe_ok", &[("endpoint", endpoint)]),
            theme.k8s.running,
        ),
        ControlPlaneProbeState::Failing => (
            tr_fmt(lang, "overview.probe_fail", &[("endpoint", endpoint)]),
            theme.k8s.failed,
        ),
        ControlPlaneProbeState::NotVisible => (
            tr_fmt(
                lang,
                "overview.probe_not_visible",
                &[("endpoint", endpoint)],
            ),
            theme.k8s.neutral,
        ),
    }
}

#[cfg(test)]
fn probe_pill_spec(
    endpoint: &str,
    state: ControlPlaneProbeState,
    theme: &ClustivoTheme,
) -> (String, StateColors) {
    match state {
        ControlPlaneProbeState::Ok => (format!("{endpoint} OK"), theme.k8s.running),
        ControlPlaneProbeState::Failing => (format!("{endpoint} FAIL"), theme.k8s.failed),
        ControlPlaneProbeState::NotVisible => (format!("{endpoint} N/A (RBAC)"), theme.k8s.neutral),
    }
}

/// Aggregated Lens-style 5-metric allocation summary for CPU, Memory, and Pods.
struct OverviewAllocation {
    cpu_usage_m: Option<u64>,
    cpu_requests_m: u64,
    cpu_limits_m: u64,
    cpu_allocatable_m: u64,
    cpu_capacity_m: u64,
    mem_usage_bytes: Option<u64>,
    mem_requests_bytes: u64,
    mem_limits_bytes: u64,
    mem_allocatable_bytes: u64,
    mem_capacity_bytes: u64,
    pods_running: u32,
    pods_pending: u32,
    pods_failed: u32,
    pods_succeeded: u32,
    pods_active: u32,
    pods_total: u32,
    pod_allocatable_capacity: u32,
    gpu_total: u32,
    dra_slices: usize,
}

fn is_terminal_pod_phase(phase: &str) -> bool {
    let lower = phase.to_ascii_lowercase();
    lower == "succeeded" || lower == "completed" || lower == "failed"
}

fn compute_overview_allocation(
    cs: &ClusterRuntimeState,
    cluster_cap: Option<&clustivo_types::CapacityRow>,
    nodes: &[ResourceRecord],
    pods: &[ResourceRecord],
    cpu_series: Option<&clustivo_types::MetricsSeries>,
    mem_series: Option<&clustivo_types::MetricsSeries>,
) -> OverviewAllocation {
    // Active (non-terminal) pods contribute to Requests, Limits, and scheduled Pod slot usage.
    let mut pods_running = 0u32;
    let mut pods_pending = 0u32;
    let mut pods_failed = 0u32;
    let mut pods_succeeded = 0u32;
    let mut pods_active = 0u32;

    let mut pod_cpu_req = 0u64;
    let mut pod_cpu_lim = 0u64;
    let mut pod_cpu_use_sum = 0u64;
    let mut any_pod_cpu_use = false;

    let mut pod_mem_req = 0u64;
    let mut pod_mem_lim = 0u64;
    let mut pod_mem_use_sum = 0u64;
    let mut any_pod_mem_use = false;

    for pod in pods {
        let phase = pod.status_phase.as_str();
        if phase.eq_ignore_ascii_case("succeeded") || phase.eq_ignore_ascii_case("completed") {
            pods_succeeded = pods_succeeded.saturating_add(1);
        } else if phase.eq_ignore_ascii_case("failed") || pod.health == HealthLevel::Error {
            pods_failed = pods_failed.saturating_add(1);
            if !is_terminal_pod_phase(phase) {
                pods_active = pods_active.saturating_add(1);
            }
        } else if phase.eq_ignore_ascii_case("pending") || pod.health == HealthLevel::Pending {
            pods_pending = pods_pending.saturating_add(1);
            pods_active = pods_active.saturating_add(1);
        } else {
            pods_running = pods_running.saturating_add(1);
            pods_active = pods_active.saturating_add(1);
        }

        if !is_terminal_pod_phase(&pod.status_phase) {
            if let Some(r) = pod.cpu_request_m {
                pod_cpu_req = pod_cpu_req.saturating_add(r);
            }
            if let Some(l) = pod.cpu_limit_m {
                pod_cpu_lim = pod_cpu_lim.saturating_add(l);
            }
            if let Some(u) = pod.cpu_usage_m {
                pod_cpu_use_sum = pod_cpu_use_sum.saturating_add(u);
                any_pod_cpu_use = true;
            }
            if let Some(r) = pod.mem_request_bytes {
                pod_mem_req = pod_mem_req.saturating_add(r);
            }
            if let Some(l) = pod.mem_limit_bytes {
                pod_mem_lim = pod_mem_lim.saturating_add(l);
            }
            if let Some(u) = pod.mem_usage_bytes {
                pod_mem_use_sum = pod_mem_use_sum.saturating_add(u);
                any_pod_mem_use = true;
            }
        }
    }

    let node_cpu_alloc: u64 = nodes.iter().filter_map(|n| n.cpu_limit_m).sum();
    let node_mem_alloc: u64 = nodes.iter().filter_map(|n| n.mem_limit_bytes).sum();
    let mut node_cpu_use_sum = 0u64;
    let mut any_node_cpu_use = false;
    let mut node_mem_use_sum = 0u64;
    let mut any_node_mem_use = false;
    for n in nodes {
        if let Some(u) = n.cpu_usage_m {
            node_cpu_use_sum = node_cpu_use_sum.saturating_add(u);
            any_node_cpu_use = true;
        }
        if let Some(u) = n.mem_usage_bytes {
            node_mem_use_sum = node_mem_use_sum.saturating_add(u);
            any_node_mem_use = true;
        }
    }

    let nt_cpu_alloc: u64 = cs
        .node_topology
        .as_ref()
        .map(|nt| {
            nt.regions
                .iter()
                .flat_map(|r| r.zones.iter())
                .flat_map(|z| z.nodes.iter())
                .map(|n| n.cpu.allocatable)
                .sum()
        })
        .unwrap_or(0);
    let nt_mem_alloc: u64 = cs
        .node_topology
        .as_ref()
        .map(|nt| {
            nt.regions
                .iter()
                .flat_map(|r| r.zones.iter())
                .flat_map(|z| z.nodes.iter())
                .map(|n| n.memory.allocatable)
                .sum()
        })
        .unwrap_or(0);
    let nt_pod_cap: u32 = cs
        .node_topology
        .as_ref()
        .map(|nt| {
            nt.regions
                .iter()
                .flat_map(|r| r.zones.iter())
                .flat_map(|z| z.nodes.iter())
                .map(|n| u32::try_from(n.pods_ratio.allocatable).unwrap_or(u32::MAX))
                .sum()
        })
        .unwrap_or(0);

    let cpu_allocatable_m = cluster_cap
        .and_then(|c| c.cpu_allocatable_m)
        .filter(|&v| v > 0)
        .or_else(|| (node_cpu_alloc > 0).then_some(node_cpu_alloc))
        .or_else(|| (nt_cpu_alloc > 0).then_some(nt_cpu_alloc))
        .unwrap_or(0);
    let cpu_capacity_m = cpu_allocatable_m;

    let mem_allocatable_bytes = cluster_cap
        .and_then(|c| c.mem_allocatable_bytes)
        .filter(|&v| v > 0)
        .or_else(|| (node_mem_alloc > 0).then_some(node_mem_alloc))
        .or_else(|| (nt_mem_alloc > 0).then_some(nt_mem_alloc))
        .unwrap_or(0);
    let mem_capacity_bytes = mem_allocatable_bytes;

    let cpu_requests_m = cluster_cap
        .map(|c| c.cpu_request_m)
        .filter(|&v| v > 0)
        .unwrap_or(pod_cpu_req);
    let cpu_limits_m = cluster_cap
        .map(|c| c.cpu_limit_m)
        .filter(|&v| v > 0)
        .unwrap_or(pod_cpu_lim);

    let mem_requests_bytes = cluster_cap
        .map(|c| c.mem_request_bytes)
        .filter(|&v| v > 0)
        .unwrap_or(pod_mem_req);
    let mem_limits_bytes = cluster_cap
        .map(|c| c.mem_limit_bytes)
        .filter(|&v| v > 0)
        .unwrap_or(pod_mem_lim);

    let cpu_series_live = cpu_series
        .filter(|s| {
            s.unit == MetricUnit::Millicores && s.source != MetricsSourceKind::RequestsLimits
        })
        .and_then(|s| s.points.last())
        .map(|p| p.value.max(0.0).round() as u64);
    let mem_series_live = mem_series
        .filter(|s| s.unit == MetricUnit::Bytes && s.source != MetricsSourceKind::RequestsLimits)
        .and_then(|s| s.points.last())
        .map(|p| p.value.max(0.0).round() as u64);

    let cpu_usage_m = cluster_cap
        .and_then(|c| c.cpu_usage_m)
        .or_else(|| any_node_cpu_use.then_some(node_cpu_use_sum))
        .or_else(|| any_pod_cpu_use.then_some(pod_cpu_use_sum))
        .or(cpu_series_live);

    let mem_usage_bytes = cluster_cap
        .and_then(|c| c.mem_usage_bytes)
        .or_else(|| any_node_mem_use.then_some(node_mem_use_sum))
        .or_else(|| any_pod_mem_use.then_some(pod_mem_use_sum))
        .or(mem_series_live);

    let node_col_pod_cap: u32 = nodes
        .iter()
        .filter_map(|n| {
            n.extra_columns
                .get("PodCapacity")
                .or_else(|| n.extra_columns.get("Pods"))
                .and_then(|v| v.parse::<u32>().ok())
        })
        .sum();
    let pod_allocatable_capacity = cluster_cap
        .and_then(|c| c.pod_capacity)
        .filter(|&v| v > 0)
        .or_else(|| (nt_pod_cap > 0).then_some(nt_pod_cap))
        .or_else(|| (node_col_pod_cap > 0).then_some(node_col_pod_cap))
        .unwrap_or_else(|| u32::try_from(nodes.len()).unwrap_or(0).saturating_mul(110));

    let gpu_total: u32 = cluster_cap.and_then(|c| c.gpu_count).unwrap_or_else(|| {
        nodes
            .iter()
            .filter_map(|n| {
                n.labels
                    .get("nvidia.com/gpu.count")
                    .or_else(|| n.extra_columns.get("gpus"))
                    .and_then(|v| v.parse::<u32>().ok())
            })
            .sum()
    });
    let dra_slices = count_dra_resource_slices(&cs.resources_by_kind);

    OverviewAllocation {
        cpu_usage_m,
        cpu_requests_m,
        cpu_limits_m,
        cpu_allocatable_m,
        cpu_capacity_m,
        mem_usage_bytes,
        mem_requests_bytes,
        mem_limits_bytes,
        mem_allocatable_bytes,
        mem_capacity_bytes,
        pods_running,
        pods_pending,
        pods_failed,
        pods_succeeded,
        pods_active,
        pods_total: u32::try_from(pods.len()).unwrap_or(u32::MAX),
        pod_allocatable_capacity,
        gpu_total,
        dra_slices,
    }
}

/// Shared center typography for the 96x96 Cluster Overview ring gauges, sized to stay
/// strictly inside the 58px inner clear opening even at `1.15x` font scale and `"100%"`.
fn gauge_center_fonts(theme: &ClustivoTheme) -> (rune::TextStyle, rune::TextStyle) {
    let mut val_font = theme.ty_section;
    val_font.size = (theme.ty_section.size * 1.12).clamp(13.0, 15.5);
    val_font.line_height = (val_font.size * 1.15).round();
    val_font.weight = 700.0;
    val_font.features = "'tnum' 1, 'zero' 1";

    let mut sub_font = theme.ty_overline;
    sub_font.size = (theme.ty_overline.size * 0.88).clamp(8.5, 10.0);
    sub_font.line_height = (sub_font.size * 1.2).round();
    (val_font, sub_font)
}

/// Crisp 96x96 single- or dual-ring allocation gauge with a generous 58px inner opening so
/// the centered percentage and `USE`/`REQ` caption never overlap the inner ring.
#[allow(clippy::too_many_arguments)]
fn dual_ring_gauge(
    key_prefix: &str,
    outer_ring: (f32, Color),
    inner_ring: Option<(f32, Color)>,
    center_value: String,
    center_label: String,
    center_color: Color,
    track_color: Color,
    a11y_label: &str,
    theme: &ClustivoTheme,
) -> El {
    const SIZE: f32 = 96.0;
    let (val_font, sub_font) = gauge_center_fonts(theme);

    let canvas = canvas_with(move |[w, h], _scale| {
        let mut shape = Shape::new();
        let cx = w * 0.5;
        let cy = h * 0.5;
        let max_r = w.min(h) * 0.5;

        let (outer_r, outer_sw) = if inner_ring.is_some() {
            (41.0_f32.min(max_r - 4.0), 7.0_f32)
        } else {
            (39.0_f32.min(max_r - 5.0), 8.0_f32)
        };
        let outer_track = arc_path(cx, cy, outer_r, 1.0);
        shape = shape.stroke_path(
            &outer_track,
            outer_sw,
            LineCap::Butt,
            track_color.alpha(0.16),
        );
        let outer_frac = outer_ring.0.clamp(0.0, 1.0);
        if outer_frac > 0.005 {
            let cap = if outer_frac >= 0.995 {
                LineCap::Butt
            } else {
                LineCap::Round
            };
            let p = arc_path(cx, cy, outer_r, outer_frac);
            shape = shape.stroke_path(&p, outer_sw, cap, outer_ring.1);
        }

        if let Some((in_frac_raw, in_color)) = inner_ring {
            let inner_r = 31.5_f32.min(outer_r - 9.5);
            let inner_sw = 5.0_f32;
            let inner_track = arc_path(cx, cy, inner_r, 1.0);
            shape = shape.stroke_path(
                &inner_track,
                inner_sw,
                LineCap::Butt,
                track_color.alpha(0.13),
            );
            let in_frac = in_frac_raw.clamp(0.0, 1.0);
            if in_frac > 0.005 {
                let cap = if in_frac >= 0.995 {
                    LineCap::Butt
                } else {
                    LineCap::Round
                };
                let p = arc_path(cx, cy, inner_r, in_frac);
                shape = shape.stroke_path(&p, inner_sw, cap, in_color);
            }
        }
        shape
    })
    .size(SIZE, SIZE)
    .a11y_hidden();

    el().key(format!("{key_prefix}-gauge"))
        .role("progressbar")
        .label(a11y_label.to_owned())
        .size(SIZE, SIZE)
        .shrink_by(0.0)
        .child(canvas.absolute(0.0, 0.0))
        .child(
            col()
                .size(SIZE, SIZE)
                .absolute(0.0, 0.0)
                .center()
                .gap(1.0)
                .child(
                    text(center_value)
                        .key(format!("{key_prefix}-gauge-pct"))
                        .font(val_font)
                        .color(center_color)
                        .single_line(),
                )
                .child(
                    text(center_label)
                        .key(format!("{key_prefix}-gauge-sub"))
                        .font(sub_font)
                        .color(theme.kit.c.text_faint)
                        .single_line(),
                ),
        )
}

#[allow(clippy::too_many_arguments)]
fn segmented_donut_gauge(
    key_prefix: &str,
    segments: Vec<(f32, Color)>,
    center_value: String,
    center_label: String,
    center_color: Color,
    track_color: Color,
    a11y_label: &str,
    theme: &ClustivoTheme,
) -> El {
    const SIZE: f32 = 96.0;
    let (val_font, sub_font) = gauge_center_fonts(theme);

    let canvas = canvas_with(move |[w, h], _scale| {
        let mut shape = Shape::new();
        let cx = w * 0.5;
        let cy = h * 0.5;
        let r = 40.0_f32.min(w.min(h) * 0.42);
        let sw = 8.0_f32;
        let track_path = arc_path(cx, cy, r, 1.0);
        shape = shape.stroke_path(&track_path, sw, LineCap::Butt, track_color.alpha(0.16));
        let mut start_frac = 0.0_f32;
        for (frac, color) in &segments {
            let f = frac.clamp(0.0, 1.0);
            if f > 0.004 {
                let end_frac = (start_frac + f).min(1.0);
                let p = arc_path_range(cx, cy, r, start_frac, end_frac);
                shape = shape.stroke_path(&p, sw, LineCap::Butt, *color);
                start_frac = end_frac;
            }
        }
        shape
    })
    .size(SIZE, SIZE)
    .a11y_hidden();

    el().key(format!("{key_prefix}-gauge"))
        .role("progressbar")
        .label(a11y_label.to_owned())
        .size(SIZE, SIZE)
        .shrink_by(0.0)
        .child(canvas.absolute(0.0, 0.0))
        .child(
            col()
                .size(SIZE, SIZE)
                .absolute(0.0, 0.0)
                .center()
                .gap(1.0)
                .child(
                    text(center_value)
                        .key(format!("{key_prefix}-gauge-pct"))
                        .font(val_font)
                        .color(center_color)
                        .single_line(),
                )
                .child(
                    text(center_label)
                        .key(format!("{key_prefix}-gauge-sub"))
                        .font(sub_font)
                        .color(theme.kit.c.text_faint)
                        .single_line(),
                ),
        )
}

fn arc_path(cx: f32, cy: f32, r: f32, frac: f32) -> Path {
    arc_path_range(cx, cy, r, 0.0, frac)
}

fn arc_path_range(cx: f32, cy: f32, r: f32, start_frac: f32, end_frac: f32) -> Path {
    let steps = 40_usize.max(((end_frac - start_frac).abs() * 64.0).ceil() as usize);
    let a0 = start_frac * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
    let a1 = end_frac * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
    let mut path = Path::new();
    for s in 0..=steps {
        let t = s as f32 / steps as f32;
        let a = a0 + (a1 - a0) * t;
        let p = [cx + r * a.cos(), cy + r * a.sin()];
        if s == 0 {
            path = path.move_to(p);
        } else {
            path = path.line_to(p);
        }
    }
    path
}

/// Compact ring legend line placed beside the CPU/Memory donut so every ring color is
/// immediately self-explanatory.
fn ring_legend_row(
    dot_color: Color,
    label: &str,
    value: &str,
    value_color: Color,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .child(
            el().size(7.0, 7.0)
                .radius(3.5)
                .fill(dot_color)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            text(label)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            text(value)
                .font(theme.ty_mono_num)
                .color(value_color)
                .shrink_by(0.0)
                .single_line(),
        )
}

/// Full-line 2-row metric breakdown bars (`label + untruncated value` over a full-width
/// proportional bar) so `Limits`, `Requests`, and localized labels never truncate on any
/// viewport width.
fn comparison_bar_chart(
    key_prefix: &str,
    bars: [(&str, u64, String, Color, Color); 5],
    allocatable: u64,
    track_color: Color,
    marker_color: Color,
    theme: &ClustivoTheme,
) -> El {
    let max_val = bars
        .iter()
        .map(|(_, v, _, _, _)| *v)
        .max()
        .unwrap_or(0)
        .max(allocatable)
        .max(1);
    let alloc_frac = if allocatable > 0 && max_val > allocatable {
        Some((allocatable as f32 / max_val as f32).clamp(0.02, 0.98))
    } else {
        None
    };

    let mut out = col().w_full().min_w(0.0).gap(6.0);
    for (idx, (lbl, raw_val, val_str, bar_color, val_color)) in bars.iter().enumerate() {
        let frac = (*raw_val as f32 / max_val as f32).clamp(0.0, 1.0);
        let fill_color = *bar_color;
        let bar_canvas = canvas_with(move |[w, h], _scale| {
            let mut s = Shape::new();
            let bh = 5.0_f32.min(h);
            let by = (h - bh) * 0.5;
            s = s.rounded_rect([0.0, by, w, bh], bh * 0.5, track_color.alpha(0.15));
            let fw = (w * frac).max(if frac > 0.0 { 2.5 } else { 0.0 });
            if fw > 0.0 {
                s = s.rounded_rect([0.0, by, fw, bh], bh * 0.5, fill_color);
            }
            if let Some(af) = alloc_frac {
                let mx = (w * af).clamp(1.5, (w - 1.5).max(1.5));
                s = s.line(
                    [mx, 0.0],
                    [mx, h],
                    1.25,
                    LineCap::Butt,
                    marker_color.alpha(0.85),
                );
            }
            s
        })
        .w_full()
        .h(7.0)
        .a11y_hidden();

        out = out.child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            el().size(6.0, 6.0)
                                .radius(3.0)
                                .fill(fill_color)
                                .shrink_by(0.0)
                                .a11y_hidden(),
                        )
                        .child(
                            text(*lbl)
                                .key(format!("{key_prefix}-lbl-{idx}"))
                                .font(theme.kit.ty.small)
                                .color(theme.kit.c.text_muted)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            text(val_str.clone())
                                .key(format!("{key_prefix}-val-{idx}"))
                                .font(theme.ty_mono_num)
                                .color(*val_color)
                                .shrink_by(0.0)
                                .single_line(),
                        ),
                )
                .child(bar_canvas),
        );
    }
    out
}

fn stacked_phase_bar(segments: Vec<(f32, Color)>, track_color: Color) -> El {
    canvas_with(move |[w, h], _scale| {
        let mut s = Shape::new();
        let r = h * 0.5;
        s = s.rounded_rect([0.0, 0.0, w, h], r, track_color.alpha(0.16));
        let non_empty: Vec<(f32, Color)> = segments
            .iter()
            .copied()
            .filter(|(f, _)| w * f.clamp(0.0, 1.0) > 0.5)
            .collect();
        let mut x = 0.0_f32;
        for (i, (frac, color)) in non_empty.iter().enumerate() {
            let seg_w = (w * frac.clamp(0.0, 1.0)).min((w - x).max(0.0));
            if seg_w <= 0.0 {
                continue;
            }
            if non_empty.len() == 1 {
                s = s.rounded_rect([x, 0.0, seg_w, h], r.min(seg_w * 0.5), *color);
            } else if i == 0 {
                let cap_r = r.min(seg_w * 0.5);
                s = s.rounded_rect([x, 0.0, seg_w, h], cap_r, *color);
                if seg_w > cap_r {
                    s = s.rect([x + seg_w - cap_r, 0.0, cap_r, h], *color);
                }
            } else {
                s = s.rect([x, 0.0, seg_w, h], *color);
            }
            x += seg_w;
        }
        s
    })
    .w_full()
    .h(8.0)
    .a11y_hidden()
}

fn format_cpu_headline(lang: clustivo_types::Language, used_m: u64, alloc_m: u64) -> String {
    let used = format_millicores(lang, used_m);
    let cores_unit = tr(lang, "overview.cores_unit");
    if alloc_m > 0 {
        let alloc = format_millicores(lang, alloc_m);
        if alloc.ends_with('m') {
            format!("{used} / {alloc}")
        } else {
            format!("{used} / {alloc} {cores_unit}")
        }
    } else if used.ends_with('m') {
        used
    } else {
        format!("{used} {cores_unit}")
    }
}

fn render_cpu_allocation_card(
    ov: &OverviewAllocation,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let denom = ov
        .cpu_allocatable_m
        .max(ov.cpu_capacity_m)
        .max(ov.cpu_requests_m);
    let has_live = ov.cpu_usage_m.is_some();
    let primary_val = ov.cpu_usage_m.unwrap_or(ov.cpu_requests_m);
    let pct_raw = if denom > 0 {
        (primary_val as f64 / denom as f64) * 100.0
    } else {
        0.0
    };
    let bar_frac = (pct_raw / 100.0).clamp(0.0, 1.0) as f32;
    let accent = utilization_color(bar_frac, theme);
    let req_color = theme.k8s.creating.fg;

    let usage_pct = if has_live && ov.cpu_allocatable_m > 0 {
        Some((ov.cpu_usage_m.unwrap_or(0) as f64 / ov.cpu_allocatable_m as f64) * 100.0)
    } else {
        None
    };
    let req_pct = if ov.cpu_allocatable_m > 0 {
        Some((ov.cpu_requests_m as f64 / ov.cpu_allocatable_m as f64) * 100.0)
    } else {
        None
    };
    let lim_pct = if ov.cpu_allocatable_m > 0 {
        Some((ov.cpu_limits_m as f64 / ov.cpu_allocatable_m as f64) * 100.0)
    } else {
        None
    };
    let lim_color = match lim_pct {
        Some(p) if p >= 200.0 => theme.k8s.failed.fg,
        Some(p) if p >= 100.0 => theme.k8s.pending.fg,
        _ => theme.k8s.terminating.fg,
    };

    let usage_str = match (ov.cpu_usage_m, usage_pct) {
        (Some(u), Some(p)) => format!("{} ({p:.0}%)", format_millicores(lang, u)),
        (Some(u), None) => format_millicores(lang, u),
        (None, _) => "N/A".to_owned(),
    };
    let req_str = match req_pct {
        Some(p) => format!("{} ({p:.0}%)", format_millicores(lang, ov.cpu_requests_m)),
        None => format_millicores(lang, ov.cpu_requests_m),
    };
    let lim_str = match lim_pct {
        Some(p) => format!("{} ({p:.0}%)", format_millicores(lang, ov.cpu_limits_m)),
        None => format_millicores(lang, ov.cpu_limits_m),
    };
    let alloc_str = if ov.cpu_allocatable_m > 0 {
        format_millicores(lang, ov.cpu_allocatable_m)
    } else {
        "—".to_owned()
    };
    let cap_str = if ov.cpu_capacity_m > 0 {
        format_millicores(lang, ov.cpu_capacity_m)
    } else {
        "—".to_owned()
    };

    let headline = format_cpu_headline(lang, primary_val, ov.cpu_allocatable_m);
    let req_ring = req_pct.map_or(0.0, |p| (p / 100.0).clamp(0.0, 1.0) as f32);
    let usage_ring = if has_live && ov.cpu_allocatable_m > 0 {
        (ov.cpu_usage_m.unwrap_or(0) as f32 / ov.cpu_allocatable_m as f32).clamp(0.0, 1.0)
    } else {
        bar_frac
    };
    let primary_ring_color = if has_live { accent } else { req_color };
    let gauge = dual_ring_gauge(
        "pulse-cpu",
        (usage_ring, primary_ring_color),
        (has_live && ov.cpu_allocatable_m > 0).then_some((req_ring, req_color)),
        if denom > 0 {
            format!("{pct_raw:.0}%")
        } else {
            "N/A".to_owned()
        },
        if has_live {
            tr(lang, "overview.gauge_use")
        } else {
            tr(lang, "overview.gauge_req")
        }
        .to_owned(),
        if denom > 0 {
            primary_ring_color
        } else {
            k.c.text_muted
        },
        k.c.icon_muted,
        tr(lang, "overview.cpu_gauge_a11y"),
        theme,
    );

    let mut legend = col().grow(1.0).min_w(0.0).gap(4.0).child(
        text(headline)
            .font(theme.ty_mono_num)
            .color(k.c.text_base)
            .truncate()
            .w_full()
            .min_w(0.0),
    );
    if has_live {
        legend = legend
            .child(ring_legend_row(
                accent,
                tr(lang, "overview.usage"),
                &usage_pct.map_or_else(|| "—".to_owned(), |p| format!("{p:.0}%")),
                accent,
                theme,
            ))
            .child(ring_legend_row(
                req_color,
                tr(lang, "overview.requests"),
                &req_pct.map_or_else(|| "—".to_owned(), |p| format!("{p:.0}%")),
                req_color,
                theme,
            ));
    } else {
        legend = legend
            .child(ring_legend_row(
                req_color,
                tr(lang, "overview.requests"),
                &req_pct.map_or_else(|| "—".to_owned(), |p| format!("{p:.0}%")),
                req_color,
                theme,
            ))
            .child(
                text(tr(lang, "overview.usage_na_req_alloc"))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            );
    }
    if let Some(p) = lim_pct {
        legend = legend.child(ring_legend_row(
            lim_color,
            tr(lang, "overview.limits"),
            &format!("{p:.0}%"),
            lim_color,
            theme,
        ));
    }

    let bars = comparison_bar_chart(
        "pulse-cpu",
        [
            (
                tr(lang, "overview.usage"),
                ov.cpu_usage_m.unwrap_or(0),
                usage_str,
                if has_live { accent } else { k.c.text_faint },
                if has_live { accent } else { k.c.text_faint },
            ),
            (
                tr(lang, "overview.requests"),
                ov.cpu_requests_m,
                req_str,
                req_color,
                k.c.text_base,
            ),
            (
                tr(lang, "overview.limits"),
                ov.cpu_limits_m,
                lim_str,
                lim_color,
                lim_color,
            ),
            (
                tr(lang, "overview.allocatable"),
                ov.cpu_allocatable_m,
                alloc_str,
                k.c.text_muted,
                k.c.text_muted,
            ),
            (
                tr(lang, "overview.capacity"),
                ov.cpu_capacity_m,
                cap_str,
                k.c.text_faint,
                k.c.text_faint,
            ),
        ],
        ov.cpu_allocatable_m,
        k.c.icon_muted,
        k.c.border_strong,
        theme,
    );

    card_shell(theme)
        .key("pulse-overview-cpu-card")
        .grow(1.0)
        .min_w(260.0)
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
                    text(tr(lang, "overview.cpu"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(status_pill(
                    if has_live {
                        tr(lang, "overview.badge_live")
                    } else {
                        tr(lang, "overview.badge_req_alloc")
                    },
                    if has_live {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .center_y()
                .child(gauge)
                .child(legend),
        )
        .child(h_divider(k.c.border_muted))
        .child(bars)
}

fn render_memory_allocation_card(
    ov: &OverviewAllocation,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let denom = ov
        .mem_allocatable_bytes
        .max(ov.mem_capacity_bytes)
        .max(ov.mem_requests_bytes);
    let has_live = ov.mem_usage_bytes.is_some();
    let primary_val = ov.mem_usage_bytes.unwrap_or(ov.mem_requests_bytes);
    let pct_raw = if denom > 0 {
        (primary_val as f64 / denom as f64) * 100.0
    } else {
        0.0
    };
    let bar_frac = (pct_raw / 100.0).clamp(0.0, 1.0) as f32;
    let accent = utilization_color(bar_frac, theme);
    let req_color = theme.k8s.creating.fg;

    let usage_pct = if has_live && ov.mem_allocatable_bytes > 0 {
        Some((ov.mem_usage_bytes.unwrap_or(0) as f64 / ov.mem_allocatable_bytes as f64) * 100.0)
    } else {
        None
    };
    let req_pct = if ov.mem_allocatable_bytes > 0 {
        Some((ov.mem_requests_bytes as f64 / ov.mem_allocatable_bytes as f64) * 100.0)
    } else {
        None
    };
    let lim_pct = if ov.mem_allocatable_bytes > 0 {
        Some((ov.mem_limits_bytes as f64 / ov.mem_allocatable_bytes as f64) * 100.0)
    } else {
        None
    };
    let lim_color = match lim_pct {
        Some(p) if p >= 150.0 => theme.k8s.failed.fg,
        Some(p) if p >= 100.0 => theme.k8s.pending.fg,
        _ => theme.k8s.terminating.fg,
    };

    let usage_str = match (ov.mem_usage_bytes, usage_pct) {
        (Some(u), Some(p)) => format!("{} ({p:.0}%)", format_bytes(lang, u)),
        (Some(u), None) => format_bytes(lang, u),
        (None, _) => "N/A".to_owned(),
    };
    let req_str = match req_pct {
        Some(p) => format!("{} ({p:.0}%)", format_bytes(lang, ov.mem_requests_bytes)),
        None => format_bytes(lang, ov.mem_requests_bytes),
    };
    let lim_str = match lim_pct {
        Some(p) => format!("{} ({p:.0}%)", format_bytes(lang, ov.mem_limits_bytes)),
        None => format_bytes(lang, ov.mem_limits_bytes),
    };
    let alloc_str = if ov.mem_allocatable_bytes > 0 {
        format_bytes(lang, ov.mem_allocatable_bytes)
    } else {
        "—".to_owned()
    };
    let cap_str = if ov.mem_capacity_bytes > 0 {
        format_bytes(lang, ov.mem_capacity_bytes)
    } else {
        "—".to_owned()
    };

    let headline = if ov.mem_allocatable_bytes > 0 {
        format!(
            "{} / {}",
            format_bytes(lang, primary_val),
            format_bytes(lang, ov.mem_allocatable_bytes)
        )
    } else {
        format_bytes(lang, primary_val)
    };

    let req_ring = req_pct.map_or(0.0, |p| (p / 100.0).clamp(0.0, 1.0) as f32);
    let usage_ring = if has_live && ov.mem_allocatable_bytes > 0 {
        (ov.mem_usage_bytes.unwrap_or(0) as f32 / ov.mem_allocatable_bytes as f32).clamp(0.0, 1.0)
    } else {
        bar_frac
    };
    let primary_ring_color = if has_live { accent } else { req_color };
    let gauge = dual_ring_gauge(
        "pulse-mem",
        (usage_ring, primary_ring_color),
        (has_live && ov.mem_allocatable_bytes > 0).then_some((req_ring, req_color)),
        if denom > 0 {
            format!("{pct_raw:.0}%")
        } else {
            "N/A".to_owned()
        },
        if has_live {
            tr(lang, "overview.gauge_use")
        } else {
            tr(lang, "overview.gauge_req")
        }
        .to_owned(),
        if denom > 0 {
            primary_ring_color
        } else {
            k.c.text_muted
        },
        k.c.icon_muted,
        tr(lang, "overview.mem_gauge_a11y"),
        theme,
    );

    let mut legend = col().grow(1.0).min_w(0.0).gap(4.0).child(
        text(headline)
            .font(theme.ty_mono_num)
            .color(k.c.text_base)
            .truncate()
            .w_full()
            .min_w(0.0),
    );
    if has_live {
        legend = legend
            .child(ring_legend_row(
                accent,
                tr(lang, "overview.usage"),
                &usage_pct.map_or_else(|| "—".to_owned(), |p| format!("{p:.0}%")),
                accent,
                theme,
            ))
            .child(ring_legend_row(
                req_color,
                tr(lang, "overview.requests"),
                &req_pct.map_or_else(|| "—".to_owned(), |p| format!("{p:.0}%")),
                req_color,
                theme,
            ));
    } else {
        legend = legend
            .child(ring_legend_row(
                req_color,
                tr(lang, "overview.requests"),
                &req_pct.map_or_else(|| "—".to_owned(), |p| format!("{p:.0}%")),
                req_color,
                theme,
            ))
            .child(
                text(tr(lang, "overview.usage_na_req_alloc"))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .truncate()
                    .w_full()
                    .min_w(0.0),
            );
    }
    if let Some(p) = lim_pct {
        legend = legend.child(ring_legend_row(
            lim_color,
            tr(lang, "overview.limits"),
            &format!("{p:.0}%"),
            lim_color,
            theme,
        ));
    }

    let bars = comparison_bar_chart(
        "pulse-mem",
        [
            (
                tr(lang, "overview.usage"),
                ov.mem_usage_bytes.unwrap_or(0),
                usage_str,
                if has_live { accent } else { k.c.text_faint },
                if has_live { accent } else { k.c.text_faint },
            ),
            (
                tr(lang, "overview.requests"),
                ov.mem_requests_bytes,
                req_str,
                req_color,
                k.c.text_base,
            ),
            (
                tr(lang, "overview.limits"),
                ov.mem_limits_bytes,
                lim_str,
                lim_color,
                lim_color,
            ),
            (
                tr(lang, "overview.allocatable"),
                ov.mem_allocatable_bytes,
                alloc_str,
                k.c.text_muted,
                k.c.text_muted,
            ),
            (
                tr(lang, "overview.capacity"),
                ov.mem_capacity_bytes,
                cap_str,
                k.c.text_faint,
                k.c.text_faint,
            ),
        ],
        ov.mem_allocatable_bytes,
        k.c.icon_muted,
        k.c.border_strong,
        theme,
    );

    card_shell(theme)
        .key("pulse-overview-memory-card")
        .grow(1.0)
        .min_w(260.0)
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
                    text(tr(lang, "overview.memory"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(status_pill(
                    if has_live {
                        tr(lang, "overview.badge_live")
                    } else {
                        tr(lang, "overview.badge_req_alloc")
                    },
                    if has_live {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .center_y()
                .child(gauge)
                .child(legend),
        )
        .child(h_divider(k.c.border_muted))
        .child(bars)
}

fn render_pods_allocation_card<S: GuiHost>(
    ov: &OverviewAllocation,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let cap = ov.pod_allocatable_capacity;
    let denom = cap.max(ov.pods_total).max(1) as f32;
    let pct_raw = if cap > 0 {
        (ov.pods_active as f64 / cap as f64) * 100.0
    } else {
        0.0
    };
    let bar_frac = (pct_raw / 100.0).clamp(0.0, 1.0) as f32;
    let accent = if ov.pods_failed > 0 {
        theme.k8s.failed.fg
    } else if ov.pods_pending > 0 {
        theme.k8s.pending.fg
    } else {
        utilization_color(bar_frac, theme)
    };

    let free_slots = cap.saturating_sub(ov.pods_active);
    let segments = vec![
        (ov.pods_running as f32 / denom, theme.k8s.running.fg),
        (ov.pods_pending as f32 / denom, theme.k8s.pending.fg),
        (ov.pods_failed as f32 / denom, theme.k8s.failed.fg),
        (ov.pods_succeeded as f32 / denom, k.c.text_faint),
    ];

    let gauge = segmented_donut_gauge(
        "pulse-pods",
        segments.clone(),
        if cap > 0 {
            format!("{pct_raw:.0}%")
        } else {
            format!("{}", ov.pods_total)
        },
        if cap > 0 {
            tr(lang, "overview.pods")
        } else {
            tr(lang, "overview.gauge_total")
        }
        .to_owned(),
        accent,
        k.c.icon_muted,
        tr(lang, "overview.pods_gauge_a11y"),
        theme,
    );

    let track_c = k.c.icon_muted;
    let phase_row = |idx: usize, label: &str, count: u32, color: Color, jump: bool| {
        let pct = (count as f32 / denom) * 100.0;
        let bar = canvas_with(move |[w, h], _scale| {
            let mut s = Shape::new();
            let bh = 5.0_f32.min(h);
            let by = (h - bh) * 0.5;
            s = s.rounded_rect([0.0, by, w, bh], bh * 0.5, track_c.alpha(0.15));
            let fw =
                (w * (count as f32 / denom).clamp(0.0, 1.0)).max(if count > 0 { 2.5 } else { 0.0 });
            if fw > 0.0 {
                s = s.rounded_rect([0.0, by, fw, bh], bh * 0.5, color);
            }
            s
        })
        .w_full()
        .h(7.0)
        .a11y_hidden();

        let mut hdr = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .child(
                el().size(6.0, 6.0)
                    .radius(3.0)
                    .fill(color)
                    .shrink_by(0.0)
                    .a11y_hidden(),
            )
            .child(
                text(label)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                text(format!("{count} ({pct:.0}%)"))
                    .key(format!("pulse-pods-val-{idx}"))
                    .font(theme.ty_mono_num)
                    .color(if count > 0 { color } else { k.c.text_faint })
                    .shrink_by(0.0)
                    .single_line(),
            );
        if jump && count > 0 {
            hdr = hdr.child(
                Button::new("→")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectResourceKind(ResourceKindRef::pod()));
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
                    })
                    .build(k),
            );
        }

        col().w_full().min_w(0.0).gap(2.0).child(hdr).child(bar)
    };

    let pods_sub = if cap > 0 {
        let count_s = free_slots.to_string();
        tr_fmt(lang, "overview.pods_free_slots", &[("count", &count_s)])
    } else {
        tr(lang, "overview.pod_cap_pending").to_owned()
    };

    let mut card = card_shell(theme)
        .key("pulse-overview-pods-card")
        .grow(1.0)
        .min_w(260.0)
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
                    text(tr(lang, "overview.pods"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(chip_pill(
                    &if cap > 0 {
                        format!("{} / {cap}", ov.pods_active)
                    } else {
                        tr_fmt(
                            lang,
                            "overview.pods_total_chip",
                            &[("count", &ov.pods_total.to_string())],
                        )
                    },
                    theme,
                )),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .center_y()
                .child(gauge)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(5.0)
                        .child(
                            text(if cap > 0 {
                                let active_s = ov.pods_active.to_string();
                                let cap_s = cap.to_string();
                                tr_fmt(
                                    lang,
                                    "overview.pods_active_ratio",
                                    &[("active", &active_s), ("cap", &cap_s)],
                                )
                            } else {
                                tr_fmt(
                                    lang,
                                    "overview.pods_total_line",
                                    &[("count", &ov.pods_total.to_string())],
                                )
                            })
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .w_full()
                            .min_w(0.0),
                        )
                        .child(stacked_phase_bar(segments, k.c.icon_muted))
                        .child(
                            text(pods_sub)
                                .font(k.ty.small)
                                .color(k.c.text_faint)
                                .truncate()
                                .w_full()
                                .min_w(0.0),
                        ),
                ),
        )
        .child(h_divider(k.c.border_muted))
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(phase_row(
                    0,
                    tr(lang, "daemon.status.running"),
                    ov.pods_running,
                    theme.k8s.running.fg,
                    false,
                ))
                .child(phase_row(
                    1,
                    tr(lang, "alerts.pending"),
                    ov.pods_pending,
                    theme.k8s.pending.fg,
                    true,
                ))
                .child(phase_row(
                    2,
                    tr(lang, "helm.kpi_failed"),
                    ov.pods_failed,
                    theme.k8s.failed.fg,
                    true,
                ))
                .child(phase_row(
                    3,
                    tr(lang, "overview.phase_succeeded"),
                    ov.pods_succeeded,
                    k.c.text_faint,
                    false,
                ))
                .child(metric_breakdown_row(
                    tr(lang, "overview.allocatable"),
                    &if cap > 0 {
                        cap.to_string()
                    } else {
                        "—".to_owned()
                    },
                    k.c.text_muted,
                    theme,
                )),
        );

    if ov.gpu_total > 0 || ov.dra_slices > 0 {
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(chip_pill(
                    &if ov.gpu_total == 1 {
                        tr(lang, "overview.gpu_one").to_owned()
                    } else if ov.gpu_total > 1 {
                        tr_fmt(
                            lang,
                            "overview.gpu_count",
                            &[("count", &ov.gpu_total.to_string())],
                        )
                    } else {
                        tr(lang, "overview.cpu_pool").to_owned()
                    },
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "overview.dra_slices",
                        &[("count", &ov.dra_slices.to_string())],
                    ),
                    theme,
                )),
        );
    }
    card
}

fn metric_breakdown_row(label: &str, value: &str, value_color: Color, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .child(
            text(label)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            text(value)
                .font(theme.ty_mono_num)
                .color(value_color)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

/// Interactive Cluster Events feed card mounted on Cluster Overview.
fn render_cluster_events_card<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    warnings_only: bool,
    hist: PulseEventBurst,
    feed_rows: Vec<OverviewEventRow>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut events_card = card_shell(theme)
        .key("pulse-cluster-events-card")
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
                    text(tr(lang, "overview.events_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                )
                .child(
                    Button::new(if warnings_only {
                        format!("{} ●", tr(lang, "overview.events_warnings_only"))
                    } else {
                        tr(lang, "overview.events_warnings_only").to_owned()
                    })
                    .variant(if warnings_only {
                        ButtonVariant::Danger
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        if !s.gui().pulse_events_warnings_only {
                            dispatch(s, tx, GuiAction::TogglePulseEventsWarningsOnly);
                        }
                    })
                    .build(k)
                    .key("pulse-ev-warnings-toggle"),
                )
                .child(
                    Button::new(if !warnings_only {
                        format!("{} ●", tr(lang, "overview.events_all"))
                    } else {
                        tr(lang, "overview.events_all").to_owned()
                    })
                    .variant(if !warnings_only {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        if s.gui().pulse_events_warnings_only {
                            dispatch(s, tx, GuiAction::TogglePulseEventsWarningsOnly);
                        }
                    })
                    .build(k)
                    .key("pulse-ev-all-toggle"),
                )
                .child(
                    Button::new(if gui.events_stream_paused {
                        tr(lang, "table.resume_stream")
                    } else {
                        tr(lang, "table.pause_stream")
                    })
                    .variant(if gui.events_stream_paused {
                        ButtonVariant::Outline
                    } else {
                        ButtonVariant::Submit
                    })
                    .control_size(ControlSize::Small)
                    .help(if gui.events_stream_paused {
                        tr(lang, "overview.events_pause_help")
                    } else {
                        tr(lang, "overview.events_live_help")
                    })
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleEventsStreamPaused);
                    })
                    .build(k)
                    .key("pulse-ev-stream-toggle"),
                )
                .child(
                    Button::new(format!("{} →", tr(lang, "nav.events")))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectResourceKind(core_events_kind()));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
                        })
                        .build(k)
                        .key("pulse-open-events-table-btn"),
                )
                .child(
                    Button::new(tr(lang, "overview.timeline_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Timeline));
                        })
                        .build(k),
                ),
        );

    let mut burst_meta = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            &tr_fmt(
                lang,
                "overview.events_burst_meta",
                &[
                    ("warn", &hist.total_warning.to_string()),
                    ("normal", &hist.total_normal.to_string()),
                ],
            ),
            theme,
        ));
    if hist.burst_detected {
        burst_meta = burst_meta.child(status_pill(
            tr(lang, "overview.burst_detected"),
            theme.k8s.failed,
            theme,
        ));
    }
    if let Some((reason, cnt)) = &hist.top_reason {
        burst_meta = burst_meta.child(chip_pill(
            &tr_fmt(
                lang,
                "overview.burst_top_reason",
                &[("reason", reason), ("count", &cnt.to_string())],
            ),
            theme,
        ));
    }
    let burst_color = if warnings_only || hist.burst_detected {
        theme.k8s.failed.fg
    } else if hist.total_warning > 0 {
        theme.k8s.pending.fg
    } else {
        k.c.text_accent
    };
    let burst_chart = render_event_burst_histogram(&hist, burst_color, lang, theme);
    events_card = events_card.child(burst_meta).child(burst_chart);

    // Collect live Kubernetes Event records (newest-first), falling back to timeline entries
    if feed_rows.is_empty() {
        events_card = events_card.child(
            text(if warnings_only {
                tr(lang, "overview.events_empty_warn")
            } else {
                tr(lang, "overview.events_empty_all")
            })
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    } else {
        for (idx, ev) in feed_rows.into_iter().enumerate() {
            let ev_color = theme.status_colors(&ev.reason, ev.health);
            let reason_label = match ev.reason.as_str() {
                "Error" => tr(lang, "pf.state_error"),
                "Warning" => tr(lang, "overview.ev_reason_warning"),
                "Pending" => tr(lang, "alerts.pending"),
                "Normal" => tr(lang, "overview.ev_reason_normal"),
                other => other,
            };
            let target_key = ev.involved_key.clone();
            let count_badge = ev.count.filter(|&c| c > 1).map(|c| format!("×{c}"));
            let age_text = format_record_age(lang, ev.timestamp_epoch_ms, ctx.now_ms);
            let a11y_label = format!("{reason_label} {} {}", ev.involved_display, ev.message);

            let mut top_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(reason_label, ev_color, theme))
                .child(
                    text(ev.involved_display)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                );
            if let Some(cnt) = count_badge {
                top_row = top_row.child(chip_pill(&cnt, theme));
            }
            top_row = top_row.child(chip_pill(&age_text, theme));

            let ev_row = col()
                .key(format!("pulse-event-row-{idx}"))
                .role("button")
                .label(a11y_label)
                .w_full()
                .min_w(0.0)
                .px(8.0)
                .py(6.0)
                .gap(3.0)
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .hover_fill(k.c.layer_02)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if let Some(key) = target_key.clone() {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key,
                                tab: InspectorTab::Overview,
                            },
                        );
                    } else {
                        dispatch(s, tx, GuiAction::SelectResourceKind(core_events_kind()));
                        dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
                    }
                })
                .child(top_row)
                .child(
                    text(ev.message)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            events_card = events_card.child(ev_row);
        }
    }

    events_card
}

/// Compact 6-bucket spark-histogram for recent Cluster Events with exact integer bucket
/// labels (no fractional Y-axis rounding artifacts) and low vertical footprint.
fn render_event_burst_histogram(
    hist: &PulseEventBurst,
    bar_color: Color,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let max_cnt = hist
        .buckets
        .iter()
        .map(|(_, c)| *c)
        .max()
        .unwrap_or(0)
        .max(1);
    let track_color = k.c.icon_muted;

    let mut cols_row = row().w_full().min_w(0.0).gap(8.0);
    for (lbl, cnt) in &hist.buckets {
        let count = *cnt;
        let frac = (count as f32 / max_cnt as f32).clamp(0.0, 1.0);
        let bar = canvas_with(move |[w, h], _scale| {
            let mut s = Shape::new();
            let base_h = 2.0_f32;
            s = s.rounded_rect([0.0, h - base_h, w, base_h], 1.0, track_color.alpha(0.22));
            if count > 0 {
                let inset = (w * 0.16).clamp(2.0, 24.0).min((w - 8.0).max(0.0) * 0.5);
                let bw = (w - inset * 2.0).max(4.0);
                let bh = ((h - 2.0) * frac).max(5.0);
                let by = (h - bh).max(0.0);
                s = s.rounded_rect([inset, by, bw, bh], 3.0_f32.min(bh * 0.5), bar_color);
            }
            s
        })
        .w_full()
        .h(40.0)
        .a11y_hidden();

        cols_row = cols_row.child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    row().w_full().center().child(
                        text(count.to_string())
                            .font(theme.ty_overline)
                            .color(if count > 0 {
                                bar_color
                            } else {
                                k.c.text_faint.alpha(0.6)
                            })
                            .single_line(),
                    ),
                )
                .child(bar)
                .child(
                    row().w_full().center().child(
                        text(lbl.clone())
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .single_line(),
                    ),
                ),
        );
    }

    col()
        .key("pulse-ev-burst-histogram")
        .role("group")
        .label(tr(lang, "overview.burst_hist_a11y"))
        .w_full()
        .min_w(0.0)
        .px(8.0)
        .py(8.0)
        .radius(6.0)
        .fill(k.c.bg_base)
        .border(1.0, k.c.border_weak)
        .child(cols_row)
}

#[derive(Clone)]
struct OverviewEventRow {
    reason: String,
    involved_display: String,
    involved_key: Option<ObjectKey>,
    message: String,
    count: Option<u32>,
    timestamp_epoch_ms: i64,
    health: HealthLevel,
}

fn collect_overview_events(
    cs: &ClusterRuntimeState,
    ns_scope: &NamespaceScope,
    warnings_only: bool,
    limit: usize,
) -> Vec<OverviewEventRow> {
    let mut k8s_events: Vec<&ResourceRecord> = cs
        .resources_by_kind
        .iter()
        .filter(|(k, _)| k.ends_with("/Event"))
        .flat_map(|(_, recs)| recs.iter())
        .filter(|r| ns_scope.matches(r.key.namespace.as_deref()))
        .filter(|ev| {
            !warnings_only
                || ev.health == HealthLevel::Warning
                || ev.health == HealthLevel::Error
                || ev.status_phase.eq_ignore_ascii_case("warning")
        })
        .collect();

    if !k8s_events.is_empty() {
        if limit == 0 {
            return Vec::new();
        }
        // Pick and sort only the newest `limit` events instead of sorting the entire slice.
        let cmp_newest_first = |a: &&ResourceRecord, b: &&ResourceRecord| {
            b.created_at_epoch_ms
                .cmp(&a.created_at_epoch_ms)
                .then_with(|| a.key.name.cmp(&b.key.name))
        };
        if k8s_events.len() > limit {
            k8s_events.select_nth_unstable_by(limit - 1, cmp_newest_first);
            k8s_events.truncate(limit);
        }
        k8s_events.sort_by(cmp_newest_first);

        let lookup_idx = EventLookupIndex::build(cs);
        return k8s_events
            .into_iter()
            .map(|ev| {
                let reason = ev
                    .extra_columns
                    .get("Reason")
                    .or_else(|| ev.extra_columns.get("reason"))
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| {
                        if ev.status_phase.trim().is_empty() {
                            "Event".to_owned()
                        } else {
                            ev.status_phase.clone()
                        }
                    });
                let message = ev
                    .extra_columns
                    .get("Message")
                    .or_else(|| ev.extra_columns.get("message"))
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| ev.key.name.clone());
                let count = ev
                    .extra_columns
                    .get("Count")
                    .or_else(|| ev.extra_columns.get("count"))
                    .and_then(|s| s.parse::<u32>().ok());
                let raw_obj = ev
                    .extra_columns
                    .get("Object")
                    .or_else(|| ev.extra_columns.get("InvolvedObject"))
                    .or_else(|| ev.extra_columns.get("object"))
                    .map(String::as_str);
                let involved_uid = ev
                    .extra_columns
                    .get("InvolvedUID")
                    .or_else(|| ev.extra_columns.get("involvedUid"))
                    .or_else(|| ev.extra_columns.get("regardingUid"))
                    .map(String::as_str);
                let involved_key =
                    lookup_idx.resolve(cs, ev.key.namespace.as_deref(), raw_obj, involved_uid);
                let involved_display = match (raw_obj, ev.key.namespace.as_deref()) {
                    (Some(obj), Some(ns)) if !ns.is_empty() => {
                        if let Some((kind_part, name_part)) = obj.split_once('/') {
                            format!("{kind_part}/{ns}/{name_part}")
                        } else {
                            format!("{ns}/{obj}")
                        }
                    }
                    (Some(obj), _) => obj.to_owned(),
                    (None, Some(ns)) if !ns.is_empty() => format!("{ns}/{}", ev.key.name),
                    (None, _) => ev.key.name.clone(),
                };
                OverviewEventRow {
                    reason,
                    involved_display,
                    involved_key,
                    message,
                    count,
                    timestamp_epoch_ms: ev.created_at_epoch_ms,
                    health: ev.health,
                }
            })
            .collect();
    }

    // Fallback to `timeline_entries` when raw Event objects haven't been hydrated yet.
    if limit == 0 {
        return Vec::new();
    }
    let mut entries: Vec<_> = cs
        .timeline_entries
        .iter()
        .filter(|ev| ns_scope.matches(ev.namespace.as_deref()))
        .filter(|ev| {
            !warnings_only || matches!(ev.health, HealthLevel::Error | HealthLevel::Warning)
        })
        .collect();
    if entries.len() > limit {
        entries.select_nth_unstable_by(limit - 1, |a, b| {
            b.timestamp_epoch_ms.cmp(&a.timestamp_epoch_ms)
        });
        entries.truncate(limit);
    }
    entries.sort_by_key(|a| std::cmp::Reverse(a.timestamp_epoch_ms));
    let lookup_idx = EventLookupIndex::build(cs);
    entries
        .into_iter()
        .map(|ev| {
            let reason = match ev.health {
                HealthLevel::Error => "Error",
                HealthLevel::Warning => "Warning",
                HealthLevel::Pending => "Pending",
                _ => "Normal",
            }
            .to_owned();
            let involved_display = match ev.namespace.as_deref() {
                Some(ns) if !ns.is_empty() => format!("{ns}/{}", ev.target_name),
                _ => ev.target_name.clone(),
            };
            let involved_key =
                lookup_idx.resolve(cs, ev.namespace.as_deref(), Some(&ev.target_name), None);
            OverviewEventRow {
                reason,
                involved_display,
                involved_key,
                message: ev.summary.clone(),
                count: None,
                timestamp_epoch_ms: ev.timestamp_epoch_ms,
                health: ev.health,
            }
        })
        .collect()
}

/// One-shot per-render lookup index avoiding `O(limit * total_resources)` full map scans.
struct EventLookupIndex<'a> {
    by_uid: std::collections::HashMap<&'a str, &'a ObjectKey>,
    by_name: std::collections::HashMap<&'a str, Vec<&'a ObjectKey>>,
}

impl<'a> EventLookupIndex<'a> {
    fn build(cs: &'a ClusterRuntimeState) -> Self {
        let mut by_uid = std::collections::HashMap::new();
        let mut by_name: std::collections::HashMap<&'a str, Vec<&'a ObjectKey>> =
            std::collections::HashMap::new();
        for recs in cs.resources_by_kind.values() {
            for r in recs {
                if !r.key.uid.0.is_empty() {
                    by_uid.entry(r.key.uid.0.as_str()).or_insert(&r.key);
                }
                by_name.entry(r.key.name.as_str()).or_default().push(&r.key);
            }
        }
        Self { by_uid, by_name }
    }

    fn resolve(
        &self,
        cs: &ClusterRuntimeState,
        event_ns: Option<&str>,
        raw_obj: Option<&str>,
        involved_uid: Option<&str>,
    ) -> Option<ObjectKey> {
        if let Some(uid) = involved_uid.filter(|u| !u.is_empty())
            && let Some(&found) = self.by_uid.get(uid)
        {
            return Some(found.clone());
        }
        let raw = raw_obj?.trim();
        if raw.is_empty() {
            return None;
        }
        let (kind_hint, name_hint) = match raw.split_once('/') {
            Some((k, n)) => (Some(k.trim()), n.trim()),
            None => (None, raw),
        };
        if name_hint.is_empty() {
            return None;
        }
        if let Some(cands) = self.by_name.get(name_hint)
            && let Some(&found) = cands.iter().find(|k| {
                kind_hint.is_none_or(|kh| k.kind.kind.eq_ignore_ascii_case(kh))
                    && (k.namespace.as_deref() == event_ns || k.namespace.is_none())
            })
        {
            return Some(found.clone());
        }

        // Synthesize a resolvable ObjectKey so `FetchResourceFull` loads it on demand.
        let kind_name = kind_hint?;
        let kind_ref = synth_kind_ref(kind_name);
        let ns = if kind_ref.namespaced {
            event_ns.map(str::to_owned)
        } else {
            None
        };
        Some(ObjectKey {
            cluster_id: cs.entry.cluster_id.clone(),
            kind: kind_ref,
            namespace: ns,
            name: name_hint.to_owned(),
            uid: ResourceUid::new(involved_uid.unwrap_or_default().to_owned()),
        })
    }
}

fn synth_kind_ref(kind: &str) -> ResourceKindRef {
    match kind {
        "Pod" => ResourceKindRef::pod(),
        "Deployment" => ResourceKindRef::deployment(),
        "Service" => ResourceKindRef::service(),
        "Node" => ResourceKindRef::node(),
        "StatefulSet" => ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "StatefulSet".to_owned(),
            plural: "statefulsets".to_owned(),
            namespaced: true,
            short_names: vec!["sts".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "DaemonSet" => ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "DaemonSet".to_owned(),
            plural: "daemonsets".to_owned(),
            namespaced: true,
            short_names: vec!["ds".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "ReplicaSet" => ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            plural: "replicasets".to_owned(),
            namespaced: true,
            short_names: vec!["rs".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "Job" => ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "Job".to_owned(),
            plural: "jobs".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Workloads,
        },
        "CronJob" => ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "CronJob".to_owned(),
            plural: "cronjobs".to_owned(),
            namespaced: true,
            short_names: vec!["cj".to_owned()],
            category: ResourceCategory::Workloads,
        },
        "Ingress" => ResourceKindRef {
            group: "networking.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Ingress".to_owned(),
            plural: "ingresses".to_owned(),
            namespaced: true,
            short_names: vec!["ing".to_owned()],
            category: ResourceCategory::Networking,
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
        other => ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: other.to_owned(),
            plural: format!("{}s", other.to_ascii_lowercase()),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
    }
}

fn core_events_kind() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Event".to_owned(),
        plural: "events".to_owned(),
        namespaced: true,
        short_names: vec!["ev".to_owned()],
        category: ResourceCategory::Cluster,
    }
}

fn utilization_color(pct: f32, theme: &ClustivoTheme) -> Color {
    if pct >= 0.90 {
        theme.k8s.failed.fg
    } else if pct >= 0.75 {
        theme.k8s.pending.fg
    } else {
        theme.k8s.running.fg
    }
}

fn source_label(lang: clustivo_types::Language, src: MetricsSourceKind) -> &'static str {
    match src {
        MetricsSourceKind::PrometheusProxy => tr(lang, "overview.src_prom_proxy"),
        MetricsSourceKind::PrometheusExternal => "Prometheus",
        MetricsSourceKind::MetricsServer => "metrics.k8s.io",
        MetricsSourceKind::RequestsLimits => tr(lang, "overview.src_req_limits"),
        MetricsSourceKind::KubeletStats => tr(lang, "overview.src_kubelet_stats"),
    }
}

/// Counts DRA `ResourceSlice` objects across all `resource.k8s.io/*` API versions (`T4-14`).
#[must_use]
fn count_dra_resource_slices(resources_by_kind: &BTreeMap<String, Vec<ResourceRecord>>) -> usize {
    resources_by_kind
        .iter()
        .filter(|(k, _)| k.starts_with("resource.k8s.io/") && k.ends_with("/ResourceSlice"))
        .map(|(_, v)| v.len())
        .sum()
}

/// Normalizes a metrics time series against cluster allocatable capacity (`T4-30`).
#[must_use]
fn normalize_series_against_allocatable(
    series: &clustivo_types::MetricsSeries,
    allocatable: Option<u64>,
) -> Vec<f32> {
    series
        .points
        .iter()
        .map(|p| {
            if series.unit == MetricUnit::Percent {
                (p.value as f32).clamp(0.0, 100.0)
            } else if let Some(alloc) = allocatable.filter(|&a| a > 0) {
                ((p.value / alloc as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                p.value as f32
            }
        })
        .collect()
}

fn format_series_point(lang: clustivo_types::Language, unit: MetricUnit, value: f64) -> String {
    match unit {
        MetricUnit::Millicores => format_millicores(lang, value.max(0.0).round() as u64),
        MetricUnit::Bytes => format_bytes(lang, value.max(0.0).round() as u64),
        MetricUnit::Percent => format!("{value:.1}%"),
        _ => format!("{value:.1}"),
    }
}

#[derive(Clone)]
struct PulseEventBurst {
    buckets: Vec<(String, u32)>,
    total_normal: u32,
    total_warning: u32,
    burst_detected: bool,
    top_reason: Option<(String, u32)>,
}

/// Computes an Event Burst Histogram strictly windowed over the most recent 6 one-minute
/// buckets (`BUG-P2-17`: skips events older than the 6-minute window instead of clamping
/// lifetime events into `-5m` and triggering false burst spikes).
fn compute_pulse_event_burst(
    cs: &ClusterRuntimeState,
    ns_scope: &NamespaceScope,
    warnings_only: bool,
    now_ms: i64,
) -> PulseEventBurst {
    const N_BUCKETS: usize = 6;
    const BUCKET_MS: i64 = 60_000;
    const WINDOW_MS: i64 = (N_BUCKETS as i64) * BUCKET_MS;
    const FUTURE_SKEW_TOLERANCE_MS: i64 = 10_000;
    let labels = ["-5m", "-4m", "-3m", "-2m", "-1m", "now"];
    let mut counts = [0_u32; N_BUCKETS];
    let mut total_normal = 0_u32;
    let mut total_warning = 0_u32;
    let mut reason_counts: BTreeMap<String, u32> = BTreeMap::new();

    let bucket_index_for = |ts_ms: i64| -> Option<usize> {
        if ts_ms <= 0 {
            return None;
        }
        let age_ms = now_ms - ts_ms;
        if !(-FUTURE_SKEW_TOLERANCE_MS..WINDOW_MS).contains(&age_ms) {
            return None;
        }
        let clamped_age = age_ms.max(0);
        let age_buckets = (clamped_age / BUCKET_MS) as usize;
        Some((N_BUCKETS - 1).saturating_sub(age_buckets.min(N_BUCKETS - 1)))
    };

    let event_records: Vec<&ResourceRecord> = cs
        .resources_by_kind
        .iter()
        .filter(|(k, _)| k.ends_with("/Event"))
        .flat_map(|(_, recs)| recs.iter())
        .filter(|r| ns_scope.matches(r.key.namespace.as_deref()))
        .collect();

    if !event_records.is_empty() {
        for ev in event_records {
            let Some(idx) = bucket_index_for(ev.created_at_epoch_ms) else {
                continue;
            };
            let is_warning = ev.health == HealthLevel::Warning
                || ev.health == HealthLevel::Error
                || ev.status_phase.eq_ignore_ascii_case("warning");
            if is_warning {
                total_warning += 1;
            } else {
                total_normal += 1;
            }
            if warnings_only && !is_warning {
                continue;
            }
            counts[idx] += 1;
            if let Some(reason) = ev
                .extra_columns
                .get("reason")
                .or_else(|| ev.extra_columns.get("Reason"))
                .filter(|s| !s.trim().is_empty())
            {
                *reason_counts.entry(reason.clone()).or_insert(0) += 1;
            }
        }
    } else {
        for ev in &cs.timeline_entries {
            if !ns_scope.matches(ev.namespace.as_deref()) {
                continue;
            }
            let Some(idx) = bucket_index_for(ev.timestamp_epoch_ms) else {
                continue;
            };
            let is_warning = matches!(ev.health, HealthLevel::Error | HealthLevel::Warning);
            if is_warning {
                total_warning += 1;
            } else {
                total_normal += 1;
            }
            if warnings_only && !is_warning {
                continue;
            }
            counts[idx] += 1;
        }
    }

    let total: u32 = counts.iter().sum();
    let peak = counts.iter().copied().max().unwrap_or(0);
    let avg = total as f64 / N_BUCKETS as f64;
    let burst_detected = peak >= 3 && (peak as f64) >= (avg * 2.0).max(3.0);
    let top_reason = reason_counts
        .into_iter()
        .max_by(|(rk_a, ca), (rk_b, cb)| ca.cmp(cb).then_with(|| rk_b.cmp(rk_a)));

    PulseEventBurst {
        buckets: labels
            .iter()
            .zip(counts)
            .map(|(l, c)| ((*l).to_owned(), c))
            .collect(),
        total_normal,
        total_warning,
        burst_detected,
        top_reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ClustivoTheme;
    use clustivo_types::{ClusterId, MetricPoint, MetricsSeries, ThemeKind};

    #[test]
    fn dra_count_aggregates_all_resource_k8s_io_versions() {
        let mut by_kind = BTreeMap::new();
        let make_rec = |version: &str, name: &str| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: "resource.k8s.io".to_owned(),
                    version: version.to_owned(),
                    kind: "ResourceSlice".to_owned(),
                    plural: "resourceslices".to_owned(),
                    namespaced: false,
                    short_names: Vec::new(),
                    category: ResourceCategory::Cluster,
                },
                namespace: None,
                name: name.to_owned(),
                uid: ResourceUid::new(format!("uid-{version}-{name}")),
            },
            ..Default::default()
        };
        by_kind.insert(
            "resource.k8s.io/v1beta1/ResourceSlice".to_owned(),
            vec![make_rec("v1beta1", "s1")],
        );
        by_kind.insert(
            "resource.k8s.io/v1/ResourceSlice".to_owned(),
            vec![make_rec("v1", "s2"), make_rec("v1", "s3")],
        );
        assert_eq!(count_dra_resource_slices(&by_kind), 3);
    }

    #[test]
    fn cpu_series_normalizes_against_allocatable_not_synthetic_max() {
        let series = MetricsSeries {
            id: "cpu".to_owned(),
            label: "CPU".to_owned(),
            unit: MetricUnit::Millicores,
            source: MetricsSourceKind::MetricsServer,
            points: vec![
                MetricPoint {
                    timestamp_epoch_ms: 1,
                    value: 2000.0,
                },
                MetricPoint {
                    timestamp_epoch_ms: 2,
                    value: 4000.0,
                },
            ],
        };
        let norm = normalize_series_against_allocatable(&series, Some(8000));
        assert_eq!(norm, vec![25.0, 50.0]);
    }

    #[test]
    fn probe_pill_renders_neutral_rbac_not_visible_bug_p2_05() {
        let theme = ClustivoTheme::resolve(ThemeKind::Adaptive, true);
        let (lbl, cols) = probe_pill_spec("/livez", ControlPlaneProbeState::NotVisible, &theme);
        assert_eq!(lbl, "/livez N/A (RBAC)");
        assert_eq!(cols.fg, theme.k8s.neutral.fg);
        assert_ne!(cols.fg, theme.k8s.failed.fg);
        assert_ne!(cols.fg, theme.k8s.running.fg);
    }

    #[test]
    fn event_burst_skips_stale_events_outside_window_bug_p2_17() {
        let now_ms = 1_735_000_600_000_i64;
        let mut cs = ClusterRuntimeState::default();
        let ev_kind = core_events_kind();
        let mut events = Vec::new();
        // 10 historical events from 20 minutes ago — must NOT pile into `-5m`!
        for i in 0..10 {
            events.push(ResourceRecord {
                key: ObjectKey {
                    cluster_id: ClusterId::new("c1"),
                    kind: ev_kind.clone(),
                    namespace: Some("default".to_owned()),
                    name: format!("old-ev-{i}"),
                    uid: ResourceUid::new(format!("old-{i}")),
                },
                status_phase: "BackOff".to_owned(),
                health: HealthLevel::Warning,
                created_at_epoch_ms: now_ms - 20 * 60_000,
                ..Default::default()
            });
        }
        // 1 recent warning event 30 seconds ago — falls cleanly into `now` bucket without burst
        events.push(ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ev_kind,
                namespace: Some("default".to_owned()),
                name: "recent-ev".to_owned(),
                uid: ResourceUid::new("recent-1"),
            },
            status_phase: "Unhealthy".to_owned(),
            health: HealthLevel::Warning,
            created_at_epoch_ms: now_ms - 30_000,
            ..Default::default()
        });
        cs.resources_by_kind.insert("/v1/Event".to_owned(), events);

        let hist = compute_pulse_event_burst(&cs, &NamespaceScope::All, true, now_ms);
        assert_eq!(hist.total_warning, 1);
        assert_eq!(
            hist.buckets[0].1, 0,
            "-5m bucket must not accumulate >6m stale events"
        );
        assert_eq!(
            hist.buckets[5].1, 1,
            "now bucket must hold the 30s-old event"
        );
        assert!(
            !hist.burst_detected,
            "single recent event must not trigger false burst"
        );
    }

    #[test]
    fn overview_allocation_handles_metricsless_fallback_and_pod_capacity() {
        let cs = ClusterRuntimeState::default();
        let nodes = vec![
            ResourceRecord {
                key: ObjectKey {
                    cluster_id: ClusterId::new("c1"),
                    kind: ResourceKindRef::node(),
                    namespace: None,
                    name: "node-1".to_owned(),
                    uid: ResourceUid::new("n1"),
                },
                cpu_limit_m: Some(4000),
                mem_limit_bytes: Some(8 * 1024 * 1024 * 1024),
                ..Default::default()
            },
            ResourceRecord {
                key: ObjectKey {
                    cluster_id: ClusterId::new("c1"),
                    kind: ResourceKindRef::node(),
                    namespace: None,
                    name: "node-2".to_owned(),
                    uid: ResourceUid::new("n2"),
                },
                cpu_limit_m: Some(4000),
                mem_limit_bytes: Some(8 * 1024 * 1024 * 1024),
                ..Default::default()
            },
        ];
        let pods = vec![
            ResourceRecord {
                key: ObjectKey {
                    cluster_id: ClusterId::new("c1"),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    name: "api-1".to_owned(),
                    uid: ResourceUid::new("p1"),
                },
                status_phase: "Running".to_owned(),
                health: HealthLevel::Healthy,
                cpu_request_m: Some(1000),
                cpu_limit_m: Some(2000),
                mem_request_bytes: Some(1024 * 1024 * 1024),
                mem_limit_bytes: Some(2 * 1024 * 1024 * 1024),
                ..Default::default()
            },
            ResourceRecord {
                key: ObjectKey {
                    cluster_id: ClusterId::new("c1"),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    name: "job-done".to_owned(),
                    uid: ResourceUid::new("p2"),
                },
                status_phase: "Succeeded".to_owned(),
                health: HealthLevel::Healthy,
                cpu_request_m: Some(4000),
                ..Default::default()
            },
        ];

        let ov = compute_overview_allocation(&cs, None, &nodes, &pods, None, None);
        assert!(ov.cpu_usage_m.is_none());
        assert!(ov.mem_usage_bytes.is_none());
        assert_eq!(ov.cpu_allocatable_m, 8000);
        assert_eq!(
            ov.cpu_requests_m, 1000,
            "Succeeded terminal pod requests excluded"
        );
        assert_eq!(ov.pods_running, 1);
        assert_eq!(ov.pods_succeeded, 1);
        assert_eq!(ov.pods_active, 1);
        assert_eq!(ov.pod_allocatable_capacity, 220, "fallback nodes * 110");
    }
}

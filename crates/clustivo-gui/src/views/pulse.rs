//! Cluster Pulse & Control Plane Health Strip view (Track F upgradeable module).

use clustivo_i18n::tr;
use clustivo_types::{ControlPlaneComponentStatus, HealthLevel};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab, effective_status_label};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let Some(cs) = gui.active_cluster_state() else {
        return empty_state(
            tr(lang, "nav.pulse"),
            "Select or connect a cluster from the Hotbar to inspect Control Plane health and Pulse metrics.",
            theme,
        );
    };

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshActiveView);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.pulse"),
            &format!(
                "{}  •  {}",
                gui.cluster_display_name(&cs.entry.cluster_id),
                cs.entry.server_version.as_deref().unwrap_or("K8s")
            ),
            Some(refresh_btn),
            theme,
        ));

    // Control Plane Health Strip
    if let Some(cp) = &cs.control_plane {
        let mut comp_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
        comp_row = comp_row.child(status_pill(
            if cp.livez_ok {
                "/livez OK"
            } else {
                "/livez FAIL"
            },
            if cp.livez_ok {
                theme.k8s.running
            } else {
                theme.k8s.failed
            },
            theme,
        ));
        comp_row = comp_row.child(status_pill(
            if cp.readyz_ok {
                "/readyz OK"
            } else {
                "/readyz FAIL"
            },
            if cp.readyz_ok {
                theme.k8s.running
            } else {
                theme.k8s.failed
            },
            theme,
        ));
        for comp in &cp.components {
            let (label, colors) = match comp.status {
                ControlPlaneComponentStatus::Healthy => {
                    (format!("{}: Healthy", comp.name), theme.k8s.running)
                }
                ControlPlaneComponentStatus::Degraded => {
                    (format!("{}: Degraded", comp.name), theme.k8s.pending)
                }
                ControlPlaneComponentStatus::Unhealthy => {
                    (format!("{}: Unhealthy", comp.name), theme.k8s.failed)
                }
                ControlPlaneComponentStatus::NotVisible => {
                    (format!("{}: Not visible", comp.name), theme.k8s.neutral)
                }
            };
            comp_row = comp_row.child(status_pill(&label, colors, theme));
        }
        content = content.child(
            card_shell(theme)
                .key("control-plane-health-strip")
                .child(
                    text(tr(lang, "cluster.control_plane"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(comp_row),
        );
    }

    // KPI Summary Row
    let pods = cs
        .resources_by_kind
        .get("/v1/Pod")
        .map_or(&[][..], Vec::as_slice);
    let nodes = cs
        .resources_by_kind
        .get("/v1/Node")
        .map_or(&[][..], Vec::as_slice);
    let failing_pods: Vec<_> = pods
        .iter()
        .filter(|p| {
            matches!(
                p.health,
                HealthLevel::Error | HealthLevel::Warning | HealthLevel::Pending
            )
        })
        .collect();
    let score_text = cs
        .sanitizer_report
        .as_ref()
        .map(|r| format!("{}/100 ({})", r.score, r.grade))
        .unwrap_or_else(|| "—".to_owned());

    let kpi_row = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .child(kpi_tile(
            "Nodes",
            &nodes.len().to_string(),
            theme.k8s.running.fg,
            theme,
        ))
        .child(kpi_tile(
            "Pods",
            &pods.len().to_string(),
            k.c.info.fg,
            theme,
        ))
        .child(kpi_tile(
            "Degraded Pods",
            &failing_pods.len().to_string(),
            if failing_pods.is_empty() {
                theme.k8s.running.fg
            } else {
                theme.k8s.failed.fg
            },
            theme,
        ))
        .child(kpi_tile(
            "Sanitizer Score",
            &score_text,
            theme.k8s.pending.fg,
            theme,
        ));

    content = content.child(kpi_row);

    // Workloads with Problems Jump-List
    let mut problem_card = card_shell(theme).child(
        text("Workloads & Pods Needing Attention")
            .font(theme.ty_section)
            .color(k.c.text_base),
    );
    if failing_pods.is_empty() {
        problem_card = problem_card.child(
            text("All observed pods are healthy.")
                .font(k.ty.small)
                .color(theme.k8s.running.fg),
        );
    } else {
        for rec in failing_pods.into_iter().take(8) {
            let nav_key = rec.key.clone();
            let status = effective_status_label(rec);
            let colors = theme.status_colors(&status, rec.health);
            problem_card = problem_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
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
                        Button::new("Inspect")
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
                    ),
            );
        }
    }
    content = content.child(problem_card);

    // Metrics Series Overview
    if !cs.metrics.is_empty() {
        let mut metrics_card = card_shell(theme).child(
            text("Live Metrics Series")
                .font(theme.ty_section)
                .color(k.c.text_base),
        );
        for series in &cs.metrics {
            let latest = series
                .points
                .last()
                .map(|p| format!("{:.1}", p.value))
                .unwrap_or_else(|| "—".to_owned());
            metrics_card = metrics_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(series.label.clone())
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(chip_pill(&format!("{:?}", series.source), theme))
                    .child(spacer())
                    .child(text(latest).font(theme.ty_mono_num).color(k.c.text_accent)),
            );
        }
        content = content.child(metrics_card);
    }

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

fn kpi_tile(
    label: &str,
    value: &str,
    accent: rune::Color,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let k = &theme.kit;
    col()
        .w(180.0)
        .grow(1.0)
        .min_w(130.0)
        .padding(12.0)
        .gap(4.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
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
                .font(theme.ty_kpi)
                .color(accent)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
}

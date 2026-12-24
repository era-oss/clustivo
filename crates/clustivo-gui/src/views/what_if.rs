//! Pre-Flight "What-If" Impact Card view (`:what-if`) and reusable [`render_what_if_card`]
//! widget helper (embeddable in Apply / Helm / GitOps PR confirmation dialogs).
//!
//! 100% read-only simulation: evaluates `Apply`, `Scale`, or `Delete` changes in memory
//! across all 6 Clustivo analyzers (Blast Radius, PDB/Availability, NetworkPolicy Reachability,
//! RBAC/PSA/Compliance, Capacity/ResourceQuota, and Sanitizer Quality) BEFORE any write hits
//! the cluster.

use clustivo_i18n::tr;
use clustivo_types::{
    ObjectKey, WhatIfAction, WhatIfDimensionDelta, WhatIfImpactReport, WhatIfVerdict,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeEditor, ControlSize, Progress, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab, WhatIfActionMode};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

const SAFE_HARDENED_YAML: &str = r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-worker
  namespace: payments
  labels:
    app: hardened-worker
spec:
  replicas: 2
  selector:
    matchLabels:
      app: hardened-worker
  template:
    metadata:
      labels:
        app: hardened-worker
    spec:
      containers:
        - name: worker
          image: ghcr.io/acme/worker:2.1.0
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 250m
              memory: 256Mi
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
"#;

fn verdict_colors(verdict: WhatIfVerdict, theme: &ClustivoTheme) -> StateColors {
    match verdict {
        WhatIfVerdict::Safe => theme.k8s.running,
        WhatIfVerdict::Caution => theme.k8s.pending,
        WhatIfVerdict::HighRisk | WhatIfVerdict::Blocked => theme.k8s.failed,
    }
}

/// Reusable Pre-Flight "What-If" Impact Card component.
///
/// Designed to render cleanly both as the primary body of `:what-if` AND embedded inside
/// YAML Apply / Helm Upgrade / GitOps PR confirmation dialogs.
pub fn render_what_if_card<S: GuiHost>(
    report: &WhatIfImpactReport,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let v_colors = verdict_colors(report.verdict, theme);

    let san_delta =
        i32::from(report.sanitizer_score_after) - i32::from(report.sanitizer_score_before);
    let comp_delta = report.compliance_pct_after - report.compliance_pct_before;

    // 1. Verdict Hero Banner + Risk Gauge
    let banner = col()
        .key("what-if-impact-card")
        .w_full()
        .min_w(0.0)
        .padding(12.0)
        .gap(8.0)
        .radius(8.0)
        .fill(v_colors.bg)
        .border(if theme.high_contrast { 2.0 } else { 1.5 }, v_colors.border)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(report.verdict.label(), v_colors, theme))
                .child(
                    text(report.target_summary.clone())
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(
                    text(format!("Risk Score: {}/100", report.risk_score))
                        .font(theme.ty_page_title)
                        .color(v_colors.fg)
                        .shrink_by(0.0),
                ),
        )
        .child(
            Progress::new(Some(f32::from(report.risk_score) / 100.0))
                .build(k)
                .w_full()
                .min_w(0.0),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(
                    &format!(
                        "Sanitizer: {} -> {} ({:+})",
                        report.sanitizer_score_before, report.sanitizer_score_after, san_delta
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "NSA-CISA: {:.0}% -> {:.0}% ({:+.0}%)",
                        report.compliance_pct_before, report.compliance_pct_after, comp_delta
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!("{} downstream affected", report.affected_downstream.len()),
                    theme,
                ))
                .child(chip_pill("Read-Only In-Memory Simulation", theme)),
        );

    // 2. 6-Dimension Breakdown Grid (wraps gracefully at 960x620)
    let mut dim_grid = row()
        .key("what-if-dimensions-grid")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink();
    for dim in &report.dimensions {
        dim_grid = dim_grid.child(render_dimension_card(dim, theme));
    }

    let mut wrapper = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(banner)
        .child(dim_grid);

    // 3. Affected Downstream Resources + Actionable Mitigation Tips
    let mut affected_card = card_shell(theme).grow(1.0).min_w(260.0).child(
        text(tr(lang, "what_if.affected"))
            .font(theme.ty_section)
            .color(k.c.text_base),
    );
    if report.affected_downstream.is_empty() {
        affected_card = affected_card.child(
            text("No downstream resources are negatively impacted by this simulated change.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for item in report.affected_downstream.iter().take(6) {
            let key = item.key.clone();
            affected_card = affected_card.child(h_divider(k.c.border_weak)).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        &item.impact_kind,
                        verdict_colors(item.severity, theme),
                        theme,
                    ))
                    .child(
                        text(format!(
                            "{}/{}",
                            item.key.kind.kind,
                            item.key.display_qualified()
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    )
                    .child(
                        text(item.detail.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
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
                                        key: key.clone(),
                                        tab: InspectorTab::Overview,
                                    },
                                );
                            })
                            .build(k),
                    ),
            );
        }
    }

    let mut tips_card = card_shell(theme).grow(1.0).min_w(260.0).child(
        text(tr(lang, "what_if.mitigations"))
            .font(theme.ty_section)
            .color(k.c.text_base),
    );
    for (idx, tip) in report.mitigation_tips.iter().enumerate() {
        tips_card = tips_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    el().size(6.0, 6.0)
                        .mt(5.0)
                        .radius(3.0)
                        .fill(v_colors.fg)
                        .shrink_by(0.0)
                        .a11y_hidden(),
                )
                .child(
                    text(tip.clone())
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .key(format!("what-if-tip-{idx}")),
        );
    }

    wrapper = wrapper.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .flex_wrap()
            .shrink()
            .child(affected_card)
            .child(tips_card),
    );

    wrapper
}

fn render_dimension_card(dim: &WhatIfDimensionDelta, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let vc = verdict_colors(dim.verdict, theme);

    let mut card = col()
        .key(format!("what-if-dim-{:?}", dim.dimension))
        .grow(1.0)
        .shrink()
        .min_w(260.0)
        .padding(10.0)
        .gap(5.0)
        .radius(6.0)
        .fill(k.c.layer_01)
        .border(1.0, vc.border)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(dim.title.clone())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(status_pill(dim.verdict.label(), vc, theme)),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(chip_pill(&format!("Before: {}", dim.before_summary), theme))
                .child(chip_pill(&format!("After: {}", dim.after_summary), theme)),
        );

    for f in dim.findings.iter().take(3) {
        card = card.child(
            text(format!("• {f}"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    card
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let action_toggle = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(mode_btn(
            tr(lang, "what_if.action_apply"),
            WhatIfActionMode::Apply,
            gui.what_if_ui.action_mode == WhatIfActionMode::Apply,
            theme,
            dispatch,
        ))
        .child(mode_btn(
            tr(lang, "what_if.action_scale"),
            WhatIfActionMode::Scale,
            gui.what_if_ui.action_mode == WhatIfActionMode::Scale,
            theme,
            dispatch,
        ))
        .child(mode_btn(
            tr(lang, "what_if.action_delete"),
            WhatIfActionMode::Delete,
            gui.what_if_ui.action_mode == WhatIfActionMode::Delete,
            theme,
            dispatch,
        ))
        .child(
            Button::new(tr(lang, "what_if.run"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunWhatIfSimulation);
                })
                .build(k)
                .key("what-if-run-btn"),
        );

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    // Quick Simulation Presets Row
    let mut presets_row = row()
        .key("what-if-presets-row")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text("Quick Scenarios:")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            Button::new("Risky Privileged + Ingress")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    s.gui_mut().widgets.what_if_yaml_edit.text =
                        clustivo_core::DEFAULT_WHAT_IF_RISKY_YAML.to_owned();
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetWhatIfActionMode(WhatIfActionMode::Apply),
                    );
                    dispatch(s, tx, GuiAction::RunWhatIfSimulation);
                })
                .build(k)
                .key("what-if-preset-risky"),
        )
        .child(
            Button::new("Safe Hardened Deploy")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    s.gui_mut().widgets.what_if_yaml_edit.text = SAFE_HARDENED_YAML.to_owned();
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetWhatIfActionMode(WhatIfActionMode::Apply),
                    );
                    dispatch(s, tx, GuiAction::RunWhatIfSimulation);
                })
                .build(k)
                .key("what-if-preset-safe"),
        );

    // Find first Deployment and first NetworkPolicy in active cluster for 1-click Scale/Delete scenarios
    let candidate_targets = collect_what_if_targets(ctx);
    if let Some(first_deploy) = candidate_targets
        .iter()
        .find(|k| k.kind.kind.eq_ignore_ascii_case("Deployment"))
        .cloned()
    {
        presets_row = presets_row.child(
            Button::new(format!("Scale {} -> 0", first_deploy.name))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetWhatIfActionMode(WhatIfActionMode::Scale),
                    );
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectWhatIfTarget(Some(first_deploy.clone())),
                    );
                    dispatch(s, tx, GuiAction::SetWhatIfScaleReplicas(0));
                    dispatch(s, tx, GuiAction::RunWhatIfSimulation);
                })
                .build(k)
                .key("what-if-preset-scale0"),
        );
    }
    if let Some(first_np) = candidate_targets
        .iter()
        .find(|k| k.kind.kind.eq_ignore_ascii_case("NetworkPolicy"))
        .cloned()
    {
        presets_row = presets_row.child(
            Button::new(format!("Delete NetPol {}", first_np.name))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetWhatIfActionMode(WhatIfActionMode::Delete),
                    );
                    dispatch(s, tx, GuiAction::SelectWhatIfTarget(Some(first_np.clone())));
                    dispatch(s, tx, GuiAction::RunWhatIfSimulation);
                })
                .build(k)
                .key("what-if-preset-del-np"),
        );
    }

    // Input Card: YAML editor (Apply) or Resource Picker + Replicas Stepper (Scale/Delete)
    let input_card = match gui.what_if_ui.action_mode {
        WhatIfActionMode::Apply => card_shell(theme)
            .key("what-if-input-card")
            .child(presets_row)
            .child(
                CodeEditor::new(&gui.widgets.what_if_yaml_edit)
                    .language("yaml")
                    .line_numbers(true)
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.what_if_yaml_edit)
                    .build(k)
                    .label("What-If YAML Manifest")
                    .key("what-if-yaml-editor")
                    .w_full()
                    .h(148.0)
                    .min_w(0.0),
            ),
        WhatIfActionMode::Scale | WhatIfActionMode::Delete => {
            let mut target_pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            for tk in candidate_targets.iter().take(8) {
                let selected = gui
                    .what_if_ui
                    .selected_target
                    .as_ref()
                    .is_some_and(|cur| cur == tk);
                let tk_click = tk.clone();
                target_pills = target_pills.child(
                    Button::new(format!("{}/{}", tk.kind.kind, tk.name))
                        .variant(if selected {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectWhatIfTarget(Some(tk_click.clone())));
                        })
                        .build(k),
                );
            }

            let mut card = card_shell(theme)
                .key("what-if-input-card")
                .child(presets_row)
                .child(
                    text("Target Cluster Resource:")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(target_pills);

            if gui.what_if_ui.action_mode == WhatIfActionMode::Scale {
                let cur_rep = gui.what_if_ui.scale_replicas;
                card = card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .shrink()
                        .child(
                            text("Simulated Replicas:")
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(
                            Button::new("-")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    let next = (s.gui().what_if_ui.scale_replicas - 1).max(0);
                                    dispatch(s, tx, GuiAction::SetWhatIfScaleReplicas(next));
                                })
                                .build(k)
                                .key("what-if-rep-dec"),
                        )
                        .child(
                            text(cur_rep.to_string())
                                .font(theme.ty_page_title)
                                .color(k.c.text_base),
                        )
                        .child(
                            Button::new("+")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    let next = (s.gui().what_if_ui.scale_replicas + 1).min(50);
                                    dispatch(s, tx, GuiAction::SetWhatIfScaleReplicas(next));
                                })
                                .build(k)
                                .key("what-if-rep-inc"),
                        ),
                );
            }
            card
        }
    };

    body = body.child(input_card);

    if let Some(report) = gui
        .active_cluster_state()
        .and_then(|c| c.what_if_report.as_ref())
    {
        body = body.child(render_what_if_card(report, ctx));
    } else {
        body = body.child(empty_state(
            "Ready to simulate pre-flight impact",
            "Paste a Kubernetes YAML manifest or choose a cluster resource above, then click Run Simulation.",
            theme,
        ));
    }

    let scrolled = col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
        .scroll_bar(k);

    col()
        .key("what-if-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(14.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "nav.what_if"),
            tr(lang, "what_if.subtitle"),
            Some(action_toggle),
            theme,
        ))
        .child(scrolled)
}

fn mode_btn<S: GuiHost>(
    label: &str,
    mode: WhatIfActionMode,
    active: bool,
    theme: &ClustivoTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetWhatIfActionMode(mode));
        })
        .build(k)
        .key(format!("what-if-mode-{mode:?}"))
}

fn collect_what_if_targets<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> Vec<ObjectKey> {
    let Some(cs) = ctx.gui.active_cluster_state() else {
        return Vec::new();
    };
    let mut buckets: [Vec<ObjectKey>; 5] = Default::default();
    for recs in cs.resources_by_kind.values() {
        for r in recs {
            let slot = if r.key.kind.kind.eq_ignore_ascii_case("Deployment") {
                0
            } else if r.key.kind.kind.eq_ignore_ascii_case("StatefulSet") {
                1
            } else if r.key.kind.kind.eq_ignore_ascii_case("NetworkPolicy") {
                2
            } else if r.key.kind.kind.eq_ignore_ascii_case("PodDisruptionBudget") {
                3
            } else if r.key.kind.kind.eq_ignore_ascii_case("Service") {
                4
            } else {
                continue;
            };
            buckets[slot].push(r.key.clone());
        }
    }
    let mut out = Vec::with_capacity(buckets.iter().map(Vec::len).sum());
    for b in buckets {
        out.extend(b);
    }
    out
}

/// Converts current UI mode + replicas into a [`WhatIfAction`].
#[must_use]
pub const fn action_from_ui_mode(mode: WhatIfActionMode, replicas: i32) -> WhatIfAction {
    match mode {
        WhatIfActionMode::Apply => WhatIfAction::Apply,
        WhatIfActionMode::Scale => WhatIfAction::Scale { replicas },
        WhatIfActionMode::Delete => WhatIfAction::Delete,
    }
}

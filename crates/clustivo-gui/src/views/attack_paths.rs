//! Agentless DevSec Attack Path & Toxic Combination Graph View (`F-20.4`, `:attackpaths`).
//!
//! Displays ranked Entrypoint -> Workload -> Pivot -> Crown Jewel chain cards with risk score
//! gauge, `ActiveRuntimeAlert` (`F-23.8`) boost badge, remediation tips, and 1-click DevSec
//! Topology Overlay jump.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    AttackPathChain, AttackPathRiskTag, ClusterConnectionState, SecuritySeverity,
    TopologyOverlayMode,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_SECURITY;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider, score_ring};

fn risk_tag_label(lang: clustivo_types::Language, tag: AttackPathRiskTag) -> &'static str {
    match tag {
        AttackPathRiskTag::PublicEntrypoint => tr(lang, "attack_paths.public_entrypoint"),
        AttackPathRiskTag::HostEscape => tr(lang, "attack_paths.tag_host_escape"),
        AttackPathRiskTag::PrivilegedSa => tr(lang, "attack_paths.tag_privileged_sa"),
        AttackPathRiskTag::ClusterEscalation => tr(lang, "attack_paths.tag_cluster_escalation"),
        AttackPathRiskTag::SecretReadAccess => tr(lang, "attack_paths.tag_secret_read"),
        AttackPathRiskTag::CloudIamRole => tr(lang, "attack_paths.tag_cloud_iam"),
        AttackPathRiskTag::NoEgressNetPol => tr(lang, "attack_paths.tag_no_egress_netpol"),
        AttackPathRiskTag::CriticalCve => tr(lang, "attack_paths.tag_critical_cve"),
        AttackPathRiskTag::ActiveRuntimeAlert => tr(lang, "runtime_sec.active_alert_badge"),
    }
}

fn severity_colors(sev: SecuritySeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        SecuritySeverity::Critical | SecuritySeverity::High => theme.k8s.failed,
        SecuritySeverity::Medium => theme.k8s.pending,
        SecuritySeverity::Low => theme.kit.c.info,
        SecuritySeverity::Unknown => theme.k8s.neutral,
    }
}

fn severity_glyph(sev: SecuritySeverity) -> StatusGlyph {
    match sev {
        SecuritySeverity::Critical | SecuritySeverity::High => StatusGlyph::Diamond,
        SecuritySeverity::Medium => StatusGlyph::Triangle,
        SecuritySeverity::Low => StatusGlyph::CirclePartial,
        SecuritySeverity::Unknown => StatusGlyph::CircleDashed,
    }
}

fn severity_label(lang: clustivo_types::Language, sev: SecuritySeverity) -> &'static str {
    match sev {
        SecuritySeverity::Critical => tr(lang, "rca.step_critical"),
        SecuritySeverity::High => tr(lang, "security.kpi_high"),
        SecuritySeverity::Medium => tr(lang, "security.sev_medium"),
        SecuritySeverity::Low => tr(lang, "security.sev_low"),
        SecuritySeverity::Unknown => tr(lang, "inspector.conditions.state_unknown"),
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
            dispatch(s, tx, GuiAction::AnalyzeAttackPaths);
        })
        .build(k)
        .key("attack-paths-refresh-btn");

    let mut root = col()
        .key("view-attack-paths")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "attack_paths.title"),
            tr(lang, "attack_paths.nav"),
            Some(&ICON_SECURITY),
            Some(refresh_btn),
            theme,
        ));

    let is_connecting = gui.active_cluster_state().is_some_and(|cs| {
        matches!(
            cs.entry.connection_state,
            ClusterConnectionState::Connecting
        )
    });
    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.attack_paths.as_ref())
    else {
        if is_connecting {
            return root.child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr(lang, "attack_paths.loading"),
            ));
        }
        return root.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "attack_paths.title"),
            tr(lang, "attack_paths.empty"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::AnalyzeAttackPaths);
            }),
        ));
    };

    let critical_or_high = report
        .chains
        .iter()
        .filter(|c| {
            matches!(
                c.severity,
                SecuritySeverity::Critical | SecuritySeverity::High
            )
        })
        .count();
    let runtime_boosted = report
        .chains
        .iter()
        .filter(|c| c.risk_tags.contains(&AttackPathRiskTag::ActiveRuntimeAlert))
        .count();

    let topo_jump_btn = Button::new(tr(lang, "attack_paths.devsec_overlay"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SetTopologyOverlayMode(TopologyOverlayMode::DevSecAttackSurface),
            );
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
        })
        .build(k)
        .key("attack-paths-topology-jump-btn");

    let chains_s = report.chains.len().to_string();
    let crit_high_s = critical_or_high.to_string();
    let runtime_s = runtime_boosted.to_string();
    let summary_bar = card_shell(theme)
        .key("attack-paths-summary-card")
        .gap(8.0)
        .child(
            kpi_strip(
                &[
                    KpiItem {
                        key: "attack-paths-kpi-chains",
                        label: tr(lang, "attack_paths.kpi_chains"),
                        value: &chains_s,
                        value_color: Some(k.c.text_base),
                        active: false,
                    },
                    KpiItem {
                        key: "attack-paths-kpi-critical",
                        label: tr(lang, "security.kpi_critical_high"),
                        value: &crit_high_s,
                        value_color: Some(if critical_or_high > 0 {
                            theme.k8s.failed.fg
                        } else {
                            theme.k8s.running.fg
                        }),
                        active: false,
                    },
                    KpiItem {
                        key: "attack-paths-kpi-runtime",
                        label: tr(lang, "runtime_sec.active_alert_badge"),
                        value: &runtime_s,
                        value_color: Some(if runtime_boosted > 0 {
                            theme.k8s.failed.fg
                        } else {
                            theme.k8s.neutral.fg
                        }),
                        active: false,
                    },
                ],
                theme,
            )
            .key("attack-paths-kpi-strip"),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(ds_status_pill(
                    &tr_fmt(
                        lang,
                        "attack_paths.critical_high_count",
                        &[("count", &crit_high_s)],
                    ),
                    if critical_or_high > 0 {
                        StatusGlyph::Diamond
                    } else {
                        StatusGlyph::CircleFilled
                    },
                    if critical_or_high > 0 {
                        theme.k8s.failed
                    } else {
                        theme.k8s.running
                    },
                    theme,
                ))
                .child(ds_status_pill(
                    &format!(
                        "{}: {runtime_boosted}",
                        tr(lang, "runtime_sec.active_alert_badge")
                    ),
                    if runtime_boosted > 0 {
                        StatusGlyph::Diamond
                    } else {
                        StatusGlyph::CircleDashed
                    },
                    if runtime_boosted > 0 {
                        theme.k8s.failed
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                ))
                .child(spacer())
                .child(topo_jump_btn),
        );
    root = root.child(summary_bar);

    if report.chains.is_empty() {
        return root.child(empty_state_with_action(
            Some(&ICON_SECURITY),
            tr(lang, "attack_paths.title"),
            tr(lang, "attack_paths.empty"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::AnalyzeAttackPaths);
            }),
        ));
    }

    let mut list_col = col()
        .key("attack-paths-chain-list")
        .w_full()
        .min_w(0.0)
        .gap(10.0);
    for (idx, chain) in report.chains.iter().enumerate() {
        list_col = list_col.child(render_chain_card(chain, idx, ctx));
    }

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list_col)
            .scroll_bar(k),
    )
}

fn render_chain_card<S: GuiHost>(
    chain: &AttackPathChain,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let sev_colors = severity_colors(chain.severity, theme);
    let has_runtime_boost = chain
        .risk_tags
        .contains(&AttackPathRiskTag::ActiveRuntimeAlert);

    let mut header_row = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(score_ring(
            (chain.score as f32 / 100.0).clamp(0.0, 1.0),
            24.0,
            sev_colors.fg,
            k.c.text_muted,
            tr(lang, "attack_paths.score"),
        ))
        .child(
            text(format!(
                "{}: {}/100",
                tr(lang, "attack_paths.score"),
                chain.score
            ))
            .font(k.ty.small_medium)
            .color(sev_colors.fg)
            .truncate()
            .shrink()
            .min_w(0.0),
        )
        .child(ds_status_pill(
            severity_label(lang, chain.severity),
            severity_glyph(chain.severity),
            sev_colors,
            theme,
        ));

    if has_runtime_boost {
        header_row = header_row.child(ds_status_pill(
            &format!(
                "{} • {}",
                tr(lang, "runtime_sec.active_alert_badge"),
                tr(lang, "runtime_sec.attack_path_boost")
            ),
            StatusGlyph::Diamond,
            theme.k8s.failed,
            theme,
        ));
    }

    // Visual hop chain: Entrypoint -> Workload -> Pivot -> Crown Jewel
    let mut hops_row = row()
        .key(format!("attack-path-hops-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    let hop_count = chain.hops.len();
    for (hop_idx, hop) in chain.hops.iter().enumerate() {
        let role_tag = if hop_idx == 0 {
            tr(lang, "attack_paths.role_entrypoint")
        } else if hop_idx + 1 == hop_count {
            tr(lang, "attack_paths.role_crown_jewel")
        } else if hop_idx == 1 {
            tr(lang, "attack_paths.role_workload")
        } else {
            tr(lang, "attack_paths.role_pivot")
        };
        let hop_key = hop.clone();
        hops_row = hops_row.child(
            Button::new(format!("{role_tag}: {}:{}", hop.kind.kind, hop.name))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenInspector {
                            key: hop_key.clone(),
                            tab: InspectorTab::Overview,
                        },
                    );
                })
                .build(k),
        );
        if hop_idx + 1 < hop_count {
            hops_row = hops_row.child(
                text("→")
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .shrink_by(0.0),
            );
        }
    }

    // Risk tags chips
    let mut tags_row = row()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for tag in &chain.risk_tags {
        tags_row = tags_row.child(chip_pill(risk_tag_label(lang, *tag), theme));
    }

    card_shell(theme)
        .key(format!("attack-path-chain-{idx}"))
        .border(
            1.0,
            if has_runtime_boost {
                theme.k8s.failed.border
            } else {
                k.c.border_weak
            },
        )
        .child(header_row)
        .child(hops_row)
        .child(tags_row)
        .child(
            text(chain.summary.clone())
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(h_divider(k.c.border_weak))
        .child(
            text(format!(
                "{}: {}",
                tr(lang, "attack_paths.remediation"),
                chain.remediation
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        )
}

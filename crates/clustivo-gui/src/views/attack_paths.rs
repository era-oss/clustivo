//! Agentless DevSec Attack Path & Toxic Combination Graph View (`F-20.4`, `:attackpaths`).
//!
//! Displays ranked Entrypoint -> Workload -> Pivot -> Crown Jewel chain cards with risk score
//! gauge, `ActiveRuntimeAlert` (`F-23.8`) boost badge, remediation tips, and 1-click DevSec
//! Topology Overlay jump.

use clustivo_i18n::tr;
use clustivo_types::{AttackPathChain, AttackPathRiskTag, SecuritySeverity, TopologyOverlayMode};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, score_ring, status_pill,
    view_header,
};

fn risk_tag_label(lang: clustivo_types::Language, tag: AttackPathRiskTag) -> &'static str {
    match tag {
        AttackPathRiskTag::PublicEntrypoint => tr(lang, "attack_paths.public_entrypoint"),
        AttackPathRiskTag::HostEscape => "Host Escape",
        AttackPathRiskTag::PrivilegedSa => "Privileged SA",
        AttackPathRiskTag::ClusterEscalation => "Cluster Escalation",
        AttackPathRiskTag::SecretReadAccess => "Secret Read Access",
        AttackPathRiskTag::CloudIamRole => "Cloud IAM Role",
        AttackPathRiskTag::NoEgressNetPol => "No Egress NetPol",
        AttackPathRiskTag::CriticalCve => "Critical CVE",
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

fn severity_label(sev: SecuritySeverity) -> &'static str {
    match sev {
        SecuritySeverity::Critical => "Critical",
        SecuritySeverity::High => "High",
        SecuritySeverity::Medium => "Medium",
        SecuritySeverity::Low => "Low",
        SecuritySeverity::Unknown => "Unknown",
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
        .child(view_header(
            tr(lang, "attack_paths.title"),
            tr(lang, "attack_paths.nav"),
            Some(refresh_btn),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.attack_paths.as_ref())
    else {
        return root.child(empty_state(
            tr(lang, "attack_paths.title"),
            tr(lang, "attack_paths.empty"),
            theme,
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SetTopologyOverlayMode(TopologyOverlayMode::DevSecAttackSurface),
            );
            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Topology));
        })
        .build(k)
        .key("attack-paths-topology-jump-btn");

    let summary_bar = card_shell(theme).key("attack-paths-summary-card").child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(chip_pill(
                &format!("Chains: {}", report.chains.len()),
                theme,
            ))
            .child(status_pill(
                &format!("Critical/High: {critical_or_high}"),
                if critical_or_high > 0 {
                    theme.k8s.failed
                } else {
                    theme.k8s.running
                },
                theme,
            ))
            .child(status_pill(
                &format!(
                    "{}: {runtime_boosted}",
                    tr(lang, "runtime_sec.active_alert_badge")
                ),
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
        return root.child(empty_state(
            tr(lang, "attack_paths.title"),
            tr(lang, "attack_paths.empty"),
            theme,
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
        .child(status_pill(
            severity_label(chain.severity),
            sev_colors,
            theme,
        ));

    if has_runtime_boost {
        header_row = header_row.child(status_pill(
            &format!(
                "{} • {}",
                tr(lang, "runtime_sec.active_alert_badge"),
                tr(lang, "runtime_sec.attack_path_boost")
            ),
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
            "Entrypoint"
        } else if hop_idx + 1 == hop_count {
            "Crown Jewel"
        } else if hop_idx == 1 {
            "Workload"
        } else {
            "Pivot"
        };
        let hop_key = hop.clone();
        hops_row = hops_row.child(
            Button::new(format!("{role_tag}: {}:{}", hop.kind.kind, hop.name))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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

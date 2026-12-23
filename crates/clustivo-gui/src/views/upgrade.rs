//! Offline Kubernetes Upgrade Readiness & API-Deprecation Scanner (`F-13.4`).

use clustivo_i18n::tr;
use clustivo_types::{HealthLevel, UpgradeSeverity};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::correlation::resolve_node_key;
use crate::host::GuiHost;
use crate::state::{GuiAction, InspectorTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, resource_ego_map_button,
    resource_jump_chip, status_pill, view_header,
};

const TARGET_VERSIONS: [&str; 5] = ["1.32", "1.33", "1.34", "1.35", "1.36"];

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let target_ver = gui.upgrade_target_version.clone();
    let report = gui
        .active_cluster_state()
        .and_then(|c| c.upgrade_report.as_ref());

    let trailing = Button::new(tr(lang, "upgrade.run_scan"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RunUpgradeScan(target_ver.clone()));
        })
        .build(k);

    let header = view_header(
        tr(lang, "upgrade.title"),
        "Offline API deprecation matrix, kubelet version skew & PDB/single-replica drain blockers",
        Some(trailing),
        theme,
    );

    let mut ver_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "upgrade.target_version")))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
    for v in TARGET_VERSIONS {
        let active = gui.upgrade_target_version == v;
        ver_bar = ver_bar.child(
            Button::new(format!("v{v}"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetUpgradeTargetVersion(v.to_owned()));
                })
                .build(k),
        );
    }

    let body_content = if let Some(rep) = report {
        let removed_count = rep
            .findings
            .iter()
            .filter(|f| f.severity == UpgradeSeverity::Removed)
            .count();
        let deprecated_count = rep
            .findings
            .iter()
            .filter(|f| f.severity == UpgradeSeverity::Deprecated)
            .count();
        let drain_blockers = rep
            .findings
            .iter()
            .filter(|f| f.severity == UpgradeSeverity::DrainBlocker)
            .count();

        let mut list = col().w_full().min_w(0.0).gap(10.0).child(
            card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        if rep.ready {
                            tr(lang, "upgrade.ready")
                        } else {
                            tr(lang, "upgrade.blocked")
                        },
                        if rep.ready {
                            theme.k8s.running
                        } else {
                            theme.k8s.failed
                        },
                        theme,
                    ))
                    .child(chip_pill(
                        &format!("{} -> {}", rep.current_version, rep.target_version),
                        theme,
                    ))
                    .child(status_pill(
                        &format!("{}: {removed_count}", tr(lang, "upgrade.api_removed")),
                        theme.k8s.failed,
                        theme,
                    ))
                    .child(status_pill(
                        &format!("{}: {deprecated_count}", tr(lang, "upgrade.api_deprecated")),
                        theme.k8s.pending,
                        theme,
                    ))
                    .child(status_pill(
                        &format!("Drain Blockers {drain_blockers}"),
                        if drain_blockers > 0 {
                            theme.k8s.failed
                        } else {
                            theme.k8s.running
                        },
                        theme,
                    )),
            ),
        );

        if !rep.kubelet_skew_nodes.is_empty() {
            let mut skew_pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
            for (n_idx, (node, ver)) in rep.kubelet_skew_nodes.iter().enumerate() {
                let node_key = resolve_node_key(gui, &rep.cluster_id, node);
                skew_pills = skew_pills.child(resource_jump_chip(
                    &format!("{node}: {ver}"),
                    node_key,
                    InspectorTab::Overview,
                    format!("upgrade-skew-node-{n_idx}"),
                    ctx,
                ));
            }
            list = list.child(
                card_shell(theme)
                    .gap(6.0)
                    .child(
                        text(tr(lang, "upgrade.kubelet_skew"))
                            .font(theme.ty_section)
                            .color(k.c.text_base),
                    )
                    .child(skew_pills),
            );
        }

        for (f_idx, f) in rep.findings.iter().enumerate() {
            let health = match f.severity {
                UpgradeSeverity::Removed | UpgradeSeverity::DrainBlocker => HealthLevel::Error,
                UpgradeSeverity::Deprecated | UpgradeSeverity::SkewWarning => HealthLevel::Warning,
            };
            let sev_label = match f.severity {
                UpgradeSeverity::Removed => "REMOVED",
                UpgradeSeverity::Deprecated => "DEPRECATED",
                UpgradeSeverity::SkewWarning => "SKEW",
                UpgradeSeverity::DrainBlocker => "DRAIN BLOCKER",
            };
            let mut finding_header = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    sev_label,
                    theme.status_colors(sev_label, health),
                    theme,
                ))
                .child(chip_pill(&f.api_version, theme))
                .child(if let Some(repl) = &f.replacement_api {
                    chip_pill(&format!("use {repl}"), theme)
                } else {
                    chip_pill("no replacement", theme)
                })
                .child(
                    text(f.message.clone())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(140.0),
                );
            if let Some(obj_key) = &f.object_key {
                finding_header = finding_header
                    .child(resource_jump_chip(
                        &obj_key.display_qualified(),
                        obj_key.clone(),
                        InspectorTab::Overview,
                        format!("upgrade-finding-inspect-{f_idx}"),
                        ctx,
                    ))
                    .child(resource_jump_chip(
                        "YAML",
                        obj_key.clone(),
                        InspectorTab::Yaml,
                        format!("upgrade-finding-yaml-{f_idx}"),
                        ctx,
                    ))
                    .child(resource_ego_map_button(
                        obj_key.clone(),
                        format!("upgrade-finding-ego-{f_idx}"),
                        ctx,
                    ));
            }
            list = list.child(
                card_shell(theme)
                    .key(format!("upgrade-finding-{f_idx}"))
                    .gap(5.0)
                    .child(finding_header)
                    .child(
                        text(f.remediation.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
        list
    } else {
        empty_state(
            "No Upgrade Scan Run Yet",
            "Choose a target Kubernetes version above and click Scan Cluster.",
            theme,
        )
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(ver_bar)
        .child(h_divider(k.c.border_weak))
        .child(body_content);

    col()
        .key("upgrade-view")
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

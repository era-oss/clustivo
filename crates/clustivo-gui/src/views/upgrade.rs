//! Offline Kubernetes Upgrade Readiness & API-Deprecation Scanner route hook (`F-13.4`).
//! Initial functional view provided by Track R1-E1; expanded in Track R1-E2.

use clustivo_i18n::tr;
use clustivo_types::{HealthLevel, UpgradeSeverity};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let report = gui
        .active_cluster_state()
        .and_then(|c| c.upgrade_report.as_ref());

    let trailing = Button::new(tr(lang, "upgrade.run_scan"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RunUpgradeScan("1.34".to_owned()));
        })
        .build(k);

    let header = view_header(
        tr(lang, "upgrade.title"),
        "Offline API deprecation, kubelet version skew & PDB drain blocker check",
        Some(trailing),
        theme,
    );

    let body_content = if let Some(rep) = report {
        let mut list = col().w_full().min_w(0.0).gap(10.0).child(
            card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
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
                    .child(chip_pill(
                        &format!("{} findings", rep.findings.len()),
                        theme,
                    )),
            ),
        );
        for f in &rep.findings {
            let health = match f.severity {
                UpgradeSeverity::Removed | UpgradeSeverity::DrainBlocker => HealthLevel::Error,
                UpgradeSeverity::Deprecated | UpgradeSeverity::SkewWarning => HealthLevel::Warning,
            };
            list = list.child(
                card_shell(theme)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .center_y()
                            .child(status_pill(
                                &f.api_version,
                                theme.status_colors(&f.api_version, health),
                                theme,
                            ))
                            .child(
                                text(f.message.clone())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    )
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
            "Click Scan Cluster to inspect deprecated APIs and kubelet skew offline.",
            theme,
        )
    };

    let body = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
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

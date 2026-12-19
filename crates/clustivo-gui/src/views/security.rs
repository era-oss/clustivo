//! Security & Trivy Center route hook (`F-13.6`, `F-13.5`, `F-13.7`).
//! Initial functional view provided by Track R1-E1; expanded in Track R1-E2.

use clustivo_i18n::tr;
use clustivo_types::HealthLevel;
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
    let reports = gui
        .active_cluster_state()
        .map(|c| c.security_reports.as_slice())
        .unwrap_or(&[]);

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new(tr(lang, "security.run_trivy"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RunSecurityScan);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "security.export_sarif"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ExportSanitizer { sarif: true });
                })
                .build(k),
        );

    let header = view_header(
        tr(lang, "security.title"),
        "Local Trivy CLI scans, Trivy Operator CRDs, Cloud IAM & Policy Packs",
        Some(trailing),
        theme,
    );

    let body_content = if reports.is_empty() {
        empty_state(
            "No Security Reports Loaded",
            "Click Run Trivy Scan or connect to a cluster with Trivy Operator CRDs.",
            theme,
        )
    } else {
        let mut list = col().w_full().min_w(0.0).gap(10.0);
        for rep in reports {
            let health = if rep.critical > 0 {
                HealthLevel::Error
            } else if rep.high > 0 {
                HealthLevel::Warning
            } else {
                HealthLevel::Healthy
            };
            list = list.child(
                card_shell(theme).child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            text(rep.resource_name.clone())
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(status_pill(
                            &format!("CRIT {}", rep.critical),
                            theme.status_colors("Error", health),
                            theme,
                        ))
                        .child(chip_pill(&format!("HIGH {}", rep.high), theme))
                        .child(chip_pill(&format!("MED {}", rep.medium), theme)),
                ),
            );
        }
        list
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
        .key("security-view")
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

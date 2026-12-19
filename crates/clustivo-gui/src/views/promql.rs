//! Interactive PromQL Metrics Explorer & Prometheus Alerts route hook (`F-10.7`, `F-10.5`).
//! Initial functional workbench provided by Track R1-E1; expanded with charts & snippets in Track R1-E2.

use clustivo_i18n::tr;
use clustivo_types::HealthLevel;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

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
    let cs = gui.active_cluster_state();

    let header = view_header(
        tr(lang, "promql.title"),
        "Ad-hoc PromQL queries over K8s API Service Proxy or external Prometheus/Mimir",
        None,
        theme,
    );

    let query_input = TextInput::new(&gui.widgets.promql_query_edit)
        .placeholder("up or sum(rate(container_cpu_usage_seconds_total[5m]))")
        .label("PromQL Expression")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.promql_query_edit)
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            let q = s.gui().widgets.promql_query_edit.text.clone();
            dispatch(s, tx, GuiAction::RunPromQlQuery(q));
        })
        .build(k)
        .grow(1.0)
        .min_w(200.0);

    let query_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(query_input)
        .child(
            Button::new(tr(lang, "promql.run"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let q = s.gui().widgets.promql_query_edit.text.clone();
                    dispatch(s, tx, GuiAction::RunPromQlQuery(q));
                })
                .build(k),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(14.0)
        .gap(12.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(query_bar);

    if let Some(res) = cs.and_then(|c| c.promql_result.as_ref()) {
        let mut res_card = card_shell(theme).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(format!("Result ({} series)", res.series.len()))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(chip_pill(
                    if res.empty_samples {
                        "0 samples"
                    } else {
                        "live"
                    },
                    theme,
                )),
        );
        if let Some(warn) = &res.warning {
            res_card = res_card.child(
                text(warn.clone())
                    .font(k.ty.small)
                    .color(theme.k8s.pending.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        if res.series.is_empty() {
            res_card = res_card.child(
                text(tr(lang, "promql.empty_samples"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for s in res.series.iter().take(20) {
                let val = s
                    .points
                    .last()
                    .map(|pt| format!("{:.3}", pt.value))
                    .unwrap_or_else(|| "—".to_owned());
                res_card = res_card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .child(
                            text(s.label.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(chip_pill(&val, theme)),
                );
            }
        }
        content = content.child(res_card);
    } else {
        content = content.child(empty_state(
            "Run a PromQL Query",
            "Enter an instant or range PromQL expression above and click Run Query.",
            theme,
        ));
    }

    if let Some(alerts) = cs.map(|c| &c.prometheus_alerts)
        && !alerts.is_empty()
    {
        let mut alerts_card = card_shell(theme).child(
            text(tr(lang, "alerts.title"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        );
        for a in alerts.iter().take(15) {
            alerts_card = alerts_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(status_pill(
                        &a.name,
                        theme.status_colors(&a.severity, HealthLevel::Warning),
                        theme,
                    ))
                    .child(
                        text(a.summary.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }
        content = content.child(alerts_card);
    }

    col()
        .key("promql-view")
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

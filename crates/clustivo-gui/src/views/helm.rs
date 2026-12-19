//! Native Helm v3 Releases & GitOps view (Track F upgradeable module).

use clustivo_i18n::tr;
use clustivo_types::HealthLevel;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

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
            tr(lang, "nav.helm"),
            "Zero-CLI native Helm v3 secret/configmap decoder with revision diffs",
            Some(refresh_btn),
            theme,
        ));

    let Some(cs) = gui.active_cluster_state() else {
        return content.child(empty_state(
            tr(lang, "nav.helm"),
            "Connect to a cluster to inspect Helm v3 releases.",
            theme,
        ));
    };

    if cs.helm_releases.is_empty() {
        return content.child(empty_state(
            "No Helm v3 Releases Found",
            "Click Refresh or press `:helm` to scan sh.helm.release.v1.* Secrets.",
            theme,
        ));
    }

    for rel in &cs.helm_releases {
        let ns_inspect = rel.namespace.clone();
        let name_inspect = rel.name.clone();
        let rev = rel.revision;
        let ns_diff = rel.namespace.clone();
        let name_diff = rel.name.clone();
        let colors = theme.status_colors(&rel.status, HealthLevel::Healthy);

        let mut row_card = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                col()
                    .grow(1.0)
                    .min_w(140.0)
                    .child(
                        text(format!("{}/{}", rel.namespace, rel.name))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(format!(
                            "{}-{} (app {})",
                            rel.chart_name, rel.chart_version, rel.app_version
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                    ),
            )
            .child(chip_pill(&format!("rev {rev}"), theme))
            .child(status_pill(&rel.status, colors, theme))
            .child(spacer())
            .child(
                Button::new("Inspect")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::InspectHelmRelease {
                                namespace: ns_inspect.clone(),
                                name: name_inspect.clone(),
                                revision: rev,
                            },
                        );
                    })
                    .build(k),
            );
        if rev > 1 {
            row_card = row_card.child(
                Button::new(tr(lang, "helm.diff_revisions"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::DiffHelmRevisions {
                                namespace: ns_diff.clone(),
                                name: name_diff.clone(),
                                from_rev: rev - 1,
                                to_rev: rev,
                            },
                        );
                    })
                    .build(k),
            );
        }
        content = content.child(card_shell(theme).child(row_card));
    }

    if let Some(detail) = &cs.helm_detail {
        content = content.child(
            card_shell(theme)
                .child(
                    text(format!(
                        "{} (rev {}) — {}",
                        detail.summary.name,
                        detail.summary.revision,
                        tr(lang, "helm.values")
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
                )
                .child(
                    CodeView::new(&detail.computed_values_yaml)
                        .language("yaml")
                        .line_numbers(true)
                        .build(k),
                ),
        );
    }

    col()
        .key("helm-view")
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

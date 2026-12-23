//! Container Image & Helm Chart Inventory view (`F-21.1`, `:images`).
//!
//! Offline-first inventory of container images and correlated Helm releases across the active
//! cluster, flagging mutable tags (`:latest`, untagged), missing digests, tag skew across the
//! same repository, and opt-in upstream freshness checks.

use clustivo_i18n::tr;
use clustivo_types::{ImageUsageRole, ResourceKindRef};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::correlation::build_image_pod_filter;
use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, resource_jump_chip, status_pill, view_header,
};

fn role_label(role: ImageUsageRole) -> &'static str {
    match role {
        ImageUsageRole::Container => "container",
        ImageUsageRole::InitContainer => "init",
        ImageUsageRole::EphemeralContainer => "ephemeral",
        ImageUsageRole::Sidecar => "sidecar",
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let trailing = row()
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            Button::new("Refresh Inventory")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::BuildImageInventory);
                })
                .build(k)
                .key("images-refresh-btn"),
        )
        .child(
            Button::new(tr(lang, "images.check_freshness"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CheckOutdatedImagesAndCharts);
                })
                .build(k)
                .key("images-check-freshness-btn"),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "images.title"),
            tr(lang, "images.offline_note"),
            Some(trailing),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|c| c.image_inventory.as_ref())
    else {
        return col()
            .key("images-view")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content.child(empty_state(
                tr(lang, "images.title"),
                "Click `Refresh Inventory` or run `:images` to scan container images and Helm charts offline.",
                theme,
            )))
            .scroll_bar(k);
    };

    // KPI strip
    let kpis = row()
        .key("images-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(kpi_card(
            "UNIQUE IMAGES",
            &report.unique_images.to_string(),
            k.c.info.fg,
            theme,
        ))
        .child(kpi_card(
            "POD REFS",
            &report.total_pod_refs.to_string(),
            k.c.text_base,
            theme,
        ))
        .child(kpi_card(
            "MUTABLE TAGS",
            &report.mutable_tag_count.to_string(),
            if report.mutable_tag_count > 0 {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            },
            theme,
        ))
        .child(kpi_card(
            "MISSING DIGESTS",
            &report.missing_digest_count.to_string(),
            if report.missing_digest_count > 0 {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            },
            theme,
        ))
        .child(kpi_card(
            "TAG SKEW",
            &report.skewed_repo_count.to_string(),
            if report.skewed_repo_count > 0 {
                theme.k8s.failed.fg
            } else {
                theme.k8s.running.fg
            },
            theme,
        ))
        .child(kpi_card(
            "OUTDATED",
            &report.outdated_count.to_string(),
            if report.outdated_count > 0 {
                theme.k8s.failed.fg
            } else if report.online_check_performed {
                theme.k8s.running.fg
            } else {
                k.c.text_muted
            },
            theme,
        ));
    content = content.child(kpis);

    // Skewed repositories warning banner
    if !report.skewed_repositories.is_empty() {
        let mut skew_card = card_shell(theme)
            .key("images-skew-banner")
            .fill(theme.k8s.pending.bg)
            .border(1.0, theme.k8s.pending.border)
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        tr(lang, "images.tag_skew"),
                        theme.k8s.pending,
                        theme,
                    ))
                    .child(
                        text(format!(
                            "{} repositories run multiple tags across the cluster",
                            report.skewed_repositories.len()
                        ))
                        .font(k.ty.small_medium)
                        .color(theme.k8s.pending.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    ),
            );
        for (repo, tags) in &report.skewed_repositories {
            skew_card = skew_card.child(
                text(format!("{repo}: {}", tags.join(", ")))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        content = content.child(skew_card);
    }

    // Optional notices
    if !report.notices.is_empty() {
        let mut notice_card = card_shell(theme).gap(4.0);
        for note in &report.notices {
            notice_card = notice_card.child(
                text(note.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        content = content.child(notice_card);
    }

    // Container Images section
    let mut images_card = card_shell(theme).key("images-list-card").gap(6.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(format!("CONTAINER IMAGES ({})", report.images.len()))
                    .font(theme.ty_overline)
                    .color(k.c.text_faint),
            )
            .child(spacer())
            .child(chip_pill(
                if report.online_check_performed {
                    "Online freshness checked"
                } else {
                    "Offline mode"
                },
                theme,
            )),
    );

    if report.images.is_empty() {
        images_card = images_card.child(
            text("No container images discovered in the active cluster snapshot.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, img) in report.images.iter().enumerate() {
            let mut pills = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&format!("{} pods", img.pod_count), theme));
            if img.is_mutable_tag {
                pills = pills.child(status_pill(
                    tr(lang, "images.mutable"),
                    theme.k8s.pending,
                    theme,
                ));
            }
            if img.missing_digest {
                pills = pills.child(status_pill("No Digest", theme.k8s.pending, theme));
            }
            if img.has_tag_skew {
                pills = pills.child(status_pill(
                    tr(lang, "images.tag_skew"),
                    theme.k8s.failed,
                    theme,
                ));
            }
            if let Some(status) = &img.freshness_status {
                let colors = match status.as_str() {
                    "up-to-date" => theme.k8s.running,
                    "outdated" => theme.k8s.failed,
                    "error" => theme.k8s.failed,
                    _ => theme.k8s.neutral,
                };
                let label = match &img.latest_tag {
                    Some(latest) => format!("{status} -> {latest}"),
                    None => status.clone(),
                };
                pills = pills.child(status_pill(&label, colors, theme));
            }
            if !img.roles.is_empty() {
                let roles_str = img
                    .roles
                    .iter()
                    .copied()
                    .map(role_label)
                    .collect::<Vec<_>>()
                    .join(", ");
                pills = pills.child(chip_pill(&roles_str, theme));
            }
            if !img.namespaces.is_empty() {
                pills = pills.child(chip_pill(
                    &format!("ns: {}", img.namespaces.join(", ")),
                    theme,
                ));
            }

            let img_filter = build_image_pod_filter(&img.image_raw);
            let trivy_image = img.image_raw.clone();
            let img_header = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(img.image_raw.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(160.0),
                )
                .child(
                    Button::new("Show Pods")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectResourceKind(ResourceKindRef::pod()));
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Workloads));
                            s.gui_mut().widgets.filter_edit =
                                rune::TextEdit::new(img_filter.clone());
                            dispatch(s, tx, GuiAction::SetFilterQuery(img_filter.clone()));
                        })
                        .build(k)
                        .key(format!("image-show-pods-{idx}")),
                )
                .child(
                    Button::new("Scan Trivy")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            s.gui_mut().widgets.security_trivy_image_edit =
                                rune::TextEdit::new(trivy_image.clone());
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::Security));
                            dispatch(
                                s,
                                tx,
                                GuiAction::RunLocalTrivyScan {
                                    target_image: Some(trivy_image.clone()),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("image-scan-trivy-{idx}")),
                );

            let mut item = col()
                .key(format!("image-row-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(img_header)
                .child(pills);

            if !img.workloads.is_empty() {
                let mut wl_row = row()
                    .w_full()
                    .min_w(0.0)
                    .gap(5.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(
                        text("Workloads:")
                            .font(theme.ty_overline)
                            .color(k.c.text_faint),
                    );
                for (w_idx, wl_key) in img.workloads.iter().take(4).enumerate() {
                    wl_row = wl_row.child(resource_jump_chip(
                        &wl_key.display_qualified(),
                        wl_key.clone(),
                        InspectorTab::Overview,
                        format!("image-wl-{idx}-{w_idx}"),
                        ctx,
                    ));
                }
                if img.workloads.len() > 4 {
                    wl_row = wl_row.child(chip_pill(
                        &format!("+{} more", img.workloads.len() - 4),
                        theme,
                    ));
                }
                item = item.child(wl_row);
            }

            if let Some(note) = &img.freshness_note {
                item = item.child(
                    text(note.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            images_card = images_card.child(item);
        }
    }
    content = content.child(images_card);

    // Correlated Helm Charts section
    let mut charts_card = card_shell(theme).key("images-charts-card").gap(6.0).child(
        text(format!("HELM CHARTS ({})", report.charts.len()))
            .font(theme.ty_overline)
            .color(k.c.text_faint),
    );

    if report.charts.is_empty() {
        charts_card = charts_card.child(
            text("No installed Helm releases correlated with this cluster yet.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, chart) in report.charts.iter().enumerate() {
            let mut chart_row = row()
                .key(format!("chart-row-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(
                    text(format!("{}/{}", chart.namespace, chart.release_name))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{} {}", chart.chart_name, chart.installed_version),
                    theme,
                ));
            if let Some(app_ver) = &chart.app_version {
                chart_row = chart_row.child(chip_pill(&format!("app {app_ver}"), theme));
            }
            if let Some(repo) = &chart.repo_name {
                chart_row = chart_row.child(chip_pill(repo, theme));
            }
            if let Some(status) = &chart.freshness_status {
                let colors = match status.as_str() {
                    "up-to-date" => theme.k8s.running,
                    "outdated" | "error" => theme.k8s.failed,
                    _ => theme.k8s.neutral,
                };
                let label = match &chart.latest_version {
                    Some(latest) => format!("{status} -> {latest}"),
                    None => status.clone(),
                };
                chart_row = chart_row.child(status_pill(&label, colors, theme));
            }
            let rel_cid = report.cluster_id.clone();
            let rel_ns = chart.namespace.clone();
            let rel_name = chart.release_name.clone();
            chart_row = chart_row.child(spacer()).child(
                Button::new("Open Release")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenDecodedHelmRelease {
                                cluster_id: rel_cid.clone(),
                                namespace: rel_ns.clone(),
                                name: rel_name.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key(format!("chart-open-release-{idx}")),
            );
            charts_card = charts_card.child(chart_row);
        }
    }
    content = content.child(charts_card);

    col()
        .key("images-view")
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

fn kpi_card(
    label: &str,
    value: &str,
    accent: rune::Color,
    theme: &crate::theme::ClustivoTheme,
) -> El {
    let k = &theme.kit;
    col()
        .grow(1.0)
        .min_w(120.0)
        .padding(10.0)
        .gap(3.0)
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

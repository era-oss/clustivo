//! Container Image & Helm Chart Inventory view (`F-21.1`, `:images`).
//!
//! Offline-first inventory of container images and correlated Helm releases across the active
//! cluster, flagging mutable tags (`:latest`, untagged), missing digests, tag skew across the
//! same repository, and opt-in upstream freshness checks.

use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key};
use clustivo_types::{ClusterConnectionState, ImageInspectSource, ImageUsageRole, ResourceKindRef};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::correlation::build_image_pod_filter;
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_CAPACITY;
use crate::state::{ActiveView, GuiAction, InspectorTab};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, resource_jump_chip};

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
            Button::new(tr(lang, "images.refresh_inventory"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::BuildImageInventory);
                })
                .build(k)
                .key("images-refresh-btn"),
        )
        .child(
            Button::new(tr(lang, "images.check_freshness"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(gui.config.air_gapped)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CheckOutdatedImagesAndCharts);
                })
                .build(k)
                .key("images-check-freshness-btn"),
        );

    let air_gapped_banner = gui.config.air_gapped.then(|| {
        card_shell(theme)
            .key("images-air-gapped-notice")
            .fill(theme.k8s.pending.bg)
            .border(1.0, theme.k8s.pending.border)
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(ds_status_pill(
                        tr_key(lang, MsgKey::AirGappedBannerTitle),
                        StatusGlyph::Triangle,
                        theme.k8s.pending,
                        theme,
                    ))
                    .child(chip_pill(
                        tr_key(lang, MsgKey::AirGappedLocalAllowedBadge),
                        theme,
                    )),
            )
            .child(
                text(tr_key(lang, MsgKey::LayersAirgapBlocked))
                    .font(k.ty.small)
                    .color(theme.k8s.pending.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            )
    });

    let local_tar_card = card_shell(theme)
        .key("images-local-tar-card")
        .gap(6.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr_key(lang, MsgKey::LayersTitle))
                        .font(theme.ty_overline)
                        .color(k.c.text_faint),
                )
                .child(chip_pill(
                    tr_key(lang, MsgKey::AirGappedLocalAllowedBadge),
                    theme,
                ))
                .child(spacer())
                .child(
                    text(tr_key(lang, MsgKey::LayersDistrolessNoExecNote))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .shrink()
                        .min_w(0.0),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.image_layer_local_path_edit)
                        .placeholder(tr_key(lang, MsgKey::LayersLocalPathPlaceholder))
                        .label(tr_key(lang, MsgKey::LayersLocalArchiveBtn))
                        .on_edit(|s: &mut S| &mut s.gui_mut().image_layer_local_path_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let path = s.gui().image_layer_local_path_edit.text.trim().to_owned();
                            if !path.is_empty() {
                                dispatch(s, tx, GuiAction::SetImageLayerLocalTarPath(path.clone()));
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::InspectImageLayers {
                                        source: ImageInspectSource::LocalArchive { path },
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("images-local-tar-input")
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr_key(lang, MsgKey::LayersLocalArchiveBtn))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(gui.image_layer_loading)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let path = s.gui().image_layer_local_path_edit.text.trim().to_owned();
                            if !path.is_empty() {
                                dispatch(s, tx, GuiAction::SetImageLayerLocalTarPath(path.clone()));
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::InspectImageLayers {
                                        source: ImageInspectSource::LocalArchive { path },
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("images-local-tar-btn"),
                ),
        );

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "images.title"),
            tr(lang, "images.offline_note"),
            Some(&ICON_CAPACITY),
            Some(trailing),
            theme,
        ));
    if let Some(banner) = air_gapped_banner {
        content = content.child(banner);
    }
    content = content.child(local_tar_card);

    let is_connecting = gui
        .active_cluster_state()
        .is_some_and(|c| matches!(c.entry.connection_state, ClusterConnectionState::Connecting));
    let Some(report) = gui
        .active_cluster_state()
        .and_then(|c| c.image_inventory.as_ref())
    else {
        let placeholder = if is_connecting {
            skeleton_table_rows(6, ctx.reduced_motion, theme, tr(lang, "images.loading"))
        } else {
            empty_state_with_action(
                Some(&ICON_CAPACITY),
                tr(lang, "images.title"),
                tr(lang, "images.empty_detail"),
                Some(tr(lang, "images.refresh_inventory")),
                theme,
                Some(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::BuildImageInventory);
                }),
            )
        };
        return col()
            .key("images-view")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content.child(placeholder))
            .scroll_bar(k);
    };

    // KPI strip
    let uniq_s = report.unique_images.to_string();
    let refs_s = report.total_pod_refs.to_string();
    let mut_s = report.mutable_tag_count.to_string();
    let dig_s = report.missing_digest_count.to_string();
    let skew_s = report.skewed_repo_count.to_string();
    let out_s = report.outdated_count.to_string();
    let kpis = kpi_strip(
        &[
            KpiItem {
                key: "images-kpi-unique",
                label: tr(lang, "images.kpi_unique"),
                value: &uniq_s,
                value_color: Some(k.c.info.fg),
                active: false,
            },
            KpiItem {
                key: "images-kpi-refs",
                label: tr(lang, "images.kpi_pod_refs"),
                value: &refs_s,
                value_color: Some(k.c.text_base),
                active: false,
            },
            KpiItem {
                key: "images-kpi-mutable",
                label: tr(lang, "images.kpi_mutable"),
                value: &mut_s,
                value_color: Some(if report.mutable_tag_count > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "images-kpi-digest",
                label: tr(lang, "images.kpi_missing_digests"),
                value: &dig_s,
                value_color: Some(if report.missing_digest_count > 0 {
                    theme.k8s.pending.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "images-kpi-skew",
                label: tr(lang, "images.kpi_tag_skew"),
                value: &skew_s,
                value_color: Some(if report.skewed_repo_count > 0 {
                    theme.k8s.failed.fg
                } else {
                    theme.k8s.running.fg
                }),
                active: false,
            },
            KpiItem {
                key: "images-kpi-outdated",
                label: tr(lang, "images.kpi_outdated"),
                value: &out_s,
                value_color: Some(if report.outdated_count > 0 {
                    theme.k8s.failed.fg
                } else if report.online_check_performed {
                    theme.k8s.running.fg
                } else {
                    k.c.text_muted
                }),
                active: false,
            },
        ],
        theme,
    )
    .key("images-kpi-strip");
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
                    .child(ds_status_pill(
                        tr(lang, "images.tag_skew"),
                        StatusGlyph::Triangle,
                        theme.k8s.pending,
                        theme,
                    ))
                    .child(
                        text(tr_fmt(
                            lang,
                            "images.skew_banner_text",
                            &[("count", &report.skewed_repositories.len().to_string())],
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
                text(tr_fmt(
                    lang,
                    "images.container_heading",
                    &[("count", &report.images.len().to_string())],
                ))
                .font(theme.ty_overline)
                .color(k.c.text_faint),
            )
            .child(spacer())
            .child(chip_pill(
                if report.online_check_performed {
                    tr(lang, "images.online_checked")
                } else {
                    tr(lang, "images.offline_mode")
                },
                theme,
            )),
    );

    if report.images.is_empty() {
        images_card = images_card.child(
            text(tr(lang, "images.no_images"))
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
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "images.pods_count",
                        &[("count", &img.pod_count.to_string())],
                    ),
                    theme,
                ));
            if img.is_mutable_tag {
                pills = pills.child(ds_status_pill(
                    tr(lang, "images.mutable"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ));
            }
            if img.missing_digest {
                pills = pills.child(ds_status_pill(
                    tr(lang, "images.no_digest"),
                    StatusGlyph::Triangle,
                    theme.k8s.pending,
                    theme,
                ));
            }
            if img.has_tag_skew {
                pills = pills.child(ds_status_pill(
                    tr(lang, "images.tag_skew"),
                    StatusGlyph::Diamond,
                    theme.k8s.failed,
                    theme,
                ));
            }
            if let Some(status) = &img.freshness_status {
                let (glyph, colors) = match status.as_str() {
                    "up-to-date" => (StatusGlyph::CircleFilled, theme.k8s.running),
                    "outdated" | "error" => (StatusGlyph::Diamond, theme.k8s.failed),
                    _ => (StatusGlyph::CircleDashed, theme.k8s.neutral),
                };
                let label = match &img.latest_tag {
                    Some(latest) => format!("{status} -> {latest}"),
                    None => status.clone(),
                };
                pills = pills.child(ds_status_pill(&label, glyph, colors, theme));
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
            let inspect_image = img.image_raw.clone();
            let inspect_key = img.workloads.first().cloned();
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
                    Button::new(tr_key(lang, MsgKey::LayersInspectAction))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::OpenImageLayersForRef {
                                    image_ref: inspect_image.clone(),
                                    key: inspect_key.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("image-inspect-layers-{idx}")),
                )
                .child(
                    Button::new(tr(lang, "images.show_pods"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    Button::new(tr(lang, "images.scan_trivy"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        text(tr(lang, "images.workloads_label"))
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
                        &tr_fmt(
                            lang,
                            "security.plus_more",
                            &[("count", &(img.workloads.len() - 4).to_string())],
                        ),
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
        text(tr_fmt(
            lang,
            "images.charts_heading",
            &[("count", &report.charts.len().to_string())],
        ))
        .font(theme.ty_overline)
        .color(k.c.text_faint),
    );

    if report.charts.is_empty() {
        charts_card = charts_card.child(
            text(tr(lang, "images.no_charts"))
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
                chart_row = chart_row.child(chip_pill(
                    &tr_fmt(lang, "images.app_version", &[("version", app_ver)]),
                    theme,
                ));
            }
            if let Some(repo) = &chart.repo_name {
                chart_row = chart_row.child(chip_pill(repo, theme));
            }
            if let Some(status) = &chart.freshness_status {
                let (glyph, colors) = match status.as_str() {
                    "up-to-date" => (StatusGlyph::CircleFilled, theme.k8s.running),
                    "outdated" | "error" => (StatusGlyph::Diamond, theme.k8s.failed),
                    _ => (StatusGlyph::CircleDashed, theme.k8s.neutral),
                };
                let label = match &chart.latest_version {
                    Some(latest) => format!("{status} -> {latest}"),
                    None => status.clone(),
                };
                chart_row = chart_row.child(ds_status_pill(&label, glyph, colors, theme));
            }
            let rel_cid = report.cluster_id.clone();
            let rel_ns = chart.namespace.clone();
            let rel_name = chart.release_name.clone();
            chart_row = chart_row.child(spacer()).child(
                Button::new(tr(lang, "images.open_release"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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

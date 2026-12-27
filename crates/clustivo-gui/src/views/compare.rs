//! Multi-Cluster Environment Compare Matrix View (`P0-3`, `:compare`).
//!
//! Compares 2..=4 environment snapshots (`Dev`, `Staging`, `Prod`) side by side for image skew,
//! replica drift, resource limits drift, missing objects, and ConfigMap/Secret key-set skew.
//!
//! Security invariant: For `Secret` resources, ONLY key names and key counts are rendered —
//! Secret values are NEVER read, hashed, stored, or displayed.

use clustivo_i18n::{MsgKey, tr_key, tr_key_fmt};
use clustivo_types::{
    ClusterConnectionState, CompareEnvironmentTarget, EnvironmentCompareMatrix,
    EnvironmentCompareRow, EnvironmentDriftStatus, MultiClusterCompareSpec, ObjectKey,
    RcaExportFormat,
};
use rune::{El, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, StateColors, Switch, TextInput};

use crate::components::skeleton::skeleton_table_rows;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{
    KpiItem, empty_state_with_action, kpi_strip, persistent_error_banner, workbench_header,
};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_FLEET, ICON_SECRET};
use crate::state::GuiAction;
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

const MAX_COMPARE_TARGETS: usize = 4;

fn drift_status_meta(
    lang: clustivo_types::Language,
    status: EnvironmentDriftStatus,
    theme: &ClustivoTheme,
) -> (&'static str, StatusGlyph, StateColors) {
    match status {
        EnvironmentDriftStatus::Synced => (
            tr_key(lang, MsgKey::CompareStatusSynced),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        EnvironmentDriftStatus::ImageSkew => (
            tr_key(lang, MsgKey::CompareStatusImageSkew),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        EnvironmentDriftStatus::ReplicaSkew => (
            tr_key(lang, MsgKey::CompareStatusReplicaSkew),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        EnvironmentDriftStatus::ResourceLimitsDrift => (
            tr_key(lang, MsgKey::CompareStatusLimitsDrift),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        EnvironmentDriftStatus::ConfigKeySkew => (
            tr_key(lang, MsgKey::CompareStatusConfigSkew),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
        ),
        EnvironmentDriftStatus::SecretKeySkew => (
            tr_key(lang, MsgKey::CompareStatusSecretKeySkew),
            StatusGlyph::Diamond,
            theme.k8s.terminating,
        ),
        EnvironmentDriftStatus::MissingInTarget => (
            tr_key(lang, MsgKey::CompareStatusMissing),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
        EnvironmentDriftStatus::ExtraInTarget => (
            tr_key(lang, MsgKey::CompareStatusExtra),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
        ),
        EnvironmentDriftStatus::SpecDrift => (
            tr_key(lang, MsgKey::CompareStatusSpecDrift),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
    }
}

fn default_targets_from_gui(gui: &crate::state::GuiState) -> Vec<CompareEnvironmentTarget> {
    if !gui.compare_spec.targets.is_empty() {
        return gui.compare_spec.targets.clone();
    }
    let mut targets = Vec::new();
    for cid in &gui.cluster_order {
        if let Some(cs) = gui.clusters.get(cid)
            && matches!(cs.entry.connection_state, ClusterConnectionState::Connected)
        {
            targets.push(CompareEnvironmentTarget {
                cluster_id: cid.clone(),
                label: cs.entry.display_name.clone(),
                namespace: None,
            });
            if targets.len() >= 3 {
                break;
            }
        }
    }
    if targets.len() < 2 {
        targets.clear();
        for cid in &gui.cluster_order {
            if let Some(cs) = gui.clusters.get(cid) {
                targets.push(CompareEnvironmentTarget {
                    cluster_id: cid.clone(),
                    label: cs.entry.display_name.clone(),
                    namespace: None,
                });
                if targets.len() >= 2 {
                    break;
                }
            }
        }
    }
    targets
}

fn count_rows_with_drift(matrix: &EnvironmentCompareMatrix, kind: EnvironmentDriftStatus) -> usize {
    matrix
        .rows
        .iter()
        .filter(|r| r.status == kind || r.drift_tags.contains(&kind))
        .count()
}

fn diff_pair_for_row(row: &EnvironmentCompareRow) -> Option<(ObjectKey, ObjectKey)> {
    // Security invariant: never open raw YAML diff directly from Compare for Secret rows.
    if row.kind.eq_ignore_ascii_case("Secret") {
        return None;
    }
    let baseline_key = row
        .cells
        .first()
        .filter(|c| c.present)
        .and_then(|c| c.object_key.clone());
    let drifted_other = row
        .cells
        .iter()
        .skip(1)
        .find(|c| c.present && c.differs_from_baseline)
        .and_then(|c| c.object_key.clone());
    let any_other = row
        .cells
        .iter()
        .skip(1)
        .find(|c| c.present)
        .and_then(|c| c.object_key.clone());
    match (baseline_key, drifted_other.or(any_other)) {
        (Some(left), Some(right)) => Some((left, right)),
        _ => {
            let mut present_keys = row
                .cells
                .iter()
                .filter(|c| c.present)
                .filter_map(|c| c.object_key.clone());
            let left = present_keys.next()?;
            let right = present_keys.next()?;
            Some((left, right))
        }
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let effective_targets = default_targets_from_gui(gui);
    let can_run = effective_targets.len() >= 2;
    let has_matrix = gui.compare_matrix.is_some();

    let run_spec = MultiClusterCompareSpec {
        targets: effective_targets.clone(),
        kinds: gui.compare_spec.kinds.clone(),
        only_drifted: gui.compare_spec.only_drifted,
        name_filter: gui.compare_spec.name_filter.clone(),
    };
    let run_spec_btn = run_spec.clone();

    let header_actions = row()
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y()
        .child(
            Button::new(tr_key(lang, MsgKey::CompareExportMd))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!has_matrix)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportCompareMatrix {
                            format: RcaExportFormat::Markdown,
                            as_csv: false,
                        },
                    );
                })
                .build(k)
                .key("compare-export-md-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::CompareExportCsv))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!has_matrix)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::ExportCompareMatrix {
                            format: RcaExportFormat::Json,
                            as_csv: true,
                        },
                    );
                })
                .build(k)
                .key("compare-export-csv-btn"),
        )
        .child(
            Button::new(tr_key(lang, MsgKey::CompareRunBtn))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(!can_run || gui.compare_loading)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RunEnvironmentCompare(run_spec_btn.clone()),
                    );
                })
                .build(k)
                .key("compare-run-btn"),
        );

    let root = col()
        .key("view-compare")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr_key(lang, MsgKey::CompareTitle),
            tr_key(lang, MsgKey::CompareSubtitle),
            Some(&ICON_FLEET),
            Some(header_actions),
            theme,
        ));

    // Scrollable body holds notice, filters, KPIs, and rows so narrow panes never collapse
    // the scroll viewport to 0 pt height (`qa` #4).
    let mut scroll_content = col().w_full().min_w(0.0).gap(spacing::LG);

    // Secret key-only safety notice (always visible).
    let secret_notice = row()
        .key("compare-secret-key-only-notice")
        .role("status")
        .w_full()
        .min_w(0.0)
        .px(spacing::LG)
        .py(spacing::MD)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .radius(radius::MD)
        .fill(theme.k8s.terminating.bg)
        .border(
            if theme.high_contrast { 1.5 } else { 1.0 },
            theme.k8s.terminating.border,
        )
        .child(
            icon(&ICON_SECRET, 14.0)
                .color(theme.k8s.terminating.fg)
                .shrink_by(0.0)
                .a11y_hidden(),
        )
        .child(
            text(tr_key(lang, MsgKey::CompareSecretKeysOnlyNotice))
                .font(k.ty.small_medium)
                .color(theme.k8s.terminating.fg)
                .wrap()
                .grow(1.0)
                .min_w(160.0),
        );
    scroll_content = scroll_content.child(secret_notice);

    // Environment selectors & filters toolbar.
    scroll_content = scroll_content.child(render_targets_and_filters(&effective_targets, ctx));

    if let Some(err) = gui.compare_error.as_deref() {
        let retry_spec = run_spec.clone();
        scroll_content = scroll_content.child(persistent_error_banner(
            "compare-error-banner",
            tr_key(lang, MsgKey::CompareTitle),
            err,
            Some(tr_key(lang, MsgKey::CompareRunBtn)),
            tr_key(lang, MsgKey::InspectorDismiss),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RunEnvironmentCompare(retry_spec.clone()));
            }),
            move |s: &mut S, _tx: &mut Tx| {
                s.gui_mut().compare_error = None;
                s.gui_mut().bump_revision();
            },
        ));
    }

    if gui.compare_loading {
        return root.child(scroll_content.child(skeleton_table_rows(
            6,
            ctx.reduced_motion,
            theme,
            tr_key(lang, MsgKey::CompareRunBtn),
        )));
    }

    if gui.cluster_order.len() < 2 {
        return root.child(scroll_content.child(empty_state_with_action(
            Some(&ICON_FLEET),
            tr_key(lang, MsgKey::CompareTitle),
            tr_key(lang, MsgKey::CompareNeedTwoTargets),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        )));
    }

    let Some(matrix) = gui.compare_matrix.as_ref() else {
        let empty_run_spec = run_spec;
        return root.child(scroll_content.child(empty_state_with_action(
            Some(&ICON_FLEET),
            tr_key(lang, MsgKey::CompareTitle),
            tr_key(lang, MsgKey::CompareNeedTwoTargets),
            can_run.then_some(tr_key(lang, MsgKey::CompareRunBtn)),
            theme,
            can_run.then_some(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RunEnvironmentCompare(empty_run_spec.clone()),
                );
            }),
        )));
    };

    // 6-tile KPI strip (Synced / Image Skew / Resource Drift / Replica Skew / Secret Key Skew / Missing).
    let synced_s = matrix.synced_count.to_string();
    let image_skew_s = matrix.image_skew_count.to_string();
    let limits_count = count_rows_with_drift(matrix, EnvironmentDriftStatus::ResourceLimitsDrift);
    let limits_s = limits_count.to_string();
    let replica_count = count_rows_with_drift(matrix, EnvironmentDriftStatus::ReplicaSkew);
    let replica_s = replica_count.to_string();
    let secret_skew_s = matrix.secret_key_skew_count.to_string();
    let missing_s = matrix.missing_count.to_string();

    scroll_content = scroll_content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "compare-kpi-synced",
                    label: tr_key(lang, MsgKey::CompareKpiSynced),
                    value: &synced_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
                KpiItem {
                    key: "compare-kpi-image-skew",
                    label: tr_key(lang, MsgKey::CompareKpiImageSkew),
                    value: &image_skew_s,
                    value_color: Some(if matrix.image_skew_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
                KpiItem {
                    key: "compare-kpi-resource-drift",
                    label: tr_key(lang, MsgKey::CompareStatusLimitsDrift),
                    value: &limits_s,
                    value_color: Some(if limits_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
                KpiItem {
                    key: "compare-kpi-replica-skew",
                    label: tr_key(lang, MsgKey::CompareStatusReplicaSkew),
                    value: &replica_s,
                    value_color: Some(if replica_count > 0 {
                        theme.k8s.pending.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
                KpiItem {
                    key: "compare-kpi-secret-skew",
                    label: tr_key(lang, MsgKey::CompareKpiSecretKeySkew),
                    value: &secret_skew_s,
                    value_color: Some(if matrix.secret_key_skew_count > 0 {
                        theme.k8s.terminating.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
                KpiItem {
                    key: "compare-kpi-missing",
                    label: tr_key(lang, MsgKey::CompareKpiMissing),
                    value: &missing_s,
                    value_color: Some(if matrix.missing_count > 0 {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_muted
                    }),
                    active: false,
                },
            ],
            theme,
        )
        .key("compare-kpi-strip"),
    );

    // Filter rows client-side as well so toggling Only Drifted / typing filter responds instantly.
    let filter_lower = gui
        .compare_spec
        .name_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let visible_rows: Vec<&EnvironmentCompareRow> = matrix
        .rows
        .iter()
        .filter(|r| !gui.compare_spec.only_drifted || r.status != EnvironmentDriftStatus::Synced)
        .filter(|r| match filter_lower.as_deref() {
            None => true,
            Some(q) => {
                r.name.to_ascii_lowercase().contains(q)
                    || r.kind.to_ascii_lowercase().contains(q)
                    || r.drift_summary.to_ascii_lowercase().contains(q)
            }
        })
        .collect();

    if visible_rows.is_empty() {
        return root.child(
            scroll_content.child(empty_state_with_action(
                Some(&ICON_FLEET),
                tr_key(lang, MsgKey::CompareEmptyTitle),
                tr_key(lang, MsgKey::CompareEmptyDetail),
                gui.compare_spec
                    .only_drifted
                    .then_some(tr_key(lang, MsgKey::CompareOnlyDrifted)),
                theme,
                gui.compare_spec
                    .only_drifted
                    .then_some(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleCompareOnlyDrifted);
                    }),
            )),
        );
    }

    let mut matrix_body = col()
        .key("compare-matrix-rows")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD);

    // Column legend bar.
    let mut legend = row()
        .key("compare-matrix-legend")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .px(spacing::MD)
        .child(
            text(tr_key(lang, MsgKey::CompareColResource))
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr_key(lang, MsgKey::CompareKpiTotal),
                matrix.total_resources
            ),
            theme,
        ))
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr_key(lang, MsgKey::CompareKpiDrifted),
                matrix.drifted_count
            ),
            theme,
        ))
        .child(spacer())
        .child(
            text(tr_key(lang, MsgKey::CompareColStatus))
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    for (idx, tgt) in matrix.targets.iter().enumerate() {
        let lbl = if idx == 0 {
            format!(
                "{} ({})",
                tgt.label,
                tr_key(lang, MsgKey::CompareBaselineBadge)
            )
        } else {
            tgt.label.clone()
        };
        legend = legend.child(chip_pill(&lbl, theme));
    }
    matrix_body = matrix_body.child(legend);

    for (row_idx, r) in visible_rows.iter().enumerate() {
        matrix_body = matrix_body.child(render_compare_row(row_idx, r, &matrix.targets, ctx));
    }

    scroll_content = scroll_content.child(matrix_body);

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(scroll_content)
            .scroll_bar(k),
    )
}

fn render_targets_and_filters<S: GuiHost>(
    targets: &[CompareEnvironmentTarget],
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut env_chips = row()
        .key("compare-target-chips")
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y();

    let can_remove = targets.len() > 2;
    for (idx, tgt) in targets.iter().enumerate() {
        let ns_label = tgt
            .namespace
            .as_deref()
            .unwrap_or_else(|| tr_key(lang, MsgKey::CompareAllNamespaces));
        let mut chip = row()
            .key(format!("compare-env-chip-{idx}"))
            .shrink()
            .min_w(0.0)
            .gap(spacing::SM)
            .px(spacing::MD)
            .py(spacing::XS)
            .radius(radius::PILL)
            .fill(k.c.layer_02)
            .border(
                1.0,
                if idx == 0 {
                    k.c.border_focus
                } else {
                    k.c.border_weak
                },
            )
            .center_y()
            .child(
                text(format!("{} · {ns_label}", tgt.label))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        if idx == 0 {
            chip = chip.child(ds_status_pill(
                tr_key(lang, MsgKey::CompareBaselineBadge),
                StatusGlyph::CircleFilled,
                k.c.info,
                theme,
            ));
        }
        if can_remove {
            let mut next_targets = targets.to_vec();
            next_targets.remove(idx);
            let spec_after = MultiClusterCompareSpec {
                targets: next_targets,
                kinds: gui.compare_spec.kinds.clone(),
                only_drifted: gui.compare_spec.only_drifted,
                name_filter: gui.compare_spec.name_filter.clone(),
            };
            chip = chip.child(
                Button::new(tr_key(lang, MsgKey::CompareRemoveEnv))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunEnvironmentCompare(spec_after.clone()));
                    })
                    .build(k)
                    .key(format!("compare-env-remove-{idx}")),
            );
        }
        env_chips = env_chips.child(chip);
    }

    // Add Environment button if there is an unselected cluster and < MAX_COMPARE_TARGETS.
    if targets.len() < MAX_COMPARE_TARGETS {
        let next_cluster = gui.cluster_order.iter().find_map(|cid| {
            let already = targets.iter().any(|t| &t.cluster_id == cid);
            if already {
                return None;
            }
            gui.clusters.get(cid).map(|cs| CompareEnvironmentTarget {
                cluster_id: cid.clone(),
                label: cs.entry.display_name.clone(),
                namespace: None,
            })
        });
        if let Some(add_target) = next_cluster {
            let mut next_targets = targets.to_vec();
            next_targets.push(add_target);
            let add_spec = MultiClusterCompareSpec {
                targets: next_targets,
                kinds: gui.compare_spec.kinds.clone(),
                only_drifted: gui.compare_spec.only_drifted,
                name_filter: gui.compare_spec.name_filter.clone(),
            };
            env_chips = env_chips.child(
                Button::new(tr_key(lang, MsgKey::CompareAddEnv))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RunEnvironmentCompare(add_spec.clone()));
                    })
                    .build(k)
                    .key("compare-add-env-btn"),
            );
        }
    }

    let filter_bar = row()
        .key("compare-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            TextInput::new(&gui.compare_filter_edit)
                .placeholder(tr_key(lang, MsgKey::CompareFilterPlaceholder))
                .label(tr_key(lang, MsgKey::CompareFilterPlaceholder))
                .on_edit(|s: &mut S| &mut s.gui_mut().compare_filter_edit)
                .on_change(move |s: &mut S, tx: &mut Tx| {
                    let val = s.gui().compare_filter_edit.text.trim().to_owned();
                    let opt = (!val.is_empty()).then_some(val);
                    dispatch(s, tx, GuiAction::SetCompareNameFilter(opt));
                })
                .build(k)
                .key("compare-filter-input")
                .grow(1.0)
                .min_w(180.0),
        )
        .child(spacer())
        .child(
            row()
                .shrink()
                .min_w(0.0)
                .gap(spacing::SM)
                .center_y()
                .child(
                    text(tr_key(lang, MsgKey::CompareOnlyDrifted))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Switch::new(gui.compare_spec.only_drifted)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleCompareOnlyDrifted);
                        })
                        .build(k)
                        .label(tr_key(lang, MsgKey::CompareOnlyDrifted))
                        .key("compare-only-drifted-toggle"),
                ),
        );

    card_shell(theme)
        .key("compare-controls-card")
        .gap(spacing::MD)
        .child(env_chips)
        .child(h_divider(k.c.border_weak))
        .child(filter_bar)
}

fn render_compare_row<S: GuiHost>(
    row_idx: usize,
    r: &EnvironmentCompareRow,
    targets: &[CompareEnvironmentTarget],
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let is_secret = r.kind.eq_ignore_ascii_case("Secret");

    let (status_lbl, status_glyph, status_colors) = drift_status_meta(lang, r.status, theme);

    let mut tags_row = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&r.kind, theme))
        .child(
            text(&r.name)
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(ds_status_pill(
            status_lbl,
            status_glyph,
            status_colors,
            theme,
        ));

    for tag in &r.drift_tags {
        if *tag != r.status {
            let (lbl, glyph, colors) = drift_status_meta(lang, *tag, theme);
            tags_row = tags_row.child(ds_status_pill(lbl, glyph, colors, theme));
        }
    }

    if let Some((left, right)) = diff_pair_for_row(r) {
        tags_row = tags_row.child(spacer()).child(
            Button::new(tr_key(lang, MsgKey::CompareOpenDiff))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CompareOpenYamlDiff {
                            left: left.clone(),
                            right: right.clone(),
                        },
                    );
                })
                .build(k)
                .key(format!("compare-open-diff-{row_idx}")),
        );
    }

    let mut cells_row = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink();

    for (col_idx, tgt) in targets.iter().enumerate() {
        let cell_opt = r.cells.get(col_idx);
        let present = cell_opt.is_some_and(|c| c.present);
        let differs = cell_opt.is_some_and(|c| c.differs_from_baseline);

        let cell_border = if !present {
            theme.k8s.failed.border
        } else if differs {
            theme.k8s.pending.border
        } else {
            k.c.border_weak
        };
        let cell_fill = if !present {
            theme.k8s.failed.bg
        } else if differs {
            theme.k8s.pending.bg
        } else {
            k.c.layer_02
        };

        let value_text = match cell_opt {
            Some(c) if c.present && is_secret => {
                // Security invariant: render ONLY the key count — never Secret values!
                let count = c.data_keys.len();
                if lang == clustivo_types::Language::En && count == 1 {
                    "1 key".to_owned()
                } else {
                    let count_s = count.to_string();
                    tr_key_fmt(lang, MsgKey::CompareSecretKeyCount, &[("count", &count_s)])
                }
            }
            Some(c) if c.present && !c.summary.is_empty() => c.summary.clone(),
            Some(c) if c.present => tr_key(lang, MsgKey::CompareStatusSynced).to_owned(),
            _ => tr_key(lang, MsgKey::CompareStatusMissing).to_owned(),
        };

        let mut cell_col = col()
            .key(format!("compare-cell-{row_idx}-{col_idx}"))
            .grow(1.0)
            .min_w(160.0)
            .px(spacing::MD)
            .py(spacing::SM)
            .gap(spacing::XS)
            .radius(radius::MD)
            .fill(cell_fill)
            .border(1.0, cell_border)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(spacing::SM)
                    .center_y()
                    .child(
                        text(&tgt.label)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(if col_idx == 0 {
                        chip_pill(tr_key(lang, MsgKey::CompareBaselineBadge), theme)
                    } else {
                        el().a11y_hidden()
                    }),
            )
            .child(
                text(value_text)
                    .font(theme.ty_mono_num)
                    .color(if !present {
                        theme.k8s.failed.fg
                    } else {
                        k.c.text_base
                    })
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );

        if let Some(missing) = r.missing_keys_by_target.get(&col_idx)
            && !missing.is_empty()
        {
            let keys_joined = missing.join(", ");
            let label = tr_key_fmt(lang, MsgKey::CompareMissingKeys, &[("keys", &keys_joined)]);
            cell_col = cell_col.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .flex_wrap()
                    .shrink()
                    .gap(spacing::XS)
                    .child(ds_status_pill(
                        &label,
                        StatusGlyph::Triangle,
                        theme.k8s.pending,
                        theme,
                    )),
            );
        }

        cells_row = cells_row.child(cell_col);
    }

    let mut card = card_shell(theme)
        .key(format!("compare-row-{row_idx}"))
        .gap(spacing::MD)
        .child(tags_row)
        .child(cells_row);

    if !r.drift_summary.trim().is_empty() {
        card = card.child(
            text(&r.drift_summary)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    card
}

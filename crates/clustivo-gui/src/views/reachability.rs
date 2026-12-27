//! Static NetworkPolicy Reachability Matrix (`:net`): color-coded Source × Destination
//! grid (`Allowed` green / `Denied` red / `Isolated` amber / L4/L7 port details) with
//! clickable matched NetworkPolicy / Cilium policy explanation drawer.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    ClusterConnectionState, ObjectKey, ReachabilityVerdict, ResourceCategory, ResourceKindRef,
    ResourceUid,
};
use rune::{El, Icon, ScrollSpec, Tx, col, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::components::skeleton::skeleton_card;
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_GLOBE;
use crate::state::{ClusterRuntimeState, GuiAction, InspectorTab};
use crate::theme::chrome;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static GLYPH_ALLOW: Icon = Icon {
    name: "clustivo-reach-allow",
    view: 10.0,
    body: r#"<path d="M2 5.2L4.2 7.4L8.2 2.8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static GLYPH_PARTIAL: Icon = Icon {
    name: "clustivo-reach-partial",
    view: 10.0,
    body: r#"<path d="M5 1.4L8.8 8.3H1.2L5 1.4Z" fill="currentColor"/>"#,
};
static GLYPH_DENY: Icon = Icon {
    name: "clustivo-reach-deny",
    view: 10.0,
    body: r#"<path d="M2.2 2.2L7.8 7.8M7.8 2.2L2.2 7.8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
};
static GLYPH_UNKNOWN: Icon = Icon {
    name: "clustivo-reach-unknown",
    view: 10.0,
    body: r#"<circle cx="5" cy="5" r="3.4" stroke="currentColor" stroke-width="1.2" stroke-dasharray="2 1.8" fill="none"/>"#,
};

fn resolve_policy_object_key(
    cs: &ClusterRuntimeState,
    matrix: &clustivo_types::ReachabilityMatrix,
    policy_name: &str,
) -> ObjectKey {
    for (kind_key, records) in &cs.resources_by_kind {
        let is_policy_kind = kind_key.ends_with("/NetworkPolicy")
            || kind_key.ends_with("/CiliumNetworkPolicy")
            || kind_key.ends_with("/CiliumClusterwideNetworkPolicy");
        if !is_policy_kind {
            continue;
        }
        if let Some(rec) = records.iter().find(|r| {
            r.key.name == policy_name
                && (r.key.namespace.as_deref() == Some(matrix.namespace.as_str())
                    || r.key.namespace.is_none())
        }) {
            return rec.key.clone();
        }
    }
    ObjectKey {
        cluster_id: matrix.cluster_id.clone(),
        kind: ResourceKindRef {
            group: "networking.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "NetworkPolicy".to_owned(),
            plural: "networkpolicies".to_owned(),
            namespaced: true,
            short_names: vec!["netpol".to_owned()],
            category: ResourceCategory::Networking,
        },
        namespace: Some(matrix.namespace.clone()),
        name: policy_name.to_owned(),
        uid: ResourceUid::new(format!(
            "netpol:{}:{}:{}",
            matrix.cluster_id.0, matrix.namespace, policy_name
        )),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshReachability);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "nav.reachability"),
            tr(lang, "reachability.subtitle"),
            Some(&ICON_GLOBE),
            Some(refresh_btn),
            theme,
        ));

    let Some(cs) = gui.active_cluster_state() else {
        return content.child(empty_state_with_action(
            Some(&ICON_GLOBE),
            tr(lang, "reachability.empty_title"),
            tr(lang, "reachability.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshReachability);
            }),
        ));
    };
    let Some(matrix) = cs.reachability.as_ref() else {
        if matches!(
            cs.entry.connection_state,
            ClusterConnectionState::Connecting
        ) {
            return content.child(skeleton_card(
                ctx.reduced_motion,
                theme,
                tr(lang, "reachability.evaluating"),
            ));
        }
        return content.child(empty_state_with_action(
            Some(&ICON_GLOBE),
            tr(lang, "reachability.empty_title"),
            tr(lang, "reachability.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshReachability);
            }),
        ));
    };

    let allow_n = matrix
        .cells
        .iter()
        .filter(|c| c.verdict == ReachabilityVerdict::Allow)
        .count();
    let partial_n = matrix
        .cells
        .iter()
        .filter(|c| c.verdict == ReachabilityVerdict::Partial)
        .count();
    let deny_n = matrix
        .cells
        .iter()
        .filter(|c| c.verdict == ReachabilityVerdict::Deny)
        .count();

    let allow_s = allow_n.to_string();
    let partial_s = partial_n.to_string();
    let deny_s = deny_n.to_string();
    content = content.child(
        kpi_strip(
            &[
                KpiItem {
                    key: "reach-kpi-ns",
                    label: tr(lang, "reachability.kpi_namespace"),
                    value: &matrix.namespace,
                    value_color: Some(k.c.info.fg),
                    active: false,
                },
                KpiItem {
                    key: "reach-kpi-allow",
                    label: tr(lang, "reachability.kpi_allowed"),
                    value: &allow_s,
                    value_color: Some(theme.k8s.running.fg),
                    active: false,
                },
                KpiItem {
                    key: "reach-kpi-partial",
                    label: tr(lang, "reachability.kpi_isolated"),
                    value: &partial_s,
                    value_color: Some(theme.k8s.pending.fg),
                    active: false,
                },
                KpiItem {
                    key: "reach-kpi-deny",
                    label: tr(lang, "reachability.kpi_denied"),
                    value: &deny_s,
                    value_color: Some(theme.k8s.failed.fg),
                    active: false,
                },
            ],
            theme,
        )
        .key("reachability-kpi-strip"),
    );

    let cell_h = if theme.dense {
        chrome::TABLE_ROW_H_DENSE.max(30.0)
    } else {
        chrome::TABLE_ROW_H.max(34.0)
    };

    // Interactive Source × Destination Matrix Grid wrapped in horizontal + vertical scroll (`GUI-14`)
    let n = matrix.workloads.len();
    let mut matrix_inner = col().gap(6.0);

    // Column Header Row
    let mut hdr = row().gap(4.0).center_y().child(
        text(tr(lang, "reachability.axis_header"))
            .w(132.0)
            .shrink_by(0.0)
            .font(theme.ty_overline)
            .color(k.c.text_faint)
            .truncate(),
    );
    for dst_name in &matrix.workloads {
        hdr = hdr.child(
            text(dst_name.clone())
                .w(88.0)
                .shrink_by(0.0)
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate(),
        );
    }
    matrix_inner = matrix_inner.child(hdr);

    // Rows
    for src_idx in 0..n {
        let src_name = &matrix.workloads[src_idx];
        let mut r = row().gap(4.0).center_y().child(
            text(src_name.clone())
                .w(132.0)
                .shrink_by(0.0)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate(),
        );
        for dst_idx in 0..n {
            if src_idx == dst_idx {
                r = r.child(
                    col()
                        .w(88.0)
                        .shrink_by(0.0)
                        .h(cell_h)
                        .center()
                        .radius(5.0)
                        .fill(k.c.layer_02)
                        .child(
                            text(tr(lang, "reachability.self"))
                                .font(theme.ty_overline)
                                .color(k.c.text_faint),
                        ),
                );
                continue;
            }
            let dst_name = &matrix.workloads[dst_idx];
            let cell = matrix
                .cells
                .iter()
                .find(|c| c.src_idx == src_idx && c.dst_idx == dst_idx);
            let (label, glyph_svg, colors, ports_hint) = match cell {
                Some(c) => {
                    let (lbl, g, col) = match c.verdict {
                        ReachabilityVerdict::Allow => (
                            tr(lang, "reachability.cell_allow"),
                            &GLYPH_ALLOW,
                            theme.k8s.running,
                        ),
                        ReachabilityVerdict::Partial => (
                            tr(lang, "reachability.cell_isolated"),
                            &GLYPH_PARTIAL,
                            theme.k8s.pending,
                        ),
                        ReachabilityVerdict::Deny => (
                            tr(lang, "reachability.cell_deny"),
                            &GLYPH_DENY,
                            theme.k8s.failed,
                        ),
                    };
                    let hint = if c.ports.is_empty() {
                        "—".to_owned()
                    } else {
                        c.ports.join(",")
                    };
                    (lbl, g, col, hint)
                }
                None => ("N/A", &GLYPH_UNKNOWN, theme.k8s.neutral, "—".to_owned()),
            };
            let selected = gui.reachability_selected_cell == Some((src_idx, dst_idx));
            let cell_a11y = format!(
                "{}: {src_name} → {dst_name} ({label})",
                tr(lang, "a11y.reachability_cell")
            );
            r = r.child(
                col()
                    .key(format!("reach-cell-{src_idx}-{dst_idx}"))
                    .role("button")
                    .label(cell_a11y)
                    .w(88.0)
                    .shrink_by(0.0)
                    .h(cell_h)
                    .center()
                    .radius(5.0)
                    .fill(colors.bg)
                    .border(
                        if selected { 2.0 } else { 1.0 },
                        if selected {
                            k.c.text_accent
                        } else {
                            colors.border
                        },
                    )
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SelectReachabilityCell(Some((src_idx, dst_idx))),
                        );
                    })
                    .child(
                        row()
                            .gap(3.0)
                            .center_y()
                            .child(icon(glyph_svg, 9.0).color(colors.fg).a11y_hidden())
                            .child(
                                text(label)
                                    .font(theme.ty_overline)
                                    .color(colors.fg)
                                    .truncate(),
                            ),
                    )
                    .child(
                        text(ports_hint)
                            .font(theme.ty_overline)
                            .color(k.c.text_muted)
                            .truncate(),
                    ),
            );
        }
        matrix_inner = matrix_inner.child(r);
    }

    let matrix_card = card_shell(theme).child(
        col()
            .key("reachability-matrix-scroll")
            .w_full()
            .min_w(0.0)
            .max_h(360.0)
            .scroll_xy()
            .child(matrix_inner),
    );

    content = content.child(matrix_card);

    // Inline Policy Explanation Drawer for selected (or first interesting) cell
    let active_pair = gui
        .reachability_selected_cell
        .or_else(|| matrix.cells.first().map(|c| (c.src_idx, c.dst_idx)));
    if let Some((si, di)) = active_pair
        && let Some(cell) = matrix
            .cells
            .iter()
            .find(|c| c.src_idx == si && c.dst_idx == di)
    {
        let src = matrix.workloads.get(si).map_or("?", String::as_str);
        let dst = matrix.workloads.get(di).map_or("?", String::as_str);
        let (lbl, glyph, colors) = match cell.verdict {
            ReachabilityVerdict::Allow => (
                tr(lang, "reachability.kpi_allowed"),
                StatusGlyph::CircleFilled,
                theme.k8s.running,
            ),
            ReachabilityVerdict::Partial => (
                tr(lang, "reachability.kpi_isolated"),
                StatusGlyph::Triangle,
                theme.k8s.pending,
            ),
            ReachabilityVerdict::Deny => (
                tr(lang, "reachability.kpi_denied"),
                StatusGlyph::Diamond,
                theme.k8s.failed,
            ),
        };
        content = content.child(
            card_shell(theme)
                .key("reachability-policy-drawer")
                .border(1.0, colors.border)
                .child(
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
                                "reachability.explanation_title",
                                &[("src", src), ("dst", dst)],
                            ))
                            .font(theme.ty_section)
                            .color(k.c.text_base),
                        )
                        .child(ds_status_pill(lbl, glyph, colors, theme))
                        .child(spacer()),
                )
                .child(h_divider(k.c.border_muted))
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .child(chip_pill(
                            &tr_fmt(
                                lang,
                                "reachability.l4_ports",
                                &[(
                                    "ports",
                                    &if cell.ports.is_empty() {
                                        tr(lang, "reachability.any_none").to_owned()
                                    } else {
                                        cell.ports.join(", ")
                                    },
                                )],
                            ),
                            theme,
                        ))
                        .child(chip_pill(
                            &tr_fmt(
                                lang,
                                "reachability.l7_http",
                                &[(
                                    "rules",
                                    &if cell.http_rules.is_empty() {
                                        tr(lang, "reachability.any_none").to_owned()
                                    } else {
                                        cell.http_rules.join(", ")
                                    },
                                )],
                            ),
                            theme,
                        )),
                )
                .child(if cell.policies.is_empty() {
                    text(tr(lang, "reachability.default_allow"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0)
                } else {
                    let mut pol_row = row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(lang, "reachability.matched_policies"))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        );
                    for pol_name in &cell.policies {
                        let pol_key = resolve_policy_object_key(cs, matrix, pol_name);
                        pol_row = pol_row.child(
                            Button::new(tr_fmt(
                                lang,
                                "reachability.yaml_btn",
                                &[("name", pol_name)],
                            ))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::OpenInspector {
                                        key: pol_key.clone(),
                                        tab: InspectorTab::Yaml,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("reach-pol-{pol_name}")),
                        );
                    }
                    pol_row
                }),
        );
    }

    col()
        .key("reachability-view")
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

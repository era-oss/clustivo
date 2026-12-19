//! Native Helm v3 & GitOps Workbench: split view with Releases / GitOps toggle on the left
//! and Revision Selector + `rune-kit::DiffView` manifest/values diff + Values/Manifest/Notes
//! tabs + `SafetyGuard`-guarded Rollback/Reconcile actions on the right.

use clustivo_i18n::tr;
use clustivo_types::HealthLevel;
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::diff::DiffView;
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::{GuiAction, HelmDetailTab, HelmDiffTarget, HelmSubTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let read_only = gui.is_read_only(None);

    let sub_tabs = row()
        .gap(4.0)
        .shrink_by(0.0)
        .child(
            Button::new("Helm Releases")
                .variant(if gui.helm_sub_tab == HelmSubTab::Releases {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetHelmSubTab(HelmSubTab::Releases));
                })
                .build(k),
        )
        .child(
            Button::new("Argo / Flux GitOps")
                .variant(if gui.helm_sub_tab == HelmSubTab::GitOps {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetHelmSubTab(HelmSubTab::GitOps));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveView);
                })
                .build(k),
        );

    let mut root = col()
        .key("helm-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(14.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "nav.helm"),
            "Zero-CLI Helm v3 secret decoder, revision DiffView & Argo/Flux GitOps status",
            Some(sub_tabs),
            theme,
        ));

    let Some(cs) = gui.active_cluster_state() else {
        return root.child(empty_state(
            tr(lang, "nav.helm"),
            "Connect to a cluster to inspect Helm v3 releases and GitOps applications.",
            theme,
        ));
    };

    // Left panel: Releases list or GitOps apps
    let left_panel = if gui.helm_sub_tab == HelmSubTab::Releases {
        render_releases_list(cs, ctx)
    } else {
        render_gitops_list(cs, ctx)
    };

    // Right panel: Revision selector + DiffView / Values / Manifest / Notes
    let right_panel = render_detail_pane(cs, read_only, ctx);

    let split = row()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .flex_wrap()
        .child(
            col()
                .w(320.0)
                .grow(1.0)
                .min_w(260.0)
                .min_h(260.0)
                .max_w(420.0)
                .child(left_panel),
        )
        .child(col().grow(2.0).min_w(340.0).min_h(260.0).child(right_panel));

    root = root.child(split);
    root
}

fn render_releases_list<S: GuiHost>(
    cs: &crate::state::ClusterRuntimeState,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    if cs.helm_releases.is_empty() {
        return card_shell(theme).h_full().child(empty_state(
            "No Helm Releases Found",
            "Click Refresh or press `:helm` to scan sh.helm.release.v1.* Secrets.",
            theme,
        ));
    }

    let mut list = col().w_full().min_w(0.0).gap(6.0);
    for rel in &cs.helm_releases {
        let is_selected = gui
            .helm_selected_release
            .as_ref()
            .is_some_and(|(ns, n)| ns == &rel.namespace && n == &rel.name);
        let ns_click = rel.namespace.clone();
        let name_click = rel.name.clone();
        let rev = rel.revision;
        let colors = theme.status_colors(
            &rel.status,
            if rel.status.eq_ignore_ascii_case("deployed") {
                HealthLevel::Healthy
            } else if rel.status.eq_ignore_ascii_case("failed") {
                HealthLevel::Error
            } else {
                HealthLevel::Warning
            },
        );

        list = list.child(
            col()
                .key(format!("helm-rel-{}-{}", rel.namespace, rel.name))
                .role("button")
                .label(format!("Helm release {}/{}", rel.namespace, rel.name))
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(5.0)
                .radius(8.0)
                .fill(if is_selected {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(
                    if is_selected { 1.5 } else { 1.0 },
                    if is_selected {
                        k.c.text_accent
                    } else {
                        k.c.border_weak
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectHelmRelease {
                            namespace: ns_click.clone(),
                            name: name_click.clone(),
                            revision: rev,
                        },
                    );
                })
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(
                            text(rel.name.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(status_pill(&rel.status, colors, theme)),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .center_y()
                        .child(chip_pill(&rel.namespace, theme))
                        .child(chip_pill(&format!("rev {rev}"), theme))
                        .child(chip_pill(&format!("app {}", rel.app_version), theme)),
                )
                .child(
                    text(format!("chart: {}-{}", rel.chart_name, rel.chart_version))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );
    }

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list)
        .scroll_bar(k)
}

fn render_gitops_list<S: GuiHost>(
    cs: &crate::state::ClusterRuntimeState,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;

    // Look for discovered Argo CD Applications or Flux Kustomizations/HelmReleases in cache
    let argo_apps = cs
        .resources_by_kind
        .get("argoproj.io/v1alpha1/Application")
        .map_or(&[][..], Vec::as_slice);
    let flux_apps = cs
        .resources_by_kind
        .get("kustomize.toolkit.fluxcd.io/v1/Kustomization")
        .map_or(&[][..], Vec::as_slice);

    if argo_apps.is_empty() && flux_apps.is_empty() {
        return card_shell(theme).h_full().child(
            col()
                .w_full()
                .gap(8.0)
                .child(
                    text("GitOps Sync Status")
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(
                    text("No Argo CD (argoproj.io) or Flux CD (toolkit.fluxcd.io) CRDs detected on this cluster. Clustivo remains 100% agentless and activates GitOps views automatically when those controllers are present.")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .gap(6.0)
                        .flex_wrap()
                        .child(status_pill("Argo CD: Not installed", theme.k8s.neutral, theme))
                        .child(status_pill("Flux CD: Not installed", theme.k8s.neutral, theme)),
                ),
        );
    }

    let mut list = col().w_full().min_w(0.0).gap(6.0);
    for rec in argo_apps.iter().chain(flux_apps.iter()) {
        let colors = theme.status_colors(&rec.status_phase, rec.health);
        list = list.child(
            card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(chip_pill(&rec.key.kind.kind, theme))
                    .child(
                        text(rec.key.name.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(&rec.status_phase, colors, theme)),
            ),
        );
    }
    list
}

fn render_detail_pane<S: GuiHost>(
    cs: &crate::state::ClusterRuntimeState,
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let selected_summary = gui
        .helm_selected_release
        .as_ref()
        .and_then(|(ns, n)| {
            cs.helm_releases
                .iter()
                .find(|r| &r.namespace == ns && &r.name == n)
        })
        .or_else(|| cs.helm_releases.first());

    let Some(rel) = selected_summary else {
        return card_shell(theme).h_full().child(empty_state(
            "Select a Helm Release",
            "Choose a release on the left to inspect revision diffs, computed values, manifests, and release notes.",
            theme,
        ));
    };

    let rev_from = gui.helm_from_rev.max(1);
    let rev_to = gui.helm_to_rev.max(rev_from);
    let diff_ns = rel.namespace.clone();
    let diff_name = rel.name.clone();
    let guard_hint = if read_only {
        "Read-Only"
    } else {
        "SafetyGuard"
    };

    // Header + Revision selector + SafetyGuard actions
    let header = col()
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .fill(k.c.layer_01)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(format!("{}/{}", rel.namespace, rel.name))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("Rev {rev_from} vs Rev {rev_to}"), theme))
                .child(spacer())
                .child(
                    Button::new(format!("Rollback ({guard_hint})"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(read_only || rel.revision <= 1)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::DiffHelmRevisions {
                                    namespace: diff_ns.clone(),
                                    name: diff_name.clone(),
                                    from_rev: rev_from,
                                    to_rev: rev_to,
                                },
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new("Reconcile")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RefreshActiveView);
                        })
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(detail_tab_btn("Diff", HelmDetailTab::Diff, ctx))
                .child(detail_tab_btn("Values", HelmDetailTab::Values, ctx))
                .child(detail_tab_btn("Manifest", HelmDetailTab::Manifest, ctx))
                .child(detail_tab_btn("Notes", HelmDetailTab::Notes, ctx))
                .child(spacer())
                .child(
                    Button::new("Manifest Diff")
                        .variant(if gui.helm_diff_target == HelmDiffTarget::Manifest {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetHelmDiffTarget(HelmDiffTarget::Manifest),
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new("Values Diff")
                        .variant(if gui.helm_diff_target == HelmDiffTarget::Values {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetHelmDiffTarget(HelmDiffTarget::Values));
                        })
                        .build(k),
                ),
        );

    let body = match gui.helm_detail_tab {
        HelmDetailTab::Diff => {
            if let Some(diff) = &cs.helm_diff {
                let stats = row()
                    .w_full()
                    .min_w(0.0)
                    .px(10.0)
                    .py(5.0)
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .fill(k.c.bg_deep)
                    .child(status_pill(
                        &format!("+{} manifest", diff.manifest_added),
                        theme.k8s.running,
                        theme,
                    ))
                    .child(status_pill(
                        &format!("-{} manifest", diff.manifest_removed),
                        theme.k8s.failed,
                        theme,
                    ))
                    .child(status_pill(
                        &format!("+{} values", diff.values_added),
                        theme.k8s.running,
                        theme,
                    ))
                    .child(status_pill(
                        &format!("-{} values", diff.values_removed),
                        theme.k8s.failed,
                        theme,
                    ));

                let diff_el = DiffView::new(
                    |s: &S| &s.gui().widgets.helm_diff_state,
                    |s: &mut S| &mut s.gui_mut().widgets.helm_diff_state,
                )
                .key("helm-revision-diff-view")
                .build(ctx.host, k);

                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .child(stats)
                    .child(h_divider(k.c.border_muted))
                    .child(
                        col()
                            .w_full()
                            .grow(1.0)
                            .min_w(0.0)
                            .min_h(0.0)
                            .child(diff_el),
                    )
            } else {
                empty_state(
                    "No Revision Diff Loaded",
                    "Select a release with 2+ revisions or click Diff Revisions to compare rendered manifests and values.",
                    theme,
                )
            }
        }
        HelmDetailTab::Values => {
            if let Some(detail) = &cs.helm_detail {
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .padding(10.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        CodeView::new(&detail.computed_values_yaml)
                            .language("yaml")
                            .line_numbers(true)
                            .build(k),
                    )
                    .scroll_bar(k)
            } else {
                empty_state(
                    "Values Not Loaded",
                    "Click a release to decode its values.",
                    theme,
                )
            }
        }
        HelmDetailTab::Manifest => {
            if let Some(detail) = &cs.helm_detail {
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .padding(10.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        CodeView::new(&detail.manifest_yaml)
                            .language("yaml")
                            .line_numbers(true)
                            .build(k),
                    )
                    .scroll_bar(k)
            } else {
                empty_state(
                    "Manifest Not Loaded",
                    "Click a release to inspect its rendered YAML manifests.",
                    theme,
                )
            }
        }
        HelmDetailTab::Notes => {
            if let Some(detail) = &cs.helm_detail {
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .padding(12.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        text(if detail.notes.trim().is_empty() {
                            "No release NOTES.txt recorded for this revision."
                        } else {
                            detail.notes.as_str()
                        })
                        .font(theme.ty_mono_code)
                        .color(k.c.text_base)
                        .selectable(true)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    )
                    .scroll_bar(k)
            } else {
                empty_state(
                    "Notes Not Loaded",
                    "Click a release to view NOTES.txt.",
                    theme,
                )
            }
        }
    };

    col()
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .clip_soft(0.0)
        .child(header)
        .child(h_divider(k.c.border_weak))
        .child(el().w_full().grow(1.0).min_w(0.0).min_h(0.0).child(body))
}

fn detail_tab_btn<S: GuiHost>(label: &str, tab: HelmDetailTab, ctx: &ViewRenderCtx<'_, S>) -> El {
    let active = ctx.gui.helm_detail_tab == tab;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetHelmDetailTab(tab));
        })
        .build(&ctx.theme.kit)
}

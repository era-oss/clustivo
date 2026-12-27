//! Native Helm v3 & GitOps Workbench (`F-12.1`–`F-12.5`):
//! - **Releases**: zero-CLI Secret/ConfigMap decoder, revision `DiffView`, `SafetyGuard`-guarded
//!   `Rollback` and `Uninstall` mutations.
//! - **Argo / Flux GitOps**: `Application`, `ApplicationSet`, `AppProject`, `Kustomization`,
//!   `HelmRelease`, real `Reconcile`, `Suspend/Resume`, and Argo Sync Dialog
//!   (Prune / Dry-run / Apply-only / Force / Target Revision).
//! - **Repo & Chart Browser**: `HelmListRepos`, `HelmAddRepo`, `HelmUpdateRepos`, `HelmSearchCharts`,
//!   safe Markdown README viewer, `values.schema.json` form fields & `helm template` dry-run diff.
//! - **GitOps Fleet Matrix**: cross-cluster Apps × Clusters sync matrix (`BuildGitOpsFleetMatrix`).

use std::cell::RefCell;
use std::hash::{Hash, Hasher};

use clustivo_i18n::{tr, tr_fmt};

type HelmNotesCacheKey = (String, u32, usize, u64);

thread_local! {
    static HELM_NOTES_REDACT_CACHE: RefCell<Option<(HelmNotesCacheKey, (String, usize))>> =
        const { RefCell::new(None) };
}

fn cached_redacted_helm_notes(name: &str, revision: u32, raw_notes: &str) -> (String, usize) {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    raw_notes.hash(&mut h);
    let key = (name.to_owned(), revision, raw_notes.len(), h.finish());
    HELM_NOTES_REDACT_CACHE.with(|slot| {
        if let Some((cached_key, cached_val)) = slot.borrow().as_ref()
            && *cached_key == key
        {
            return cached_val.clone();
        }
        let val = clustivo_core::redact_diagnostic_text(raw_notes, true);
        *slot.borrow_mut() = Some((key, val.clone()));
        val
    })
}
use clustivo_types::{
    GitOpsTool, HealthLevel, HelmChartSearchHit, HelmReleaseSummary, HelmRepoEntry,
    LocalDriftStatus,
};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::diff::DiffView;
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, Markdown, ScrollBar, TextInput};

use crate::components::status::{StatusGlyph, classify_status_glyph, status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_HELM;
use crate::state::{
    ConfirmActionKind, GuiAction, HelmDetailTab, HelmDiffTarget, HelmSubTab, InspectorTab,
};
use crate::theme::spacing;
use crate::view_state::HelmValuesViewMode;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

/// Returns `false` for `ApplicationSet` and `AppProject` which do not support Reconcile/Suspend (`T4-39`).
#[must_use]
fn gitops_supports_reconcile_suspend(kind: &str) -> bool {
    !matches!(kind, "ApplicationSet" | "AppProject")
}

/// Resolves an upgrade `chart_ref` by auto-matching cached chart search hits or repos (`T4-39`).
#[must_use]
fn resolve_default_chart_ref(
    chart_name: &str,
    hits: &[HelmChartSearchHit],
    repos: &[HelmRepoEntry],
) -> String {
    let trimmed = chart_name.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.starts_with("oci://") {
        return trimmed.to_owned();
    }
    if let Some(hit) = hits
        .iter()
        .find(|h| h.chart_name.eq_ignore_ascii_case(trimmed))
    {
        return format!("{}/{}", hit.repo_name, hit.chart_name);
    }
    if let Some(repo) = repos
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(trimmed))
        .or_else(|| (repos.len() == 1).then(|| &repos[0]))
    {
        return format!("{}/{trimmed}", repo.name);
    }
    trimmed.to_owned()
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let read_only = gui.is_read_only(None);

    let sub_tabs = row()
        .gap(4.0)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(sub_tab_btn(tr(lang, "nav.helm"), HelmSubTab::Releases, ctx))
        .child(sub_tab_btn(tr(lang, "nav.gitops"), HelmSubTab::GitOps, ctx))
        .child(sub_tab_btn(
            tr(lang, "helm.repos"),
            HelmSubTab::Catalog,
            ctx,
        ))
        .child(sub_tab_btn(
            tr(lang, "fleet.gitops_matrix"),
            HelmSubTab::FleetMatrix,
            ctx,
        ))
        .child(
            Button::new(tr(lang, "shell.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
        .padding(spacing::XL)
        .gap(spacing::MD)
        .child(workbench_header(
            tr(lang, "nav.helm"),
            tr(lang, "helm.subtitle"),
            Some(&ICON_HELM),
            Some(sub_tabs),
            theme,
        ));

    if gui.helm_sub_tab == HelmSubTab::Catalog {
        return root.child(render_repo_browser(ctx));
    }
    if gui.helm_sub_tab == HelmSubTab::FleetMatrix {
        return root.child(render_fleet_matrix(ctx));
    }

    let Some(cs) = gui.active_cluster_state() else {
        return root.child(empty_state_with_action(
            Some(&ICON_HELM),
            tr(lang, "nav.helm"),
            tr(lang, "helm.connect_hint"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveView);
            }),
        ));
    };

    if gui.helm_sub_tab == HelmSubTab::Releases && !cs.helm_releases.is_empty() {
        let total = cs.helm_releases.len();
        let deployed = cs
            .helm_releases
            .iter()
            .filter(|r| r.status.eq_ignore_ascii_case("deployed"))
            .count();
        let failed = cs
            .helm_releases
            .iter()
            .filter(|r| r.status.eq_ignore_ascii_case("failed"))
            .count();
        let other = total.saturating_sub(deployed + failed);
        let total_s = total.to_string();
        let dep_s = deployed.to_string();
        let fail_s = failed.to_string();
        let oth_s = other.to_string();
        let kpis = [
            KpiItem {
                key: "helm-kpi-total",
                label: tr(lang, "helm.kpi_releases"),
                value: &total_s,
                value_color: None,
                active: false,
            },
            KpiItem {
                key: "helm-kpi-deployed",
                label: tr(lang, "helm.kpi_deployed"),
                value: &dep_s,
                value_color: Some(theme.k8s.running.fg),
                active: false,
            },
            KpiItem {
                key: "helm-kpi-failed",
                label: tr(lang, "helm.kpi_failed"),
                value: &fail_s,
                value_color: Some(if failed > 0 {
                    theme.k8s.failed.fg
                } else {
                    k.c.text_muted
                }),
                active: failed > 0,
            },
            KpiItem {
                key: "helm-kpi-other",
                label: tr(lang, "helm.kpi_pending_other"),
                value: &oth_s,
                value_color: (other > 0).then_some(theme.k8s.pending.fg),
                active: false,
            },
        ];
        root = root.child(kpi_strip(&kpis, theme));
    }

    let left_panel = if gui.helm_sub_tab == HelmSubTab::Releases {
        render_releases_list(cs, ctx)
    } else {
        render_gitops_list(cs, read_only, ctx)
    };

    let right_panel = if gui.helm_sub_tab == HelmSubTab::GitOps && gui.argo_sync_dialog_open {
        render_argo_sync_dialog(read_only, ctx)
    } else {
        render_detail_pane(cs, read_only, ctx)
    };

    let split = row()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .flex_wrap()
        .shrink()
        .child(
            col()
                .w(320.0)
                .grow(1.0)
                .min_w(250.0)
                .min_h(240.0)
                .max_w(440.0)
                .child(left_panel),
        )
        .child(col().grow(2.0).min_w(300.0).min_h(240.0).child(right_panel));

    root = root.child(split);
    root
}

fn sub_tab_btn<S: GuiHost>(label: &str, tab: HelmSubTab, ctx: &ViewRenderCtx<'_, S>) -> El {
    let active = ctx.gui.helm_sub_tab == tab;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetHelmSubTab(tab));
        })
        .build(&ctx.theme.kit)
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
        return card_shell(theme).h_full().child(empty_state_with_action(
            Some(&ICON_HELM),
            tr(ctx.lang, "helm.empty_title"),
            tr(ctx.lang, "helm.empty_detail"),
            Some(tr(ctx.lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveView);
            }),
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
        let health = if rel.status.eq_ignore_ascii_case("deployed") {
            HealthLevel::Healthy
        } else if rel.status.eq_ignore_ascii_case("failed") {
            HealthLevel::Error
        } else {
            HealthLevel::Warning
        };
        let colors = theme.status_colors(&rel.status, health);

        list = list.child(
            col()
                .key(format!("helm-rel-{}-{}", rel.namespace, rel.name))
                .role("button")
                .label(tr_fmt(
                    ctx.lang,
                    "helm.release_a11y",
                    &[("ns", &rel.namespace), ("name", &rel.name)],
                ))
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        .child(status_pill(
                            &rel.status,
                            classify_status_glyph(&rel.status, health),
                            colors,
                            theme,
                        )),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(chip_pill(&rel.namespace, theme))
                        .child(chip_pill(
                            &tr_fmt(ctx.lang, "helm.rev_chip", &[("rev", &rev.to_string())]),
                            theme,
                        ))
                        .child(chip_pill(
                            &tr_fmt(ctx.lang, "helm.app_chip", &[("ver", &rel.app_version)]),
                            theme,
                        )),
                )
                .child(
                    text(tr_fmt(
                        ctx.lang,
                        "helm.chart_line",
                        &[("name", &rel.chart_name), ("ver", &rel.chart_version)],
                    ))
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
    read_only: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let argo_apps = cs
        .resources_by_kind
        .get("argoproj.io/v1alpha1/Application")
        .map_or(&[][..], Vec::as_slice);
    let argo_sets = cs
        .resources_by_kind
        .get("argoproj.io/v1alpha1/ApplicationSet")
        .map_or(&[][..], Vec::as_slice);
    let argo_projects = cs
        .resources_by_kind
        .get("argoproj.io/v1alpha1/AppProject")
        .map_or(&[][..], Vec::as_slice);
    let flux_ks = cs
        .resources_by_kind
        .get("kustomize.toolkit.fluxcd.io/v1/Kustomization")
        .map_or(&[][..], Vec::as_slice);
    let flux_hr = cs
        .resources_by_kind
        .get("helm.toolkit.fluxcd.io/v2/HelmRelease")
        .map_or(&[][..], Vec::as_slice);

    if argo_apps.is_empty()
        && argo_sets.is_empty()
        && argo_projects.is_empty()
        && flux_ks.is_empty()
        && flux_hr.is_empty()
    {
        return card_shell(theme).h_full().child(
            col()
                .w_full()
                .gap(8.0)
                .child(
                    text(tr(ctx.lang, "helm.gitops_status_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(
                    text(tr(ctx.lang, "helm.gitops_none_body"))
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
                        .shrink()
                        .min_w(0.0)
                        .child(status_pill(
                            tr(ctx.lang, "helm.argo_not_installed"),
                            StatusGlyph::CircleDashed,
                            theme.k8s.neutral,
                            theme,
                        ))
                        .child(status_pill(
                            tr(ctx.lang, "helm.flux_not_installed"),
                            StatusGlyph::CircleDashed,
                            theme.k8s.neutral,
                            theme,
                        )),
                ),
        );
    }

    let mut list = col().w_full().min_w(0.0).gap(6.0);
    let items: Vec<(&clustivo_types::ResourceRecord, GitOpsTool)> = argo_apps
        .iter()
        .map(|r| (r, GitOpsTool::ArgoCd))
        .chain(argo_sets.iter().map(|r| (r, GitOpsTool::ArgoCd)))
        .chain(argo_projects.iter().map(|r| (r, GitOpsTool::ArgoCd)))
        .chain(flux_ks.iter().map(|r| (r, GitOpsTool::FluxKustomization)))
        .chain(flux_hr.iter().map(|r| (r, GitOpsTool::FluxHelmRelease)))
        .collect();

    let lang = ctx.lang;
    for (rec, tool) in items {
        let colors = theme.status_colors(&rec.status_phase, rec.health);
        let key_reconcile = rec.key.clone();
        let key_suspend = rec.key.clone();
        let key_sync = rec.key.clone();
        let key_inspect = rec.key.clone();
        let is_suspended = rec.status_phase.eq_ignore_ascii_case("suspended");
        let is_app = rec.key.kind.kind == "Application";
        let can_reconcile_suspend = gitops_supports_reconcile_suspend(&rec.key.kind.kind);

        let mut actions_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y();
        if can_reconcile_suspend {
            actions_row = actions_row
                .child(
                    Button::new(tr(lang, "gitops.reconcile"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::GitOpsReconcile {
                                    key: key_reconcile.clone(),
                                    tool,
                                }),
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new(if is_suspended {
                        tr(lang, "action.resume")
                    } else {
                        tr(lang, "gitops.suspend")
                    })
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(read_only)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestMutation(ConfirmActionKind::GitOpsSuspend {
                                key: key_suspend.clone(),
                                tool,
                                suspend: !is_suspended,
                            }),
                        );
                    })
                    .build(k),
                );
        } else {
            actions_row = actions_row.child(
                Button::new(tr(lang, "table.inspect"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenInspector {
                                key: key_inspect.clone(),
                                tab: InspectorTab::Overview,
                            },
                        );
                    })
                    .build(k),
            );
        }
        if is_app {
            actions_row = actions_row.child(
                Button::new(tr(lang, "gitops.sync"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(read_only)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenArgoSyncDialogFor(key_sync.clone()));
                    })
                    .build(k),
            );
        }

        list = list.child(
            card_shell(theme)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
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
                        .child(status_pill(
                            &rec.status_phase,
                            classify_status_glyph(&rec.status_phase, rec.health),
                            colors,
                            theme,
                        )),
                )
                .child(actions_row),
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

fn render_argo_sync_dialog<S: GuiHost>(read_only: bool, ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let opts = &gui.argo_sync_options;

    let Some(target_key) = gui.argo_sync_target.clone() else {
        return card_shell(theme)
            .key("argo-sync-dialog")
            .gap(10.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .center_y()
                    .child(
                        text(tr(lang, "gitops.sync"))
                            .font(theme.ty_section)
                            .color(k.c.text_base)
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(tr(lang, "action.close"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CloseArgoSyncDialog);
                            })
                            .build(k),
                    ),
            )
            .child(
                text(tr(lang, "helm.argo_select_hint"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
    };

    let flag_btn = |label: &str, active: bool, field: &'static str| {
        Button::new(label)
            .variant(if active {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleArgoSyncOption(field));
            })
            .build(k)
    };

    card_shell(theme)
        .key("argo-sync-dialog")
        .gap(10.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .child(
                    text(tr(lang, "gitops.sync"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "action.close"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CloseArgoSyncDialog);
                        })
                        .build(k),
                ),
        )
        .child(
            text(tr_fmt(
                lang,
                "helm.target_line",
                &[("target", &target_key.display_qualified())],
            ))
            .font(theme.ty_mono_num)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(flag_btn(tr(lang, "gitops.sync_prune"), opts.prune, "prune"))
                .child(flag_btn(
                    tr(lang, "gitops.sync_dry_run"),
                    opts.dry_run,
                    "dry_run",
                ))
                .child(flag_btn(
                    tr(lang, "gitops.sync_apply_only"),
                    opts.apply_only,
                    "apply_only",
                ))
                .child(flag_btn(tr(lang, "gitops.sync_force"), opts.force, "force")),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(
                    text(tr(lang, "helm.revision"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(
                    TextInput::new(&gui.widgets.argo_sync_rev_edit)
                        .placeholder("HEAD / main / v1.2.3")
                        .label(tr(lang, "helm.revision"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.argo_sync_rev_edit)
                        .build(k),
                ),
        )
        .child(
            row().w_full().gap(8.0).child(spacer()).child(
                Button::new(tr(lang, "gitops.sync"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(read_only)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SubmitArgoSync(target_key.clone()));
                    })
                    .build(k),
            ),
        )
}

fn render_repo_browser<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let repo_bar = card_shell(theme)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "helm.repos"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "shell.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::HelmListRepos);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "helm.update_repos"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::HelmUpdateRepos);
                        })
                        .build(k),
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
                    TextInput::new(&gui.widgets.helm_repo_name_edit)
                        .placeholder(tr(lang, "helm.repo_name_placeholder"))
                        .label(tr(lang, "helm.repo_name_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.helm_repo_name_edit)
                        .build(k)
                        .w(140.0),
                )
                .child(
                    TextInput::new(&gui.widgets.helm_repo_url_edit)
                        .placeholder("https://charts.bitnami.com/bitnami")
                        .label(tr(lang, "helm.repo_url_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.helm_repo_url_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "helm.add_repo"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.helm_repo_name_edit.text.clone();
                            let url = s.gui().widgets.helm_repo_url_edit.text.clone();
                            dispatch(s, tx, GuiAction::HelmAddRepo { name, url });
                        })
                        .build(k),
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
                    TextInput::new(&gui.widgets.helm_install_release_edit)
                        .placeholder(tr(lang, "helm.install_release_placeholder"))
                        .label(tr(lang, "helm.install_release_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.helm_install_release_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.helm_dry_run_values_edit)
                        .placeholder(tr(lang, "helm.values_yaml_placeholder"))
                        .label(tr(lang, "helm.values_yaml_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.helm_dry_run_values_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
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
                    TextInput::new(&gui.widgets.helm_chart_search_edit)
                        .placeholder(tr(lang, "helm.search_charts_placeholder"))
                        .label(tr(lang, "helm.search_charts_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.helm_chart_search_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let q = s.gui().widgets.helm_chart_search_edit.text.clone();
                            dispatch(s, tx, GuiAction::HelmSearchCharts(q));
                        })
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "helm.search_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let q = s.gui().widgets.helm_chart_search_edit.text.clone();
                            dispatch(s, tx, GuiAction::HelmSearchCharts(q));
                        })
                        .build(k),
                ),
        );

    let mut repos_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for r in &gui.helm_repos {
        repos_row = repos_row.child(chip_pill(&format!("{} ({})", r.name, r.url), theme));
    }

    let read_only = gui.is_read_only(None);
    let mut hits_col = col().w_full().min_w(0.0).gap(6.0);
    if gui.helm_chart_hits.is_empty() {
        hits_col = hits_col.child(empty_state_with_action(
            Some(&ICON_HELM),
            tr(lang, "helm.search_empty_title"),
            tr(lang, "helm.search_empty_detail"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        ));
    } else {
        for hit in &gui.helm_chart_hits {
            let chart_ref = format!("{}/{}", hit.repo_name, hit.chart_name);
            let ref_readme = chart_ref.clone();
            let ref_dry = chart_ref.clone();
            let ref_install = chart_ref.clone();
            let ref_upgrade = chart_ref.clone();
            let install_ver = hit.chart_version.clone();
            let upgrade_ver = hit.chart_version.clone();
            let release_name = hit.chart_name.clone();
            let release_install = hit.chart_name.clone();
            let release_upgrade = hit.chart_name.clone();
            hits_col = hits_col.child(
                card_shell(theme)
                    .key(format!("helm-chart-{}-{}", hit.repo_name, hit.chart_name))
                    .gap(4.0)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .shrink()
                            .center_y()
                            .child(
                                text(chart_ref)
                                    .font(theme.ty_mono_num)
                                    .color(k.c.text_base)
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(chip_pill(&hit.chart_version, theme))
                            .child(
                                Button::new(tr(lang, "helm.readme"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::HelmFetchChartReadme(ref_readme.clone()),
                                        );
                                    })
                                    .build(k),
                            )
                            .child(
                                Button::new(tr(lang, "action.dry_run"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        let vals =
                                            s.gui().widgets.helm_dry_run_values_edit.text.clone();
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::HelmTemplateDryRun {
                                                release_name: release_name.clone(),
                                                chart_ref: ref_dry.clone(),
                                                values_yaml: vals,
                                            },
                                        );
                                    })
                                    .build(k),
                            )
                            .child(
                                Button::new(tr(lang, "helm.install"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .disabled(read_only)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        let custom = s
                                            .gui()
                                            .widgets
                                            .helm_install_release_edit
                                            .text
                                            .trim()
                                            .to_owned();
                                        let rel = if custom.is_empty() {
                                            release_install.clone()
                                        } else {
                                            custom
                                        };
                                        let vals =
                                            s.gui().widgets.helm_dry_run_values_edit.text.clone();
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::HelmInstallChart {
                                                release_name: rel,
                                                chart_ref: ref_install.clone(),
                                                values_yaml: vals,
                                                version: Some(install_ver.clone()),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key(format!(
                                        "helm-install-btn-{}-{}",
                                        hit.repo_name, hit.chart_name
                                    )),
                            )
                            .child(
                                Button::new(tr(lang, "helm.upgrade"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .disabled(read_only)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        let custom = s
                                            .gui()
                                            .widgets
                                            .helm_install_release_edit
                                            .text
                                            .trim()
                                            .to_owned();
                                        let rel = if custom.is_empty() {
                                            release_upgrade.clone()
                                        } else {
                                            custom
                                        };
                                        let vals =
                                            s.gui().widgets.helm_dry_run_values_edit.text.clone();
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::HelmUpgradeRelease {
                                                release_name: rel,
                                                chart_ref: ref_upgrade.clone(),
                                                values_yaml: vals,
                                                version: Some(upgrade_ver.clone()),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key(format!(
                                        "helm-upgrade-btn-{}-{}",
                                        hit.repo_name, hit.chart_name
                                    )),
                            ),
                    )
                    .child(
                        text(hit.description.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
    }

    let mut preview_col = col().w_full().min_w(0.0).gap(8.0);
    if let Some(readme) = &gui.helm_selected_readme {
        let mut readme_card = card_shell(theme)
            .gap(8.0)
            .child(
                text(tr_fmt(
                    lang,
                    "helm.readme_header",
                    &[("chart", &readme.chart_ref)],
                ))
                .font(theme.ty_section)
                .color(k.c.text_base),
            )
            .child(Markdown::new(&readme.readme_markdown).build(k));

        // Dynamic values.schema.json form fields (F-12.5)
        if let Some(props) = readme
            .values_schema_json
            .as_ref()
            .and_then(|v| v.get("properties"))
            .and_then(|p| p.as_object())
        {
            let mut schema_form = col().w_full().gap(6.0).child(
                text(tr(lang, "helm.schema_form_title"))
                    .font(theme.ty_overline)
                    .color(k.c.text_accent),
            );
            for (field, spec) in props.iter().take(6) {
                let typ = spec
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("string");
                let key_name = field.clone();
                let preset_val = gui
                    .helm_schema_values
                    .get(field)
                    .cloned()
                    .or_else(|| spec.get("default").map(|d| d.to_string()))
                    .unwrap_or_else(|| "1".to_owned());
                schema_form = schema_form.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(chip_pill(&format!("{field}: {typ}"), theme))
                        .child(chip_pill(
                            &tr_fmt(lang, "helm.val_chip", &[("val", &preset_val)]),
                            theme,
                        ))
                        .child(
                            Button::new(tr(lang, "helm.apply_default_btn"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SetHelmSchemaField {
                                            key: key_name.clone(),
                                            value: preset_val.clone(),
                                        },
                                    );
                                })
                                .build(k),
                        ),
                );
            }
            readme_card = readme_card
                .child(h_divider(k.c.border_muted))
                .child(schema_form);
        }
        let rd_chart_ref = readme.chart_ref.clone();
        let rd_chart_ref_up = readme.chart_ref.clone();
        let rd_rel_default = readme
            .chart_ref
            .split('/')
            .next_back()
            .unwrap_or("release")
            .to_owned();
        let rd_rel_default_up = rd_rel_default.clone();
        readme_card = readme_card.child(h_divider(k.c.border_muted)).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "helm.install_with_schema_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let custom = s
                                .gui()
                                .widgets
                                .helm_install_release_edit
                                .text
                                .trim()
                                .to_owned();
                            let rel = if custom.is_empty() {
                                rd_rel_default.clone()
                            } else {
                                custom
                            };
                            let vals = s.gui().widgets.helm_dry_run_values_edit.text.clone();
                            dispatch(
                                s,
                                tx,
                                GuiAction::HelmInstallChart {
                                    release_name: rel,
                                    chart_ref: rd_chart_ref.clone(),
                                    values_yaml: vals,
                                    version: None,
                                },
                            );
                        })
                        .build(k)
                        .key("helm-schema-install-btn"),
                )
                .child(
                    Button::new(tr(lang, "helm.upgrade_with_schema_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let custom = s
                                .gui()
                                .widgets
                                .helm_install_release_edit
                                .text
                                .trim()
                                .to_owned();
                            let rel = if custom.is_empty() {
                                rd_rel_default_up.clone()
                            } else {
                                custom
                            };
                            let vals = s.gui().widgets.helm_dry_run_values_edit.text.clone();
                            dispatch(
                                s,
                                tx,
                                GuiAction::HelmUpgradeRelease {
                                    release_name: rel,
                                    chart_ref: rd_chart_ref_up.clone(),
                                    values_yaml: vals,
                                    version: None,
                                },
                            );
                        })
                        .build(k)
                        .key("helm-schema-upgrade-btn"),
                ),
        );
        preview_col = preview_col.child(readme_card);
    }

    if let Some(dry) = &gui.helm_template_preview {
        preview_col = preview_col.child(
            card_shell(theme)
                .gap(6.0)
                .child(
                    text(format!("helm template dry-run: {}", dry.release_name))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(
                    CodeView::new(&dry.rendered_yaml)
                        .language("yaml")
                        .line_numbers(true)
                        .build(k),
                ),
        );
    }

    let content = col()
        .key("helm-repo-browser")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(repo_bar)
        .child(repos_row)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .flex_wrap()
                .shrink()
                .child(col().grow(1.0).min_w(260.0).child(hits_col))
                .child(col().grow(1.0).min_w(260.0).child(preview_col)),
        );

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
}

fn render_fleet_matrix<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(ctx.lang, "helm.build_matrix_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::BuildGitOpsFleetMatrix);
        })
        .build(k);

    let mut content = col()
        .key("gitops-fleet-matrix")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .child(
                    text(tr(ctx.lang, "helm.fleet_matrix_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(refresh_btn),
        );

    let Some(matrix) = &gui.gitops_fleet_matrix else {
        return content.child(empty_state_with_action(
            Some(&ICON_HELM),
            tr(ctx.lang, "helm.fleet_matrix_empty_title"),
            tr(ctx.lang, "helm.fleet_matrix_empty_detail"),
            Some(tr(ctx.lang, "helm.build_matrix_btn")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::BuildGitOpsFleetMatrix);
            }),
        ));
    };

    for app in &matrix.apps {
        let mut cells_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for cid in &matrix.clusters {
            if let Some(cell) = matrix
                .cells
                .iter()
                .find(|c| &c.app_name == app && &c.cluster_id == cid)
            {
                let health = if cell.sync_status.eq_ignore_ascii_case("synced")
                    && cell.health_status.eq_ignore_ascii_case("healthy")
                {
                    HealthLevel::Healthy
                } else if cell.suspended {
                    HealthLevel::Pending
                } else {
                    HealthLevel::Warning
                };
                cells_row = cells_row.child(status_pill(
                    &format!("{}: {}", cid.0, cell.sync_status),
                    if cell.suspended {
                        StatusGlyph::Square
                    } else {
                        classify_status_glyph(&cell.sync_status, health)
                    },
                    theme.status_colors(&cell.sync_status, health),
                    theme,
                ));
            } else {
                cells_row = cells_row.child(chip_pill(&format!("{}: —", cid.0), theme));
            }
        }
        content = content.child(
            card_shell(theme)
                .gap(6.0)
                .child(
                    text(app.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base),
                )
                .child(cells_row),
        );
    }

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(content)
        .scroll_bar(k)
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
        return card_shell(theme).h_full().child(empty_state_with_action(
            Some(&ICON_HELM),
            tr(ctx.lang, "helm.select_release_title"),
            tr(ctx.lang, "helm.select_release_detail"),
            None,
            theme,
            None::<fn(&mut S, &mut Tx)>,
        ));
    };

    let rev_from = gui.helm_from_rev.max(1);
    let rev_to = gui.helm_to_rev.max(rev_from);
    let guard_hint = if read_only {
        tr(ctx.lang, "shell.read_only_badge")
    } else {
        tr(ctx.lang, "helm.safety_guard_label")
    };

    let up_rel = rel.name.clone();
    let default_chart_ref =
        resolve_default_chart_ref(&rel.chart_name, &gui.helm_chart_hits, &gui.helm_repos);
    let up_chart_default = default_chart_ref.clone();
    let up_ver = rel.chart_version.clone();
    let rb_cid = cs.entry.cluster_id.clone();
    let rb_ns = rel.namespace.clone();
    let rb_name = rel.name.clone();
    let un_cid = cs.entry.cluster_id.clone();
    let un_ns = rel.namespace.clone();
    let un_name = rel.name.clone();
    let diff_ns = rel.namespace.clone();
    let diff_name = rel.name.clone();
    let drift_ns = rel.namespace.clone();
    let drift_name = rel.name.clone();
    let drift_rev = rel.revision;
    let hooks_active = gui.view_states.helm.hooks_tab_active;
    let hooks_count = cs.helm_detail.as_ref().map_or(0, |d| d.hooks.len());

    // Available revisions selector (`T4-53`)
    let mut available_revs: Vec<u32> = cs
        .helm_detail
        .as_ref()
        .map(|d| d.available_revisions.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| (1..=rel.revision.max(1)).rev().collect());
    available_revs.sort_unstable_by(|a, b| b.cmp(a));
    available_revs.dedup();
    let current_detail_rev = cs
        .helm_detail
        .as_ref()
        .map(|d| d.summary.revision)
        .unwrap_or(rel.revision);

    let mut rev_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}:", tr(ctx.lang, "helm.revision")))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
    for rev_num in available_revs.iter().copied().take(12) {
        let rev_ns = rel.namespace.clone();
        let rev_name = rel.name.clone();
        let active = rev_num == current_detail_rev;
        rev_bar = rev_bar.child(
            Button::new(format!("r{rev_num}"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SelectHelmRelease {
                            namespace: rev_ns.clone(),
                            name: rev_name.clone(),
                            revision: rev_num,
                        },
                    );
                })
                .build(k)
                .key(format!("helm-rev-pick-{rev_num}")),
        );
    }

    // Editable `chart_ref` input for Upgrade (`T4-39`), auto-matching cached repo when available
    let upgrade_chart_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(ctx.lang, "helm.upgrade_chart_ref_label"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        )
        .child(
            TextInput::new(&gui.widgets.helm_repo_name_edit)
                .placeholder(tr_fmt(
                    ctx.lang,
                    "helm.upgrade_chart_ref_placeholder",
                    &[("chart_ref", &default_chart_ref)],
                ))
                .label(tr(ctx.lang, "helm.upgrade_chart_ref_a11y"))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.helm_repo_name_edit)
                .build(k)
                .key("helm-upgrade-chart-ref-input")
                .grow(1.0)
                .min_w(180.0),
        );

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
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(format!("{}/{}", rel.namespace, rel.name))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    if !hooks_active && gui.helm_detail_tab == HelmDetailTab::LiveDrift {
                        el().shrink_by(0.0)
                    } else {
                        chip_pill(
                            &tr_fmt(
                                ctx.lang,
                                "helm.rev_compare_chip",
                                &[("from", &rev_from.to_string()), ("to", &rev_to.to_string())],
                            ),
                            theme,
                        )
                    },
                )
                .child(spacer())
                .child(
                    Button::new(tr(ctx.lang, "helm.upgrade"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let vals = s.gui().widgets.helm_dry_run_values_edit.text.clone();
                            let edited = s.gui().widgets.helm_repo_name_edit.text.trim().to_owned();
                            let chart_ref = if edited.is_empty() {
                                up_chart_default.clone()
                            } else {
                                edited
                            };
                            dispatch(
                                s,
                                tx,
                                GuiAction::HelmUpgradeRelease {
                                    release_name: up_rel.clone(),
                                    chart_ref,
                                    values_yaml: vals,
                                    version: Some(up_ver.clone()),
                                },
                            );
                        })
                        .build(k)
                        .key("helm-detail-upgrade-btn"),
                )
                .child(
                    Button::new(tr(ctx.lang, "helm.diff_revisions"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    Button::new(tr(ctx.lang, "helm.drift.check_live_drift"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            s.gui_mut().view_states.helm.hooks_tab_active = false;
                            dispatch(s, tx, GuiAction::SetHelmDetailTab(HelmDetailTab::LiveDrift));
                            dispatch(
                                s,
                                tx,
                                GuiAction::CheckHelmLiveDrift {
                                    namespace: drift_ns.clone(),
                                    release_name: drift_name.clone(),
                                    revision: drift_rev,
                                },
                            );
                        })
                        .build(k)
                        .key("helm-check-live-drift-btn"),
                )
                .child(
                    Button::new(format!("{} ({guard_hint})", tr(ctx.lang, "helm.rollback")))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(read_only || rel.revision <= 1)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::HelmRollback {
                                    cluster_id: rb_cid.clone(),
                                    namespace: rb_ns.clone(),
                                    release_name: rb_name.clone(),
                                    revision: rev_from,
                                }),
                            );
                        })
                        .build(k)
                        .key("helm-rollback-btn"),
                )
                .child(
                    Button::new(tr(ctx.lang, "helm.uninstall"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(read_only)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestMutation(ConfirmActionKind::HelmUninstall {
                                    cluster_id: un_cid.clone(),
                                    namespace: un_ns.clone(),
                                    release_name: un_name.clone(),
                                    keep_history: false,
                                }),
                            );
                        })
                        .build(k)
                        .key("helm-uninstall-btn"),
                ),
        )
        .child(upgrade_chart_bar)
        .child(rev_bar)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(5.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(detail_tab_btn(
                    tr(ctx.lang, "inspector.diff"),
                    HelmDetailTab::Diff,
                    hooks_active,
                    ctx,
                ))
                .child(detail_tab_btn(
                    tr(ctx.lang, "helm.values"),
                    HelmDetailTab::Values,
                    hooks_active,
                    ctx,
                ))
                .child(detail_tab_btn(
                    tr(ctx.lang, "helm.manifest"),
                    HelmDetailTab::Manifest,
                    hooks_active,
                    ctx,
                ))
                .child(detail_tab_btn(
                    tr(ctx.lang, "helm.notes_tab"),
                    HelmDetailTab::Notes,
                    hooks_active,
                    ctx,
                ))
                .child(
                    detail_tab_btn(
                        tr(ctx.lang, "helm.drift.tab"),
                        HelmDetailTab::LiveDrift,
                        hooks_active,
                        ctx,
                    )
                    .key("helm-detail-live-drift-tab"),
                )
                .child(
                    Button::new(tr_fmt(
                        ctx.lang,
                        "helm.hooks_tab_count",
                        &[("count", &hooks_count.to_string())],
                    ))
                    .variant(if hooks_active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, _tx: &mut Tx| {
                        s.gui_mut().view_states.helm.hooks_tab_active = true;
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key("helm-detail-hooks-tab"),
                )
                .child(spacer())
                .child(
                    if !hooks_active && gui.helm_detail_tab == HelmDetailTab::LiveDrift {
                        el().shrink_by(0.0)
                    } else {
                        row()
                            .shrink_by(0.0)
                            .gap(5.0)
                            .center_y()
                            .child(
                                Button::new(tr(ctx.lang, "helm.manifest_diff_btn"))
                                    .variant(if gui.helm_diff_target == HelmDiffTarget::Manifest {
                                        ButtonVariant::Submit
                                    } else {
                                        ButtonVariant::Ghost
                                    })
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        s.gui_mut().view_states.helm.hooks_tab_active = false;
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::SetHelmDiffTarget(HelmDiffTarget::Manifest),
                                        );
                                    })
                                    .build(k),
                            )
                            .child(
                                Button::new(tr(ctx.lang, "helm.values_diff_btn"))
                                    .variant(if gui.helm_diff_target == HelmDiffTarget::Values {
                                        ButtonVariant::Submit
                                    } else {
                                        ButtonVariant::Ghost
                                    })
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut S, tx: &mut Tx| {
                                        s.gui_mut().view_states.helm.hooks_tab_active = false;
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::SetHelmDiffTarget(HelmDiffTarget::Values),
                                        );
                                    })
                                    .build(k),
                            )
                    },
                ),
        );

    let body = if hooks_active {
        if let Some(detail) = &cs.helm_detail {
            if detail.hooks.is_empty() {
                empty_state_with_action(
                    Some(&ICON_HELM),
                    tr(ctx.lang, "helm.no_hooks_title"),
                    tr(ctx.lang, "helm.no_hooks_detail"),
                    None,
                    theme,
                    None::<fn(&mut S, &mut Tx)>,
                )
            } else {
                let mut hooks_col = col().w_full().min_w(0.0).padding(10.0).gap(8.0);
                for h in &detail.hooks {
                    let is_test = h.events.iter().any(|e| e.eq_ignore_ascii_case("test"));
                    let is_delete = h
                        .events
                        .iter()
                        .any(|e| e.to_ascii_lowercase().contains("delete"));
                    let is_upgrade_or_install = h.events.iter().any(|e| {
                        let lower = e.to_ascii_lowercase();
                        lower.contains("install")
                            || lower.contains("upgrade")
                            || lower.contains("rollback")
                    });
                    let mut hook_hdr = row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(chip_pill(&h.kind, theme))
                        .child(
                            text(h.name.clone())
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(100.0),
                        );
                    if is_test {
                        hook_hdr = hook_hdr.child(status_pill(
                            tr(ctx.lang, "helm.hook_test"),
                            StatusGlyph::CirclePartial,
                            k.c.info,
                            theme,
                        ));
                    }
                    if is_delete {
                        hook_hdr = hook_hdr.child(status_pill(
                            tr(ctx.lang, "helm.hook_delete"),
                            StatusGlyph::Triangle,
                            theme.k8s.pending,
                            theme,
                        ));
                    } else if is_upgrade_or_install {
                        hook_hdr = hook_hdr.child(status_pill(
                            tr(ctx.lang, "helm.hook_lifecycle"),
                            StatusGlyph::CircleFilled,
                            theme.k8s.running,
                            theme,
                        ));
                    }
                    hook_hdr = hook_hdr.child(chip_pill(
                        &tr_fmt(
                            ctx.lang,
                            "helm.hook_weight",
                            &[("weight", &h.weight.to_string())],
                        ),
                        theme,
                    ));
                    let events_str = if h.events.is_empty() {
                        "none".to_owned()
                    } else {
                        h.events.join(", ")
                    };
                    hooks_col = hooks_col.child(
                        card_shell(theme).gap(4.0).child(hook_hdr).child(
                            text(tr_fmt(
                                ctx.lang,
                                "helm.hook_meta",
                                &[("events", &events_str), ("path", &h.path)],
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                        ),
                    );
                }
                col()
                    .w_full()
                    .grow(1.0)
                    .min_w(0.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(hooks_col)
                    .scroll_bar(k)
            }
        } else {
            empty_state_with_action(
                Some(&ICON_HELM),
                tr(ctx.lang, "helm.hooks_not_loaded_title"),
                tr(ctx.lang, "helm.hooks_not_loaded_detail"),
                None,
                theme,
                None::<fn(&mut S, &mut Tx)>,
            )
        }
    } else {
        match gui.helm_detail_tab {
            HelmDetailTab::Diff => {
                if let Some(diff) = &cs.helm_diff {
                    let stats = row()
                        .w_full()
                        .min_w(0.0)
                        .px(10.0)
                        .py(5.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .fill(k.c.bg_deep)
                        .child(status_pill(
                            &tr_fmt(
                                ctx.lang,
                                "helm.diff_manifest_added",
                                &[("count", &diff.manifest_added.to_string())],
                            ),
                            StatusGlyph::CircleFilled,
                            theme.k8s.running,
                            theme,
                        ))
                        .child(status_pill(
                            &tr_fmt(
                                ctx.lang,
                                "helm.diff_manifest_removed",
                                &[("count", &diff.manifest_removed.to_string())],
                            ),
                            StatusGlyph::Diamond,
                            theme.k8s.failed,
                            theme,
                        ))
                        .child(status_pill(
                            &tr_fmt(
                                ctx.lang,
                                "helm.diff_values_added",
                                &[("count", &diff.values_added.to_string())],
                            ),
                            StatusGlyph::CircleFilled,
                            theme.k8s.running,
                            theme,
                        ))
                        .child(status_pill(
                            &tr_fmt(
                                ctx.lang,
                                "helm.diff_values_removed",
                                &[("count", &diff.values_removed.to_string())],
                            ),
                            StatusGlyph::Diamond,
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
                    empty_state_with_action(
                        Some(&ICON_HELM),
                        tr(ctx.lang, "helm.diff_empty_title"),
                        tr(ctx.lang, "helm.diff_empty_detail"),
                        None,
                        theme,
                        None::<fn(&mut S, &mut Tx)>,
                    )
                }
            }
            HelmDetailTab::Values => {
                if let Some(detail) = &cs.helm_detail {
                    let val_mode = gui.view_states.helm.values_mode;
                    let (selected_yaml, empty_comment) = match val_mode {
                        HelmValuesViewMode::User => (
                            detail.user_values_yaml.as_str(),
                            tr(ctx.lang, "helm.no_user_values"),
                        ),
                        HelmValuesViewMode::Default => (
                            detail.default_values_yaml.as_str(),
                            tr(ctx.lang, "helm.no_default_values"),
                        ),
                        HelmValuesViewMode::Computed => (
                            detail.computed_values_yaml.as_str(),
                            tr(ctx.lang, "helm.no_computed_values"),
                        ),
                    };
                    let shown_yaml = if selected_yaml.trim().is_empty() {
                        empty_comment
                    } else {
                        selected_yaml
                    };
                    let mode_bar = row()
                        .w_full()
                        .min_w(0.0)
                        .px(10.0)
                        .py(6.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .fill(k.c.bg_deep)
                        .child(
                            Button::new(tr(ctx.lang, "helm.values_mode_user"))
                                .variant(if val_mode == HelmValuesViewMode::User {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Outline
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    s.gui_mut().view_states.helm.values_mode =
                                        HelmValuesViewMode::User;
                                    s.gui_mut().bump_revision();
                                })
                                .build(k)
                                .key("helm-values-mode-user"),
                        )
                        .child(
                            Button::new(tr(ctx.lang, "helm.values_mode_default"))
                                .variant(if val_mode == HelmValuesViewMode::Default {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Outline
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    s.gui_mut().view_states.helm.values_mode =
                                        HelmValuesViewMode::Default;
                                    s.gui_mut().bump_revision();
                                })
                                .build(k)
                                .key("helm-values-mode-default"),
                        )
                        .child(
                            Button::new(tr(ctx.lang, "helm.values_mode_computed"))
                                .variant(if val_mode == HelmValuesViewMode::Computed {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Outline
                                })
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, _tx: &mut Tx| {
                                    s.gui_mut().view_states.helm.values_mode =
                                        HelmValuesViewMode::Computed;
                                    s.gui_mut().bump_revision();
                                })
                                .build(k)
                                .key("helm-values-mode-computed"),
                        );
                    col()
                        .w_full()
                        .grow(1.0)
                        .min_w(0.0)
                        .min_h(0.0)
                        .child(mode_bar)
                        .child(h_divider(k.c.border_muted))
                        .child(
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
                                    CodeView::new(shown_yaml)
                                        .language("yaml")
                                        .line_numbers(true)
                                        .build(k),
                                )
                                .scroll_bar(k),
                        )
                } else {
                    empty_state_with_action(
                        Some(&ICON_HELM),
                        tr(ctx.lang, "helm.values_not_loaded_title"),
                        tr(ctx.lang, "helm.values_not_loaded_detail"),
                        None,
                        theme,
                        None::<fn(&mut S, &mut Tx)>,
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
                    empty_state_with_action(
                        Some(&ICON_HELM),
                        tr(ctx.lang, "helm.manifest_not_loaded_title"),
                        tr(ctx.lang, "helm.manifest_not_loaded_detail"),
                        None,
                        theme,
                        None::<fn(&mut S, &mut Tx)>,
                    )
                }
            }
            HelmDetailTab::Notes => {
                if let Some(detail) = &cs.helm_detail {
                    let has_notes = !detail.notes.trim().is_empty();
                    let (redacted_notes, redacted_count) = if has_notes {
                        cached_redacted_helm_notes(
                            &detail.summary.name,
                            detail.summary.revision,
                            &detail.notes,
                        )
                    } else {
                        (tr(ctx.lang, "helm.no_notes_recorded").to_owned(), 0)
                    };
                    let copy_notes = redacted_notes.clone();
                    let mut notes_hdr = row()
                        .w_full()
                        .min_w(0.0)
                        .px(10.0)
                        .py(6.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .fill(k.c.bg_deep)
                        .child(
                            text(tr(ctx.lang, "helm.notes_header"))
                                .font(theme.ty_overline)
                                .color(k.c.text_muted)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        );
                    if redacted_count > 0 {
                        notes_hdr = notes_hdr.child(status_pill(
                            &tr_fmt(
                                ctx.lang,
                                "helm.notes_redacted",
                                &[("count", &redacted_count.to_string())],
                            ),
                            StatusGlyph::CircleFilled,
                            theme.k8s.running,
                            theme,
                        ));
                    }
                    notes_hdr = notes_hdr.child(
                        Button::new(tr(ctx.lang, "helm.copy_notes_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .disabled(!has_notes)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::CopyText {
                                        label: "Helm NOTES.txt".to_owned(),
                                        text: copy_notes.clone(),
                                        sensitive: false,
                                    },
                                );
                            })
                            .build(k)
                            .key("helm-copy-notes-btn"),
                    );
                    col()
                        .w_full()
                        .grow(1.0)
                        .min_w(0.0)
                        .min_h(0.0)
                        .child(notes_hdr)
                        .child(h_divider(k.c.border_muted))
                        .child(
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
                                    text(redacted_notes)
                                        .font(theme.ty_mono_code)
                                        .color(k.c.text_base)
                                        .selectable(true)
                                        .wrap()
                                        .w_full()
                                        .min_w(0.0),
                                )
                                .scroll_bar(k),
                        )
                } else {
                    empty_state_with_action(
                        Some(&ICON_HELM),
                        tr(ctx.lang, "helm.notes_not_loaded_title"),
                        tr(ctx.lang, "helm.notes_not_loaded_detail"),
                        None,
                        theme,
                        None::<fn(&mut S, &mut Tx)>,
                    )
                }
            }
            HelmDetailTab::LiveDrift => render_helm_live_drift(ctx, cs, rel),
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

/// Defense-in-depth redactor for Helm Live Drift YAML previews (never leaks Secret values).
#[must_use]
fn sanitize_drift_yaml_for_display(kind: &str, yaml: &str) -> String {
    if kind.eq_ignore_ascii_case("Secret") {
        let has_secret_kind = yaml.lines().any(|l| {
            let t = l.trim();
            t == "kind: Secret" || t == "kind: \"Secret\"" || t == "kind: 'Secret'"
        });
        if has_secret_kind {
            return clustivo_core::SafetyGuard::redact_yaml_secrets(yaml);
        }
        let wrapped = format!("kind: Secret\n{yaml}");
        let redacted = clustivo_core::SafetyGuard::redact_yaml_secrets(&wrapped);
        return redacted
            .strip_prefix("kind: Secret\n")
            .unwrap_or(&redacted)
            .to_owned();
    }
    clustivo_core::redact_diagnostic_text(yaml, true).0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DriftDiffLineKind {
    Context,
    Removed,
    Added,
}

/// Computes compact line-by-line diff preview pairs between `local_yaml` (rendered) and `live_yaml`.
#[must_use]
fn compute_helm_drift_diff_lines(
    local_yaml: &str,
    live_yaml: &str,
    max_lines: usize,
) -> Vec<(DriftDiffLineKind, String)> {
    let left: Vec<&str> = local_yaml.lines().collect();
    let right: Vec<&str> = live_yaml.lines().collect();
    let mut out = Vec::new();
    let len = left.len().max(right.len());
    for i in 0..len {
        if out.len() >= max_lines {
            break;
        }
        match (left.get(i), right.get(i)) {
            (Some(l), Some(r)) if l == r => {
                // Keep immediate context only when near changes; skip huge unchanged spans.
                let near_change = (i > 0 && left.get(i - 1) != right.get(i - 1))
                    || (i + 1 < len && left.get(i + 1) != right.get(i + 1));
                if near_change {
                    out.push((DriftDiffLineKind::Context, format!("  {l}")));
                }
            }
            (Some(l), Some(r)) => {
                out.push((DriftDiffLineKind::Removed, format!("- {l}")));
                if out.len() < max_lines {
                    out.push((DriftDiffLineKind::Added, format!("+ {r}")));
                }
            }
            (Some(l), None) => out.push((DriftDiffLineKind::Removed, format!("- {l}"))),
            (None, Some(r)) => out.push((DriftDiffLineKind::Added, format!("+ {r}"))),
            (None, None) => {}
        }
    }
    out
}

/// Renders the `UPG-1` Helm Live Drift Detection tab.
fn render_helm_live_drift<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    cs: &crate::state::ClusterRuntimeState,
    rel: &HelmReleaseSummary,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let check_ns = rel.namespace.clone();
    let check_name = rel.name.clone();
    let check_rev = rel.revision;

    if gui.helm_live_drift_loading {
        return col()
            .key("helm-live-drift-loading")
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .padding(14.0)
            .gap(8.0)
            .child(
                text(tr(lang, "helm.drift.checking"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
    }

    let has_conflicting_target = match gui.helm_live_drift_target.as_ref() {
        Some((cid, ns, name)) => {
            cid != &cs.entry.cluster_id || ns != &rel.namespace || name != &rel.name
        }
        None => gui.helm_live_drift_report.as_ref().is_some_and(|rep| {
            rep.cluster_id != cs.entry.cluster_id
                || rep.namespace != rel.namespace
                || rep.release_name != rel.name
        }),
    };
    if let Some(err) = gui
        .helm_live_drift_error
        .as_ref()
        .filter(|_| !has_conflicting_target)
    {
        return col()
            .key("helm-live-drift-error")
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .padding(14.0)
            .gap(8.0)
            .child(
                card_shell(theme)
                    .border(1.0, theme.k8s.failed.border)
                    .child(
                        text(err.clone())
                            .font(k.ty.small)
                            .color(theme.k8s.failed.fg)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            )
            .child(
                Button::new(tr(lang, "helm.drift.check_live_drift"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CheckHelmLiveDrift {
                                namespace: check_ns.clone(),
                                release_name: check_name.clone(),
                                revision: check_rev,
                            },
                        );
                    })
                    .build(k)
                    .key("helm-live-drift-retry-btn"),
            );
    }

    let matching_report = gui.helm_live_drift_report.as_ref().filter(|rep| {
        rep.cluster_id == cs.entry.cluster_id
            && rep.namespace == rel.namespace
            && rep.release_name == rel.name
    });

    let Some(report) = matching_report else {
        return empty_state_with_action(
            Some(&ICON_HELM),
            tr(lang, "helm.drift.not_checked_title"),
            tr(lang, "helm.drift.not_checked_detail"),
            Some(tr(lang, "helm.drift.check_live_drift")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::CheckHelmLiveDrift {
                        namespace: check_ns.clone(),
                        release_name: check_name.clone(),
                        revision: check_rev,
                    },
                );
            }),
        );
    };

    let mut stats = row()
        .key("helm-live-drift-kpis")
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
        .child(
            text(tr(lang, "helm.drift.live_drift_title"))
                .font(theme.ty_overline)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            &tr_fmt(
                lang,
                "helm.drift.in_sync_badge",
                &[("count", &report.in_sync_count.to_string())],
            ),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ))
        .child(status_pill(
            &tr_fmt(
                lang,
                "helm.drift.drifted_badge",
                &[("count", &report.drifted_count.to_string())],
            ),
            if report.drifted_count > 0 {
                StatusGlyph::Triangle
            } else {
                StatusGlyph::CircleDashed
            },
            if report.drifted_count > 0 {
                theme.k8s.pending
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(status_pill(
            &tr_fmt(
                lang,
                "helm.drift.missing_badge",
                &[("count", &report.missing_in_cluster_count.to_string())],
            ),
            if report.missing_in_cluster_count > 0 {
                StatusGlyph::Diamond
            } else {
                StatusGlyph::CircleDashed
            },
            if report.missing_in_cluster_count > 0 {
                theme.k8s.failed
            } else {
                theme.k8s.neutral
            },
            theme,
        ));

    if report.redacted_secret_count > 0 {
        let redacted_note =
            if lang == clustivo_types::Language::En && report.redacted_secret_count == 1 {
                "1 Secret value redacted before diffing (key names preserved).".to_owned()
            } else {
                tr_fmt(
                    lang,
                    "helm.drift.redacted_secrets_note",
                    &[("count", &report.redacted_secret_count.to_string())],
                )
            };
        stats = stats.child(status_pill(
            &redacted_note,
            StatusGlyph::CircleFilled,
            k.c.info,
            theme,
        ));
    }

    let mut content = col()
        .key("helm-live-drift-list")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0);

    for warn in &report.warnings {
        content = content.child(
            card_shell(theme)
                .border(1.0, theme.k8s.pending.border)
                .child(
                    text(warn.clone())
                        .font(k.ty.small)
                        .color(theme.k8s.pending.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    if report.drifted_count == 0 && report.missing_in_cluster_count == 0 {
        content = content.child(
            card_shell(theme)
                .border(1.0, theme.k8s.running.border)
                .child(
                    text(tr(lang, "helm.drift.no_drift_summary"))
                        .font(k.ty.small_medium)
                        .color(theme.k8s.running.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    for (idx, entry) in report.entries.iter().enumerate() {
        let (status_label, glyph, colors) = match entry.status {
            LocalDriftStatus::InSync => ("In Sync", StatusGlyph::CircleFilled, theme.k8s.running),
            LocalDriftStatus::Drifted => ("Drifted", StatusGlyph::Triangle, theme.k8s.pending),
            LocalDriftStatus::LocalOnly => ("Missing", StatusGlyph::Diamond, theme.k8s.failed),
            LocalDriftStatus::ClusterOnly => ("Cluster Only", StatusGlyph::CirclePartial, k.c.info),
            LocalDriftStatus::ParseError => ("Parse Error", StatusGlyph::Diamond, theme.k8s.failed),
        };
        let target_label = match &entry.namespace {
            Some(ns) if !ns.is_empty() => format!("{ns}/{}", entry.name),
            _ => entry.name.clone(),
        };
        let safe_local = sanitize_drift_yaml_for_display(&entry.kind, &entry.local_yaml);
        let safe_live = entry
            .live_yaml
            .as_deref()
            .map(|y| sanitize_drift_yaml_for_display(&entry.kind, y))
            .unwrap_or_default();

        let mut card = card_shell(theme)
            .key(format!("helm-drift-entry-{idx}"))
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill(&entry.kind, theme))
                    .child(
                        text(target_label.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(80.0),
                    )
                    .child(status_pill(status_label, glyph, colors, theme)),
            );

        if !entry.summary.trim().is_empty() {
            card = card.child(
                text(entry.summary.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }

        if entry.status != LocalDriftStatus::InSync
            && (!safe_local.is_empty() || !safe_live.is_empty())
        {
            let diff_lines = compute_helm_drift_diff_lines(&safe_local, &safe_live, 24);
            if !diff_lines.is_empty() {
                let mut diff_box = col()
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(2.0)
                    .radius(6.0)
                    .fill(k.c.bg_deep)
                    .border(1.0, k.c.border_muted);
                for (line_kind, line_text) in diff_lines {
                    let (fg, bg) = match line_kind {
                        DriftDiffLineKind::Context => (k.c.text_muted, k.c.bg_deep),
                        DriftDiffLineKind::Removed => (theme.k8s.failed.fg, theme.k8s.failed.bg),
                        DriftDiffLineKind::Added => (theme.k8s.running.fg, theme.k8s.running.bg),
                    };
                    diff_box = diff_box.child(
                        row().w_full().min_w(0.0).px(4.0).py(1.0).fill(bg).child(
                            text(line_text)
                                .font(theme.ty_mono_code)
                                .color(fg)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                    );
                }
                card = card.child(diff_box);
            }

            let diff_label = format!("{}/{}", entry.kind, target_label);
            let left_for_view = safe_local.clone();
            let right_for_view = safe_live.clone();
            card = card.child(
                row().w_full().min_w(0.0).child(spacer()).child(
                    Button::new(tr(lang, "inspector.diff"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            s.gui_mut().set_helm_diff_cached(
                                &diff_label,
                                &left_for_view,
                                &right_for_view,
                            );
                            s.gui_mut().view_states.helm.hooks_tab_active = false;
                            dispatch(s, tx, GuiAction::SetHelmDetailTab(HelmDetailTab::Diff));
                        })
                        .build(k),
                ),
            );
        }

        content = content.child(card);
    }

    col()
        .key("helm-live-drift-tab")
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
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(content)
                .scroll_bar(k),
        )
}

fn detail_tab_btn<S: GuiHost>(
    label: &str,
    tab: HelmDetailTab,
    hooks_active: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let active = !hooks_active && ctx.gui.helm_detail_tab == tab;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            s.gui_mut().view_states.helm.hooks_tab_active = false;
            dispatch(s, tx, GuiAction::SetHelmDetailTab(tab));
        })
        .build(&ctx.theme.kit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitops_hides_reconcile_suspend_for_applicationset_and_appproject() {
        assert!(gitops_supports_reconcile_suspend("Application"));
        assert!(gitops_supports_reconcile_suspend("Kustomization"));
        assert!(gitops_supports_reconcile_suspend("HelmRelease"));
        assert!(!gitops_supports_reconcile_suspend("ApplicationSet"));
        assert!(!gitops_supports_reconcile_suspend("AppProject"));
    }

    #[test]
    fn resolve_default_chart_ref_matches_cached_repo_or_preserves_oci() {
        let hits = vec![HelmChartSearchHit {
            repo_name: "bitnami".to_owned(),
            chart_name: "nginx".to_owned(),
            chart_version: "18.0.0".to_owned(),
            app_version: "1.27".to_owned(),
            description: String::new(),
        }];
        assert_eq!(
            resolve_default_chart_ref("nginx", &hits, &[]),
            "bitnami/nginx"
        );
        assert_eq!(
            resolve_default_chart_ref("oci://ghcr.io/org/app", &hits, &[]),
            "oci://ghcr.io/org/app"
        );
    }

    #[test]
    fn sanitize_drift_yaml_redacts_secret_values() {
        let yaml = "kind: Secret\ndata:\n  password: supersecretvalue\nstringData:\n  token: abc\n";
        let out = sanitize_drift_yaml_for_display("Secret", yaml);
        assert!(!out.contains("supersecretvalue"));
        assert!(!out.contains(": abc"));
        assert!(out.contains("password: \"[REDACTED]\""));
        assert!(out.contains("token: \"[REDACTED]\""));
    }

    #[test]
    fn compute_helm_drift_diff_lines_marks_changed_lines() {
        let lines =
            compute_helm_drift_diff_lines("spec:\n  replicas: 2\n", "spec:\n  replicas: 3\n", 16);
        assert!(
            lines
                .iter()
                .any(|(k, l)| *k == DriftDiffLineKind::Removed && l.contains("replicas: 2"))
        );
        assert!(
            lines
                .iter()
                .any(|(k, l)| *k == DriftDiffLineKind::Added && l.contains("replicas: 3"))
        );
    }
}

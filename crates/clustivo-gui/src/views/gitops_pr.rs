//! Autonomous Optimization & Diff-Gated GitOps PR Generator (`F-23.4`, `:gitops-pr`).
//!
//! Displays rightsizing/reliability/orphan/hardening proposals, monthly savings summary, unified
//! diff preview, repo/branch/Draft PR form with Dry-Run Preview & Create PR actions, and
//! protected-branch warning (`main`, `master`, `prod`, `production`, `release/*`).

use clustivo_i18n::tr;
use clustivo_types::{
    ClusterId, GitForgeCliKind, GitOpsPrRequest, OptimizationCategory, OptimizationProposal,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, StateColors, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

fn category_label(cat: OptimizationCategory) -> &'static str {
    match cat {
        OptimizationCategory::Rightsizing => "Rightsizing",
        OptimizationCategory::ReliabilityPdb => "Reliability / PDB",
        OptimizationCategory::OrphanCleanup => "Orphan Cleanup",
        OptimizationCategory::SecurityHardening => "Security Hardening",
    }
}

fn risk_colors(risk: &str, theme: &ClustivoTheme) -> StateColors {
    match risk.to_ascii_lowercase().as_str() {
        "low" => theme.k8s.running,
        "medium" => theme.k8s.pending,
        _ => theme.k8s.failed,
    }
}

fn is_protected_branch(branch: &str) -> bool {
    let b = branch.trim().to_ascii_lowercase();
    matches!(b.as_str(), "main" | "master" | "prod" | "production") || b.starts_with("release/")
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let gen_btn = Button::new(tr(lang, "gitops_pr.generate_plan"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::BuildOptimizationPlan);
        })
        .build(k)
        .key("gitops-pr-generate-btn");

    let mut root = col()
        .key("view-gitops-pr")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "gitops_pr.title"),
            tr(lang, "gitops_pr.nav"),
            Some(gen_btn),
            theme,
        ));

    let plan = gui
        .active_cluster_state()
        .and_then(|cs| cs.optimization_plan.as_ref());
    let last_pr = gui
        .active_cluster_state()
        .and_then(|cs| cs.last_gitops_pr.as_ref());

    let branch_text = gui.widgets.gitops_pr_branch_edit.text.clone();
    let repo_text = gui.widgets.gitops_pr_repo_edit.text.clone();
    let protected = is_protected_branch(&branch_text);
    let cluster_id = gui
        .active_cluster
        .clone()
        .unwrap_or_else(|| ClusterId::from("default"));

    let proposal_ids: Vec<String> = plan
        .map(|p| p.proposals.iter().map(|x| x.id.clone()).collect())
        .unwrap_or_default();
    let pr_title = plan
        .map(|p| p.pr_title.clone())
        .unwrap_or_else(|| "chore(k8s): Clustivo optimization plan".to_owned());
    let pr_body = plan.map(|p| p.pr_body_markdown.clone()).unwrap_or_default();

    let dry_run_req = GitOpsPrRequest {
        cluster_id: cluster_id.clone(),
        repo_path: repo_text.clone(),
        branch_name: branch_text.clone(),
        base_branch: "main".to_owned(),
        commit_message: pr_title.clone(),
        pr_title: pr_title.clone(),
        pr_body_markdown: pr_body.clone(),
        proposal_ids: proposal_ids.clone(),
        forge_cli: GitForgeCliKind::GitLocalOnly,
        draft: true,
        dry_run: true,
    };

    let create_req = GitOpsPrRequest {
        dry_run: false,
        forge_cli: GitForgeCliKind::GitHubGh,
        ..dry_run_req.clone()
    };

    // Repo / Branch / Draft PR Form Card
    let mut form_card = card_shell(theme)
        .key("gitops-pr-form-card")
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
                    TextInput::new(&gui.widgets.gitops_pr_repo_edit)
                        .placeholder(".")
                        .label(tr(lang, "gitops_pr.repo_path"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.gitops_pr_repo_edit)
                        .build(k)
                        .key("gitops-pr-repo-input")
                        .grow(1.0)
                        .min_w(200.0),
                )
                .child(
                    TextInput::new(&gui.widgets.gitops_pr_branch_edit)
                        .placeholder("clustivo/optimize")
                        .label(tr(lang, "gitops_pr.branch"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.gitops_pr_branch_edit)
                        .build(k)
                        .key("gitops-pr-branch-input")
                        .grow(1.0)
                        .min_w(200.0),
                )
                .child(chip_pill(tr(lang, "gitops_pr.draft_pr"), theme)),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "gitops_pr.dry_run_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(plan.is_none())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CreateGitOpsPr(dry_run_req.clone()));
                        })
                        .build(k)
                        .key("gitops-pr-dry-run-btn"),
                )
                .child(
                    Button::new(tr(lang, "gitops_pr.create_pr_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(plan.is_none() || protected)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CreateGitOpsPr(create_req.clone()));
                        })
                        .build(k)
                        .key("gitops-pr-create-btn"),
                )
                .child(spacer()),
        );

    if protected {
        form_card = form_card.child(status_pill(
            tr(lang, "gitops_pr.protected_branch_err"),
            theme.k8s.failed,
            theme,
        ));
    }

    if let Some(res) = last_pr {
        form_card = form_card.child(h_divider(k.c.border_weak)).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    if res.dry_run { "Dry-Run" } else { "PR Created" },
                    theme.k8s.running,
                    theme,
                ))
                .child(chip_pill(&res.branch_name, theme))
                .child(
                    text(res.summary.clone())
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }
    root = root.child(form_card);

    let Some(plan) = plan else {
        return root.child(empty_state(
            tr(lang, "gitops_pr.title"),
            "Generate an optimization plan to inspect rightsizing, PDB, and hardening diffs.",
            theme,
        ));
    };

    // Savings summary strip
    root = root.child(
        card_shell(theme).key("gitops-pr-savings-strip").child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    &format!(
                        "{}: ${:.2}/mo",
                        tr(lang, "gitops_pr.monthly_savings"),
                        plan.total_estimated_monthly_savings_usd
                    ),
                    theme.k8s.running,
                    theme,
                ))
                .child(chip_pill(
                    &format!("Proposals: {}", plan.proposals.len()),
                    theme,
                ))
                .child(
                    text(plan.pr_title.clone())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        ),
    );

    let mut list_col = col()
        .key("gitops-pr-proposals-list")
        .w_full()
        .min_w(0.0)
        .gap(10.0);
    for (idx, prop) in plan.proposals.iter().enumerate() {
        list_col = list_col.child(render_proposal_card(prop, idx, theme));
    }

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list_col)
            .scroll_bar(k),
    )
}

fn render_proposal_card(prop: &OptimizationProposal, idx: usize, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(category_label(prop.category), theme))
        .child(status_pill(
            &format!("risk: {}", prop.risk_level),
            risk_colors(&prop.risk_level, theme),
            theme,
        ))
        .child(chip_pill(&prop.suggested_file_path, theme));

    if let Some(savings) = prop.estimated_monthly_savings_usd {
        header = header.child(status_pill(
            &format!("+${savings:.2}/mo"),
            theme.k8s.running,
            theme,
        ));
    }

    card_shell(theme)
        .key(format!("gitops-pr-proposal-{idx}"))
        .child(header)
        .child(
            text(prop.title.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(prop.rationale.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            CodeView::new(&prop.unified_diff)
                .language("diff")
                .line_numbers(true)
                .build(k),
        )
}

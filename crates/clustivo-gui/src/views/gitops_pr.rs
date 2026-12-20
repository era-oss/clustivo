//! Autonomous Optimization & Diff-Gated GitOps PR Generator (`F-23.4`, `:gitops-pr`).
//!
//! Displays rightsizing/reliability/orphan/hardening proposals, monthly savings summary, unified
//! diff preview, repo/branch/Draft PR form with Dry-Run Preview & Create PR actions, and
//! protected-branch warning (`main`, `master`, `prod`, `production`, `release/*`).

use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

use clustivo_i18n::tr;
use clustivo_types::{
    ClusterId, GitForgeCliKind, GitOpsPrRequest, Language, OptimizationCategory,
    OptimizationProposal,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, CodeView, ControlSize, ScrollBar, StateColors, Switch, TextInput,
};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

#[derive(Clone, Debug)]
struct GitOpsFormOptions {
    forge_cli: GitForgeCliKind,
    draft: bool,
    excluded_proposal_ids: BTreeSet<String>,
}

impl Default for GitOpsFormOptions {
    fn default() -> Self {
        Self {
            forge_cli: GitForgeCliKind::GitHubGh,
            draft: true,
            excluded_proposal_ids: BTreeSet::new(),
        }
    }
}

fn form_options_store() -> &'static Mutex<GitOpsFormOptions> {
    static STORE: OnceLock<Mutex<GitOpsFormOptions>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(GitOpsFormOptions::default()))
}

fn read_form_options() -> GitOpsFormOptions {
    form_options_store()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

fn mutate_form_options(f: impl FnOnce(&mut GitOpsFormOptions)) {
    if let Ok(mut guard) = form_options_store().lock() {
        f(&mut guard);
    }
}

fn forge_label(forge: GitForgeCliKind, lang: Language) -> &'static str {
    match forge {
        GitForgeCliKind::GitHubGh => "GitHub (gh)",
        GitForgeCliKind::GitLabGlab => "GitLab (glab)",
        GitForgeCliKind::GitLocalOnly => {
            if lang == Language::Vi {
                "Chỉ Git Cục Bộ"
            } else {
                "Local Git Only"
            }
        }
    }
}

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

fn is_protected_or_invalid_branch(branch: &str) -> bool {
    let trimmed = branch.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '$' | '`'))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("refs/tags/") {
        return true;
    }
    let normalized = if let Some(rest) = lower.strip_prefix("refs/heads/") {
        rest
    } else if let Some(rest) = lower.strip_prefix("refs/remotes/") {
        rest.split_once('/').map_or(rest, |(_, tail)| tail)
    } else {
        lower.as_str()
    };
    matches!(
        normalized,
        "head" | "main" | "master" | "prod" | "production"
    ) || normalized.starts_with("release/")
}

/// Builds a human-auditable preview of the exact Git + Forge CLI commands that will execute
/// before the operator clicks Create PR (`BUG-P5-14`).
fn build_live_command_preview(req: &GitOpsPrRequest, files: &[String]) -> Vec<String> {
    let repo = if req.repo_path.trim().is_empty() {
        "."
    } else {
        req.repo_path.trim()
    };
    let branch = if req.branch_name.trim().is_empty() {
        "clustivo/optimize"
    } else {
        req.branch_name.trim()
    };
    let base = if req.base_branch.trim().is_empty() {
        "main"
    } else {
        req.base_branch.trim()
    };
    let mut cmds = vec![format!("git -C {repo} checkout -b {branch}")];
    if files.is_empty() {
        cmds.push(format!("git -C {repo} add -- <optimized-manifests>"));
    } else {
        cmds.push(format!("git -C {repo} add -- {}", files.join(" ")));
    }
    cmds.push(format!("git -C {repo} commit -m {:?}", req.commit_message));
    match req.forge_cli {
        GitForgeCliKind::GitLocalOnly => {}
        GitForgeCliKind::GitHubGh => {
            cmds.push(format!(
                "git -C {repo} push --set-upstream -- origin HEAD:{branch}"
            ));
            let draft_flag = if req.draft { " --draft" } else { "" };
            cmds.push(format!(
                "gh pr create --base {base} --head {branch} --title {:?}{draft_flag}",
                req.pr_title
            ));
        }
        GitForgeCliKind::GitLabGlab => {
            cmds.push(format!(
                "git -C {repo} push --set-upstream -- origin HEAD:{branch}"
            ));
            let draft_flag = if req.draft { " --draft" } else { "" };
            cmds.push(format!(
                "glab mr create --target-branch {base} --source-branch {branch} --title {:?}{draft_flag}",
                req.pr_title
            ));
        }
    }
    cmds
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

    let opts = read_form_options();
    let branch_text = gui.widgets.gitops_pr_branch_edit.text.clone();
    let repo_text = gui.widgets.gitops_pr_repo_edit.text.clone();
    let base_branch_raw = gui.widgets.form_service_name_edit.text.trim().to_owned();
    let base_branch = if base_branch_raw.is_empty() {
        "main".to_owned()
    } else {
        base_branch_raw
    };
    let protected = is_protected_or_invalid_branch(&branch_text);
    let cluster_id = gui
        .active_cluster
        .clone()
        .unwrap_or_else(|| ClusterId::from("default"));

    let selected_proposals: Vec<&OptimizationProposal> = plan
        .map(|p| {
            p.proposals
                .iter()
                .filter(|x| !opts.excluded_proposal_ids.contains(&x.id))
                .collect()
        })
        .unwrap_or_default();
    let proposal_ids: Vec<String> = selected_proposals.iter().map(|x| x.id.clone()).collect();
    let selected_files: Vec<String> = selected_proposals
        .iter()
        .map(|x| x.suggested_file_path.clone())
        .collect();
    let pr_title = plan
        .map(|p| p.pr_title.clone())
        .unwrap_or_else(|| "chore(k8s): Clustivo optimization plan".to_owned());
    let pr_body = plan.map(|p| p.pr_body_markdown.clone()).unwrap_or_default();

    let create_req = GitOpsPrRequest {
        cluster_id: cluster_id.clone(),
        repo_path: repo_text.clone(),
        branch_name: branch_text.clone(),
        base_branch: base_branch.clone(),
        commit_message: pr_title.clone(),
        pr_title: pr_title.clone(),
        pr_body_markdown: pr_body.clone(),
        proposal_ids: proposal_ids.clone(),
        forge_cli: opts.forge_cli,
        draft: opts.draft,
        dry_run: false,
    };
    let dry_run_req = GitOpsPrRequest {
        dry_run: true,
        ..create_req.clone()
    };
    let live_cmd_preview = build_live_command_preview(&create_req, &selected_files).join("\n");

    let mut forge_row = row()
        .key("gitops-pr-forge-selector")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(if lang == Language::Vi {
                "Nền tảng Git:"
            } else {
                "Forge CLI:"
            })
            .font(theme.ty_overline)
            .color(k.c.text_muted),
        );
    for forge in [
        GitForgeCliKind::GitHubGh,
        GitForgeCliKind::GitLabGlab,
        GitForgeCliKind::GitLocalOnly,
    ] {
        let active = opts.forge_cli == forge;
        forge_row = forge_row.child(
            Button::new(forge_label(forge, lang))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                    mutate_form_options(|o| o.forge_cli = forge);
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key(format!("gitops-pr-forge-{forge:?}")),
        );
    }
    forge_row = forge_row
        .child(spacer())
        .child(
            text(tr(lang, "gitops_pr.draft_pr"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(
            Switch::new(opts.draft)
                .on_toggle_tx(move |s: &mut S, _tx: &mut Tx| {
                    mutate_form_options(|o| o.draft = !o.draft);
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .label(tr(lang, "gitops_pr.draft_pr"))
                .key("gitops-pr-draft-switch"),
        );

    let mut base_presets_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            TextInput::new(&gui.widgets.form_service_name_edit)
                .placeholder("main")
                .label(if lang == Language::Vi {
                    "Nhánh Gốc (Base Branch)"
                } else {
                    "Base Branch"
                })
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_service_name_edit)
                .build(k)
                .key("gitops-pr-base-branch-input")
                .grow(1.0)
                .min_w(160.0),
        );
    for preset in ["main", "master", "develop"] {
        let active = base_branch == preset;
        base_presets_row = base_presets_row.child(
            Button::new(preset)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                    s.gui_mut().widgets.form_service_name_edit = rune::TextEdit::new(preset);
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key(format!("gitops-pr-base-preset-{preset}")),
        );
    }

    // Repo / Branch / Base Branch / Forge / Command Preview Form Card (`BUG-P5-14`)
    let mut form_card = card_shell(theme)
        .key("gitops-pr-form-card")
        .gap(8.0)
        .child(forge_row)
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
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.gitops_pr_branch_edit)
                        .placeholder("clustivo/optimize")
                        .label(tr(lang, "gitops_pr.branch"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.gitops_pr_branch_edit)
                        .build(k)
                        .key("gitops-pr-branch-input")
                        .grow(1.0)
                        .min_w(180.0),
                ),
        )
        .child(base_presets_row)
        .child(
            col()
                .key("gitops-pr-live-command-preview")
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text(if lang == Language::Vi {
                        "Xem trước lệnh sẽ chạy (Command Preview):"
                    } else {
                        "Command Preview (exact commands to execute):"
                    })
                    .font(theme.ty_overline)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                )
                .child(
                    CodeView::new(&live_cmd_preview)
                        .language("sh")
                        .line_numbers(true)
                        .build(k),
                ),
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
                        .disabled(plan.is_none() || proposal_ids.is_empty() || protected)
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
                        .disabled(plan.is_none() || proposal_ids.is_empty() || protected)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CreateGitOpsPr(create_req.clone()));
                        })
                        .build(k)
                        .key("gitops-pr-create-btn"),
                )
                .child(chip_pill(
                    &format!("{} selected", proposal_ids.len()),
                    theme,
                ))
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
        let mut res_header = row()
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
            .child(chip_pill(&res.branch_name, theme));

        if let Some(url) = res
            .pr_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
        {
            let url_open = url.to_owned();
            let url_copy = url.to_owned();
            res_header = res_header
                .child(status_pill(url, theme.kit.c.info, theme))
                .child(
                    Button::new(if lang == Language::Vi {
                        "Mở PR"
                    } else {
                        "Open PR"
                    })
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenExternalUrl(url_open.clone()));
                    })
                    .build(k)
                    .key("gitops-pr-open-url-btn"),
                )
                .child(
                    Button::new(tr(lang, "action.copy"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "PR URL".to_owned(),
                                    text: url_copy.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k)
                        .key("gitops-pr-copy-url-btn"),
                );
        }

        let mut res_col = col()
            .key("gitops-pr-last-result")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(res_header)
            .child(
                text(res.summary.clone())
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );

        if !res.touched_files.is_empty() {
            let mut files_row = row().w_full().min_w(0.0).gap(4.0).flex_wrap().shrink();
            for f in &res.touched_files {
                files_row = files_row.child(chip_pill(f, theme));
            }
            res_col = res_col.child(files_row);
        }

        if !res.command_preview.is_empty() {
            let joined = res.command_preview.join("\n");
            res_col = res_col.child(
                CodeView::new(&joined)
                    .language("sh")
                    .line_numbers(true)
                    .build(k),
            );
        }

        form_card = form_card.child(h_divider(k.c.border_weak)).child(res_col);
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
        let included = !opts.excluded_proposal_ids.contains(&prop.id);
        list_col = list_col.child(render_proposal_card::<S>(prop, idx, included, theme));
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

fn render_proposal_card<S: GuiHost>(
    prop: &OptimizationProposal,
    idx: usize,
    included: bool,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let prop_id_toggle = prop.id.clone();
    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(if included { "✓ Included" } else { "Excluded" })
                .variant(if included {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                    mutate_form_options(|o| {
                        if !o.excluded_proposal_ids.remove(&prop_id_toggle) {
                            o.excluded_proposal_ids.insert(prop_id_toggle.clone());
                        }
                    });
                    s.gui_mut().bump_revision();
                })
                .build(k)
                .key(format!("gitops-pr-proposal-toggle-{idx}")),
        )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_and_invalid_branch_validation_matches_backend() {
        for bad in [
            "",
            "main",
            "MAIN",
            "master",
            "prod",
            "production",
            "release/v1.0",
            "refs/heads/main",
            "refs/remotes/origin/master",
            "refs/tags/v1",
            "HEAD",
            "-evil",
            "feat..bar",
            "feat space",
        ] {
            assert!(
                is_protected_or_invalid_branch(bad),
                "expected `{bad}` to be blocked"
            );
        }
        assert!(!is_protected_or_invalid_branch("clustivo/optimize-2026"));
        assert!(!is_protected_or_invalid_branch("feat/rightsize-api"));
    }

    #[test]
    fn live_command_preview_matches_selected_forge_and_base_branch() {
        let req = GitOpsPrRequest {
            cluster_id: ClusterId::new("c1"),
            repo_path: ".".to_owned(),
            branch_name: "clustivo/opt".to_owned(),
            base_branch: "develop".to_owned(),
            commit_message: "chore: optimize".to_owned(),
            pr_title: "chore: optimize".to_owned(),
            pr_body_markdown: String::new(),
            proposal_ids: vec!["p1".to_owned()],
            forge_cli: GitForgeCliKind::GitLabGlab,
            draft: true,
            dry_run: false,
        };
        let cmds = build_live_command_preview(&req, &["k8s/deploy.yaml".to_owned()]);
        assert!(
            cmds.iter()
                .any(|c| c.contains("git -C . push --set-upstream -- origin HEAD:clustivo/opt"))
        );
        assert!(cmds.iter().any(|c| {
            c.contains("glab mr create --target-branch develop --source-branch clustivo/opt")
        }));
    }
}

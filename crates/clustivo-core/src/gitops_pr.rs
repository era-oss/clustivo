//! Autonomous Optimization Planner & Diff-Gated GitOps Draft PR Generator (`F-23.4`).
//!
//! Security & safety guarantees:
//! - Zero silent cluster writes; generates human-reviewable manifest patches and local Git commits
//!   or draft Pull/Merge Requests only.
//! - Strictly refuses protected branches (`main`, `master`, `production`, `prod`, plus
//!   `refs/heads/...` equivalents, case-insensitive).
//! - Validates repository containment (non-symlink directory with `.git`), rejects path traversal
//!   (`..`), absolute paths, backslashes, `.git` interior targets, leading `-` segments, and
//!   symlinks at every component.
//! - Writes files atomically via [`write_export_file_atomic`], runs `git`/`gh`/`glab` via
//!   [`command_no_window`] with `--` guards and bounded timeouts, and records a secret-redacted
//!   SQLite `audit_log` entry (`action = "gitops_pr_create"`) when a [`LocalStore`] is provided.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind as IoErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use clustivo_analysis::optimizer::build_optimization_plan;
use clustivo_platform::process::{command_no_window, resolve_login_shell_path};
use clustivo_platform::{LocalStore, validate_git_ref_name, write_export_file_atomic};
use clustivo_types::{
    AppError, AttackPathReport, ClusterSnapshot, ErrorKind, GitForgeCliKind, GitOpsPrRequest,
    GitOpsPrResult, OptimizationPlan, OptimizationProposal, OrphanSweepReport, PolicyReportSummary,
    RightsizingRecommendation, SanitizerReport,
};
use tokio::io::AsyncReadExt;

use crate::safety::SafetyGuard;
use crate::security::sanitize_https_external_url;

const MAX_GITOPS_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_GITOPS_STDERR_BYTES: usize = 256 * 1024;

/// Branch names strictly protected from direct Clustivo GitOps PR branch creation (`F-23.4`).
pub const PROTECTED_GIT_BRANCHES: &[&str] = &["main", "master", "production", "prod"];

const GITOPS_CMD_TIMEOUT: Duration = Duration::from_secs(45);

/// Validates a target GitOps PR branch name using [`validate_git_ref_name`] AND strictly refuses
/// protected branches (`main`, `master`, `production`, `prod`, `HEAD`, and `refs/heads/...` /
/// `refs/remotes/...` equivalents, case-insensitive).
pub fn validate_gitops_branch_name(branch: &str) -> Result<String, AppError> {
    let trimmed = branch.trim();
    validate_git_ref_name(trimmed, "branch")?;

    let lower = trimmed.to_ascii_lowercase();
    let normalized = if let Some(rest) = lower.strip_prefix("refs/heads/") {
        rest
    } else if let Some(rest) = lower.strip_prefix("refs/remotes/") {
        rest.split_once('/').map_or(rest, |(_, tail)| tail)
    } else if let Some(rest) = lower.strip_prefix("refs/tags/") {
        return Err(AppError::validation(format!(
            "refusing tag ref `{rest}` as GitOps PR branch `{trimmed}`"
        )));
    } else {
        lower.as_str()
    };

    if normalized == "head" || PROTECTED_GIT_BRANCHES.contains(&normalized) {
        return Err(AppError::validation(format!(
            "refusing protected Git branch `{trimmed}`: GitOps PRs must target a dedicated feature branch"
        )));
    }

    Ok(trimmed.to_owned())
}

/// Validates that `repo_path` is a non-symlink directory containing `.git`, canonicalizes it,
/// validates `suggested_rel_path` against traversal/absolute/backslash/leading-dash/symlink
/// escapes, and returns `(canonical_repo_root, target_absolute_path)`.
pub fn validate_repo_and_relative_file(
    repo_path: &Path,
    suggested_rel_path: &str,
) -> Result<(PathBuf, PathBuf), AppError> {
    let canonical_repo = validate_git_repo_root(repo_path)?;
    let rel_path = validate_relative_manifest_path(suggested_rel_path)?;

    // Inspect every existing ancestor and target component under `canonical_repo` to refuse
    // symlinks and verify canonical containment inside the repository root.
    let mut probe = canonical_repo.clone();
    let mut deepest_existing = canonical_repo.clone();
    for component in rel_path.components() {
        let Component::Normal(seg) = component else {
            return Err(AppError::validation(format!(
                "unsafe path component in `{suggested_rel_path}`"
            )));
        };
        probe.push(seg);
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AppError::validation(format!(
                        "refusing symlink path `{}` inside GitOps repository",
                        probe.display()
                    )));
                }
                deepest_existing = probe.clone();
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => break,
            Err(err) => {
                return Err(AppError::storage(format!(
                    "failed inspecting GitOps target path `{}`: {err}",
                    probe.display()
                )));
            }
        }
    }

    let canonical_existing = fs::canonicalize(&deepest_existing).map_err(|err| {
        AppError::storage(format!(
            "failed canonicalizing GitOps path `{}`: {err}",
            deepest_existing.display()
        ))
    })?;
    if !canonical_existing.starts_with(&canonical_repo) {
        return Err(AppError::validation(format!(
            "target path `{suggested_rel_path}` escaped GitOps repository root"
        )));
    }

    let target_abs = canonical_repo.join(&rel_path);
    if !target_abs.starts_with(&canonical_repo) {
        return Err(AppError::validation(format!(
            "target path `{suggested_rel_path}` escaped GitOps repository root"
        )));
    }

    Ok((canonical_repo, target_abs))
}

/// Thin Layer 2 orchestrator delegating to [`build_optimization_plan`] in `clustivo-analysis`.
#[must_use]
pub fn orchestrate_optimization_plan(
    snapshot: &ClusterSnapshot,
    rightsizing: &[RightsizingRecommendation],
    orphans: &OrphanSweepReport,
    sanitizer: &SanitizerReport,
    policy_reports: Option<&PolicyReportSummary>,
    attack_paths: Option<&AttackPathReport>,
    now_epoch_ms: i64,
) -> OptimizationPlan {
    build_optimization_plan(
        snapshot,
        rightsizing,
        orphans,
        sanitizer,
        policy_reports,
        attack_paths,
        now_epoch_ms,
    )
}

/// Line-count diff summary (`+added / -removed`) plus optional source-repo provenance hint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GitOpsDiffLineStats {
    pub added_lines: usize,
    pub removed_lines: usize,
    pub source_repo_hint: Option<String>,
}

/// Computes compact added/removed line counts between `before_yaml` and `after_yaml` using
/// line-frequency delta accounting (deterministic, `O(N)` memory/time) with optional source repo
/// provenance hint.
#[must_use]
pub fn compute_diff_line_stats(
    before_yaml: &str,
    after_yaml: &str,
    source_repo_hint: Option<&str>,
) -> GitOpsDiffLineStats {
    let mut before_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for line in before_yaml.lines() {
        *before_counts.entry(line).or_insert(0) += 1;
    }
    let mut added_lines = 0usize;
    for line in after_yaml.lines() {
        if let Some(cnt) = before_counts.get_mut(line)
            && *cnt > 0
        {
            *cnt -= 1;
        } else {
            added_lines += 1;
        }
    }
    let removed_lines: usize = before_counts.values().sum();
    GitOpsDiffLineStats {
        added_lines,
        removed_lines,
        source_repo_hint: source_repo_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    }
}

/// Validates a [`GitOpsPrRequest`] against `plan` and produces a deterministic dry-run preview
/// (`dry_run: true`) without modifying any files or running external Git/forge commands.
pub fn preview_gitops_pr(
    req: &GitOpsPrRequest,
    plan: &OptimizationPlan,
) -> Result<GitOpsPrResult, AppError> {
    let prepared = prepare_gitops_pr(req, plan)?;
    Ok(GitOpsPrResult {
        dry_run: true,
        branch_name: prepared.branch_name.clone(),
        touched_files: prepared.touched_files.clone(),
        command_preview: prepared.command_preview,
        pr_url: None,
        summary: format!(
            "Dry-run preview: {} file(s) from {} proposal(s) on branch `{}` (no repository changes made)",
            prepared.touched_files.len(),
            prepared.writes.len(),
            prepared.branch_name
        ),
    })
}

/// Executes a diff-gated GitOps PR request.
///
/// When `req.dry_run == true`, delegates directly to [`preview_gitops_pr`] with zero side effects.
/// Otherwise writes selected proposals' `after_yaml` atomically inside the validated Git repo,
/// checks out/creates the validated feature branch, stages & commits with `--` guards, optionally
/// opens a draft PR/MR via `gh`/`glab`, and records a redacted `audit_log` row (`gitops_pr_create`)
/// when `store` is `Some`.
pub async fn execute_gitops_pr(
    req: &GitOpsPrRequest,
    plan: &OptimizationPlan,
    store: Option<&LocalStore>,
    now_epoch_ms: i64,
) -> Result<GitOpsPrResult, AppError> {
    if req.dry_run {
        return preview_gitops_pr(req, plan);
    }

    let req_clone = req.clone();
    let plan_clone = plan.clone();
    let mut prepared =
        tokio::task::spawn_blocking(move || prepare_gitops_pr(&req_clone, &plan_clone))
            .await
            .map_err(|e| AppError::internal(format!("gitops prepare task failed: {e}")))??;

    // Switch to or create the validated feature branch before touching the working tree.
    let checkout_args = vec![
        "checkout".to_owned(),
        "-B".to_owned(),
        prepared.branch_name.clone(),
    ];
    let _ = run_git_checked(&prepared.canonical_repo, &checkout_args).await?;

    // Write each selected manifest atomically, creating relative parent directories safely inside
    // the canonical repository root while verifying zero symlinks (offloaded from async worker).
    let canonical_repo_for_writes = prepared.canonical_repo.clone();
    let writes_for_bg = std::mem::take(&mut prepared.writes);
    tokio::task::spawn_blocking(move || -> Result<(), AppError> {
        for item in &writes_for_bg {
            ensure_safe_parent_dirs_inside_repo(&canonical_repo_for_writes, &item.rel_path)?;
            write_export_file_atomic(&item.target_abs, item.after_yaml.as_bytes())?;
        }
        Ok(())
    })
    .await
    .map_err(|e| AppError::internal(format!("gitops manifest write task failed: {e}")))??;

    // Stage only the validated relative paths behind `--`.
    let mut add_args = Vec::with_capacity(prepared.touched_files.len() + 2);
    add_args.push("add".to_owned());
    add_args.push("--".to_owned());
    add_args.extend(prepared.touched_files.iter().cloned());
    let _ = run_git_checked(&prepared.canonical_repo, &add_args).await?;

    // Commit only if staged diff is non-empty.
    let has_staged_changes =
        git_has_staged_changes(&prepared.canonical_repo, &prepared.touched_files).await?;
    if has_staged_changes {
        let mut commit_args = Vec::with_capacity(prepared.touched_files.len() + 4);
        commit_args.push("commit".to_owned());
        commit_args.push("-m".to_owned());
        commit_args.push(prepared.commit_message.clone());
        commit_args.push("--".to_owned());
        commit_args.extend(prepared.touched_files.iter().cloned());
        let _ = run_git_checked(&prepared.canonical_repo, &commit_args).await?;
    }

    // Push feature branch to remote before creating a PR/MR on remote forges (`BUG-P5-12`).
    if req.forge_cli != GitForgeCliKind::GitLocalOnly {
        let push_args = vec![
            "push".to_owned(),
            "--set-upstream".to_owned(),
            "--".to_owned(),
            "origin".to_owned(),
            format!("HEAD:{}", prepared.branch_name),
        ];
        let _ = run_git_checked(&prepared.canonical_repo, &push_args).await?;
    }

    // Optionally invoke GitHub (`gh`) or GitLab (`glab`) forge CLI to open a (draft) PR/MR.
    let pr_url = match req.forge_cli {
        GitForgeCliKind::GitLocalOnly => None,
        GitForgeCliKind::GitHubGh => {
            let mut gh_args = vec!["pr".to_owned(), "create".to_owned()];
            if req.draft {
                gh_args.push("--draft".to_owned());
            }
            gh_args.extend([
                "--base".to_owned(),
                prepared.base_branch.clone(),
                "--head".to_owned(),
                prepared.branch_name.clone(),
                format!("--title={}", prepared.pr_title),
                format!("--body={}", prepared.pr_body_markdown),
            ]);
            let output = run_forge_cli("gh", &prepared.canonical_repo, &gh_args).await?;
            extract_first_https_url(&output)
        }
        GitForgeCliKind::GitLabGlab => {
            let mut glab_args = vec!["mr".to_owned(), "create".to_owned()];
            if req.draft {
                glab_args.push("--draft".to_owned());
            }
            glab_args.extend([
                "--target-branch".to_owned(),
                prepared.base_branch.clone(),
                "--source-branch".to_owned(),
                prepared.branch_name.clone(),
                format!("--title={}", prepared.pr_title),
                format!("--description={}", prepared.pr_body_markdown),
            ]);
            let output = run_forge_cli("glab", &prepared.canonical_repo, &glab_args).await?;
            extract_first_https_url(&output)
        }
    };

    let summary = match &pr_url {
        Some(url) => format!(
            "Committed {} file(s) on branch `{}` and opened PR: {url}",
            prepared.touched_files.len(),
            prepared.branch_name
        ),
        None if has_staged_changes => format!(
            "Committed {} file(s) on local branch `{}`",
            prepared.touched_files.len(),
            prepared.branch_name
        ),
        None => format!(
            "Branch `{}` is already up to date ({} file(s) unchanged)",
            prepared.branch_name,
            prepared.touched_files.len()
        ),
    };

    if let Some(local_store) = store {
        let audit_detail = format!(
            "{summary}; files=[{}]; title={}",
            prepared.touched_files.join(", "),
            prepared.pr_title
        );
        let redacted = SafetyGuard::redact_text_secrets(&audit_detail);
        let _ = local_store.record_audit(
            &req.cluster_id,
            "gitops_pr_create",
            &format!("gitops:{}", prepared.branch_name),
            &redacted,
            now_epoch_ms,
        )?;
    }

    Ok(GitOpsPrResult {
        dry_run: false,
        branch_name: prepared.branch_name,
        touched_files: prepared.touched_files,
        command_preview: prepared.command_preview,
        pr_url,
        summary,
    })
}

struct PreparedWrite {
    rel_path: PathBuf,
    target_abs: PathBuf,
    after_yaml: String,
}

struct PreparedGitOpsPr {
    canonical_repo: PathBuf,
    branch_name: String,
    base_branch: String,
    commit_message: String,
    pr_title: String,
    pr_body_markdown: String,
    writes: Vec<PreparedWrite>,
    touched_files: Vec<String>,
    command_preview: Vec<String>,
}

fn prepare_gitops_pr(
    req: &GitOpsPrRequest,
    plan: &OptimizationPlan,
) -> Result<PreparedGitOpsPr, AppError> {
    let branch_name = validate_gitops_branch_name(&req.branch_name)?;
    let base_branch = if req.base_branch.trim().is_empty() {
        "main".to_owned()
    } else {
        let base = req.base_branch.trim();
        validate_git_ref_name(base, "base branch")?;
        base.to_owned()
    };

    if req.repo_path.trim().is_empty() {
        return Err(AppError::validation("GitOps repo_path must not be empty"));
    }
    let repo_path = Path::new(req.repo_path.trim());
    let canonical_repo = validate_git_repo_root(repo_path)?;

    let commit_message = resolve_non_empty_text(
        &req.commit_message,
        &plan.pr_title,
        "chore(gitops): apply Clustivo optimization plan",
        "commit_message",
    )?;
    let pr_title = resolve_non_empty_text(
        &req.pr_title,
        &plan.pr_title,
        "chore(gitops): Clustivo optimization plan",
        "pr_title",
    )?;
    let pr_body_markdown = resolve_non_empty_text(
        &req.pr_body_markdown,
        &plan.pr_body_markdown,
        "Generated locally by Clustivo Optimization Planner.",
        "pr_body_markdown",
    )?;

    let selected: Vec<&OptimizationProposal> = select_proposals(req, plan)?;
    let mut writes = Vec::with_capacity(selected.len());
    let mut touched_files = Vec::new();
    let mut seen_rel: HashSet<String> = HashSet::new();

    for proposal in selected {
        let (repo_root, target_abs) =
            validate_repo_and_relative_file(repo_path, &proposal.suggested_file_path)?;
        let rel_path = target_abs
            .strip_prefix(&repo_root)
            .map(Path::to_path_buf)
            .map_err(|_| {
                AppError::validation(format!(
                    "target path `{}` escaped canonical repository root",
                    proposal.suggested_file_path
                ))
            })?;
        let rel_posix = rel_path.to_string_lossy().replace('\\', "/");
        if seen_rel.insert(rel_posix.clone()) {
            touched_files.push(rel_posix);
        }
        writes.push(PreparedWrite {
            rel_path,
            target_abs,
            after_yaml: proposal.after_yaml.clone(),
        });
    }

    let mut command_preview = vec![
        format!("git checkout -B {branch_name}"),
        format!("git add -- {}", touched_files.join(" ")),
        format!(
            "git commit -m \"{}\" -- {}",
            commit_message,
            touched_files.join(" ")
        ),
    ];

    match req.forge_cli {
        GitForgeCliKind::GitLocalOnly => {}
        GitForgeCliKind::GitHubGh => {
            command_preview.push(format!(
                "git push --set-upstream -- origin HEAD:{branch_name}"
            ));
            let draft_flag = if req.draft { " --draft" } else { "" };
            command_preview.push(format!(
                "gh pr create{draft_flag} --base {base_branch} --head {branch_name} --title \"{pr_title}\""
            ));
        }
        GitForgeCliKind::GitLabGlab => {
            command_preview.push(format!(
                "git push --set-upstream -- origin HEAD:{branch_name}"
            ));
            let draft_flag = if req.draft { " --draft" } else { "" };
            command_preview.push(format!(
                "glab mr create{draft_flag} --target-branch {base_branch} --source-branch {branch_name} --title \"{pr_title}\""
            ));
        }
    }

    Ok(PreparedGitOpsPr {
        canonical_repo,
        branch_name,
        base_branch,
        commit_message,
        pr_title,
        pr_body_markdown,
        writes,
        touched_files,
        command_preview,
    })
}

fn select_proposals<'a>(
    req: &GitOpsPrRequest,
    plan: &'a OptimizationPlan,
) -> Result<Vec<&'a OptimizationProposal>, AppError> {
    let selected: Vec<&OptimizationProposal> = if req.proposal_ids.is_empty() {
        plan.proposals.iter().collect()
    } else {
        let mut out = Vec::with_capacity(req.proposal_ids.len());
        let mut seen = HashSet::new();
        for id in &req.proposal_ids {
            if !seen.insert(id.as_str()) {
                continue;
            }
            let found = plan.proposals.iter().find(|p| p.id == *id).ok_or_else(|| {
                AppError::not_found(format!("optimization proposal `{id}` not found in plan"))
            })?;
            out.push(found);
        }
        out
    };

    if selected.is_empty() {
        return Err(AppError::validation(
            "no optimization proposals selected for GitOps PR",
        ));
    }
    Ok(selected)
}

fn resolve_non_empty_text(
    primary: &str,
    fallback: &str,
    default_text: &str,
    label: &str,
) -> Result<String, AppError> {
    let chosen = if !primary.trim().is_empty() {
        primary.trim()
    } else if !fallback.trim().is_empty() {
        fallback.trim()
    } else {
        default_text
    };
    if chosen
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(AppError::validation(format!(
            "GitOps {label} contains disallowed control characters"
        )));
    }
    Ok(chosen.to_owned())
}

fn validate_git_repo_root(repo_path: &Path) -> Result<PathBuf, AppError> {
    if repo_path.as_os_str().is_empty() || repo_path.to_string_lossy().starts_with('-') {
        return Err(AppError::validation(format!(
            "invalid GitOps repository path `{}`",
            repo_path.display()
        )));
    }

    let meta = fs::symlink_metadata(repo_path).map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            AppError::not_found(format!(
                "GitOps repository directory not found at `{}`",
                repo_path.display()
            ))
        } else {
            AppError::storage(format!(
                "failed inspecting GitOps repository `{}`: {err}",
                repo_path.display()
            ))
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::validation(format!(
            "refusing symlink GitOps repository `{}`",
            repo_path.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(AppError::validation(format!(
            "GitOps repository `{}` is not a directory",
            repo_path.display()
        )));
    }

    let dot_git = repo_path.join(".git");
    let dot_git_meta = fs::symlink_metadata(&dot_git).map_err(|_| {
        AppError::validation(format!(
            "directory `{}` is not a Git repository (missing `.git`)",
            repo_path.display()
        ))
    })?;
    if dot_git_meta.file_type().is_symlink()
        || !(dot_git_meta.file_type().is_dir() || dot_git_meta.file_type().is_file())
    {
        return Err(AppError::validation(format!(
            "refusing invalid or symlink `.git` entry in `{}`",
            repo_path.display()
        )));
    }

    fs::canonicalize(repo_path).map_err(|err| {
        AppError::storage(format!(
            "failed canonicalizing GitOps repository `{}`: {err}",
            repo_path.display()
        ))
    })
}

fn validate_relative_manifest_path(suggested_rel_path: &str) -> Result<PathBuf, AppError> {
    if suggested_rel_path.is_empty()
        || suggested_rel_path.trim() != suggested_rel_path
        || suggested_rel_path.len() > 512
    {
        return Err(AppError::validation(
            "GitOps manifest relative path must be non-empty without surrounding whitespace",
        ));
    }
    if suggested_rel_path.contains('\\')
        || suggested_rel_path.starts_with('/')
        || suggested_rel_path.chars().any(char::is_control)
    {
        return Err(AppError::validation(format!(
            "refusing unsafe GitOps relative file path `{suggested_rel_path}`"
        )));
    }
    // Reject Windows drive prefixes (e.g. `C:foo` or `C:/foo`) on every host OS.
    let bytes = suggested_rel_path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AppError::validation(format!(
            "refusing absolute/drive-prefixed GitOps path `{suggested_rel_path}`"
        )));
    }
    if Path::new(suggested_rel_path).is_absolute() {
        return Err(AppError::validation(format!(
            "refusing absolute GitOps path `{suggested_rel_path}`"
        )));
    }

    let mut rel = PathBuf::new();
    for seg in suggested_rel_path.split('/') {
        let trimmed_ntfs = seg.trim_end_matches(['.', ' ']);
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || seg.contains(':')
            || seg.contains('~')
            || trimmed_ntfs.is_empty()
            || trimmed_ntfs.eq_ignore_ascii_case(".git")
            || seg.starts_with('-')
        {
            return Err(AppError::validation(format!(
                "refusing unsafe path segment `{seg}` in `{suggested_rel_path}`"
            )));
        }
        rel.push(seg);
    }

    if rel.as_os_str().is_empty() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(AppError::validation(format!(
            "GitOps target path `{suggested_rel_path}` must be a clean relative path"
        )));
    }

    Ok(rel)
}

fn ensure_safe_parent_dirs_inside_repo(
    canonical_repo: &Path,
    rel_file: &Path,
) -> Result<(), AppError> {
    let Some(parent_rel) = rel_file.parent() else {
        return Ok(());
    };
    let mut cur = canonical_repo.to_path_buf();
    for comp in parent_rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(AppError::validation("unsafe parent directory component"));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(AppError::validation(format!(
                        "refusing symlink or non-directory parent `{}` inside GitOps repo",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|e| {
                    AppError::storage(format!(
                        "failed creating GitOps subdirectory `{}`: {e}",
                        cur.display()
                    ))
                })?;
            }
            Err(err) => {
                return Err(AppError::storage(format!(
                    "failed inspecting GitOps subdirectory `{}`: {err}",
                    cur.display()
                )));
            }
        }
        let canon = fs::canonicalize(&cur).map_err(|e| {
            AppError::storage(format!(
                "failed canonicalizing GitOps subdirectory `{}`: {e}",
                cur.display()
            ))
        })?;
        if !canon.starts_with(canonical_repo) {
            return Err(AppError::validation(format!(
                "GitOps subdirectory `{}` escaped repository root",
                cur.display()
            )));
        }
    }
    Ok(())
}

async fn read_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    let Some(mut r) = reader else {
        return Ok(Vec::new());
    };
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() < limit {
            let take = (limit - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(buf)
}

async fn run_git_checked(repo_path: &Path, args: &[String]) -> Result<String, AppError> {
    let mut cmd = command_no_window("git");
    cmd.arg("-C")
        .arg(repo_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            AppError::unsupported("`git` CLI is not installed or not found on PATH")
        } else {
            AppError::internal(format!("failed running git: {err}"))
        }
    })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (status, stdout_bytes, stderr_bytes) = tokio::time::timeout(GITOPS_CMD_TIMEOUT, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_pipe_bounded(stdout_pipe, MAX_GITOPS_STDOUT_BYTES),
            read_pipe_bounded(stderr_pipe, MAX_GITOPS_STDERR_BYTES),
            child.wait()
        );
        Ok::<_, std::io::Error>((status_res?, out_res?, err_res?))
    })
    .await
    .map_err(|_| {
        AppError::new(
            ErrorKind::Network,
            format!(
                "git command timed out after {}s",
                GITOPS_CMD_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|err| AppError::internal(format!("failed waiting on git: {err}")))?;

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
        let raw_detail = if stderr.is_empty() { stdout } else { stderr };
        let detail = SafetyGuard::redact_text_secrets(&raw_detail);
        return Err(AppError::storage(format!(
            "git {:?} failed (exit {:?}): {detail}",
            args.first().map_or("", String::as_str),
            status.code()
        )));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

async fn git_has_staged_changes(
    repo_path: &Path,
    touched_files: &[String],
) -> Result<bool, AppError> {
    let mut cmd = command_no_window("git");
    cmd.arg("-C")
        .arg(repo_path)
        .args(["diff", "--cached", "--quiet", "--"])
        .args(touched_files)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }

    let status = tokio::time::timeout(GITOPS_CMD_TIMEOUT, cmd.status())
        .await
        .map_err(|_| AppError::new(ErrorKind::Network, "git diff --cached timed out"))?
        .map_err(|err| AppError::internal(format!("failed running git diff --cached: {err}")))?;

    // `git diff --cached --quiet` returns 0 when clean, 1 when staged changes exist.
    Ok(!status.success())
}

async fn run_forge_cli(
    binary: &str,
    repo_path: &Path,
    args: &[String],
) -> Result<String, AppError> {
    let mut cmd = command_no_window(binary);
    cmd.current_dir(repo_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    if cfg!(target_os = "macos")
        && let Some(path) = resolve_login_shell_path().await
    {
        cmd.env("PATH", path);
    }

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            AppError::unsupported(format!(
                "Git forge CLI `{binary}` is not installed or not found on PATH"
            ))
        } else {
            AppError::internal(format!("failed spawning `{binary}`: {err}"))
        }
    })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (status, stdout_bytes, stderr_bytes) = tokio::time::timeout(GITOPS_CMD_TIMEOUT, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_pipe_bounded(stdout_pipe, MAX_GITOPS_STDOUT_BYTES),
            read_pipe_bounded(stderr_pipe, MAX_GITOPS_STDERR_BYTES),
            child.wait()
        );
        Ok::<_, std::io::Error>((status_res?, out_res?, err_res?))
    })
    .await
    .map_err(|_| {
        AppError::new(
            ErrorKind::Network,
            format!(
                "`{binary}` CLI timed out after {}s",
                GITOPS_CMD_TIMEOUT.as_secs()
            ),
        )
    })?
    .map_err(|err| AppError::internal(format!("failed waiting on `{binary}`: {err}")))?;

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    if !status.success() {
        let raw_detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        let detail = SafetyGuard::redact_text_secrets(raw_detail);
        return Err(AppError::new(
            ErrorKind::Network,
            format!("`{binary}` failed (exit {:?}): {detail}", status.code()),
        ));
    }

    Ok(format!("{stdout}\n{stderr}"))
}

fn extract_first_https_url(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        let trimmed = token.trim_matches(|c| matches!(c, '(' | ')' | '<' | '>' | '"' | '\'' | ','));
        if let Some(valid) = sanitize_https_external_url(trimmed) {
            return Some(valid);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_platform::process::std_command_no_window;
    use clustivo_types::{
        ClusterId, ObjectKey, OptimizationCategory, ResourceKindRef, ResourceUid,
    };

    fn sample_plan(cluster_id: &str) -> OptimizationPlan {
        let cid = ClusterId::from(cluster_id);
        let proposal = OptimizationProposal {
            id: "opt:pdb:payments:checkout".to_owned(),
            category: OptimizationCategory::ReliabilityPdb,
            target: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::deployment(),
                namespace: Some("payments".to_owned()),
                name: "checkout".to_owned(),
                uid: ResourceUid::from("uid-checkout"),
            },
            title: "Add PodDisruptionBudget for Deployment/payments/checkout".to_owned(),
            rationale: "Protect voluntary drains".to_owned(),
            risk_level: "low".to_owned(),
            estimated_monthly_savings_usd: Some(42.5),
            suggested_file_path: "clusters/dev/payments/pdb-checkout.yaml".to_owned(),
            before_yaml: String::new(),
            after_yaml: "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: checkout-pdb\n  namespace: payments\n".to_owned(),
            unified_diff: "+kind: PodDisruptionBudget\n".to_owned(),
        };
        OptimizationPlan {
            cluster_id: cid,
            proposals: vec![proposal],
            total_estimated_monthly_savings_usd: 42.5,
            pr_title: "chore(gitops): optimize dev".to_owned(),
            pr_body_markdown: "## Optimization Plan\n".to_owned(),
            generated_at_epoch_ms: 1_750_000_000_000,
        }
    }

    fn init_temp_git_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let status = std_command_no_window("git")
            .arg("-C")
            .arg(dir.path())
            .arg("init")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git init must succeed");

        for (k, v) in [
            ("user.name", "Clustivo Test"),
            ("user.email", "test@clustivo.local"),
            ("commit.gpgsign", "false"),
        ] {
            let st = std_command_no_window("git")
                .arg("-C")
                .arg(dir.path())
                .args(["config", k, v])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(st.success(), "git config {k} must succeed");
        }
        dir
    }

    #[test]
    fn validate_gitops_branch_name_refuses_protected_and_invalid_refs() {
        for protected in [
            "main",
            "MAIN",
            "master",
            "Master",
            "production",
            "PRODUCTION",
            "prod",
            "Prod",
            "refs/heads/main",
            "refs/heads/Master",
            "refs/heads/production",
            "refs/heads/prod",
            "refs/remotes/origin/main",
            "HEAD",
        ] {
            let Err(err) = validate_gitops_branch_name(protected) else {
                panic!("protected branch `{protected}` must be refused");
            };
            assert_eq!(err.kind, ErrorKind::Validation);
        }

        for invalid in [
            "",
            "-evil",
            "feat..bar",
            "feat space",
            "feat;id",
            "refs/tags/v1",
        ] {
            assert!(
                validate_gitops_branch_name(invalid).is_err(),
                "invalid ref `{invalid}` must be refused"
            );
        }

        assert_eq!(
            validate_gitops_branch_name("clustivo/optimize-2026").unwrap(),
            "clustivo/optimize-2026"
        );
        assert_eq!(
            validate_gitops_branch_name("feat/rightsize-payments").unwrap(),
            "feat/rightsize-payments"
        );
    }

    #[test]
    fn validate_repo_and_relative_file_blocks_traversal_and_symlinks() {
        let repo = init_temp_git_repo();

        for bad_rel in [
            "",
            "../outside.yaml",
            "clusters/../../outside.yaml",
            "/etc/passwd",
            "clusters\\win\\file.yaml",
            ".git/hooks/pre-commit",
            "-flag/file.yaml",
            "clusters/-flag.yaml",
            "C:/windows/system.yaml",
            "clusters/a\nb.yaml",
        ] {
            assert!(
                validate_repo_and_relative_file(repo.path(), bad_rel).is_err(),
                "unsafe path `{bad_rel}` must be rejected"
            );
        }

        let (canon_repo, target) =
            validate_repo_and_relative_file(repo.path(), "clusters/dev/pdb.yaml").unwrap();
        assert!(target.starts_with(&canon_repo));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let link_dir = repo.path().join("clusters");
            symlink(outside.path(), &link_dir).unwrap();
            assert!(
                validate_repo_and_relative_file(repo.path(), "clusters/escaped.yaml").is_err(),
                "symlink directory escape must be refused"
            );
        }
    }

    #[test]
    fn preview_gitops_pr_generates_dry_run_commands_without_writing_files() {
        let repo = init_temp_git_repo();
        let plan = sample_plan("dev-1");
        let req = GitOpsPrRequest {
            cluster_id: ClusterId::from("dev-1"),
            repo_path: repo.path().to_string_lossy().into_owned(),
            branch_name: "clustivo/opt-pdb".to_owned(),
            base_branch: "main".to_owned(),
            commit_message: "chore(gitops): add checkout pdb".to_owned(),
            pr_title: "Add checkout PDB".to_owned(),
            pr_body_markdown: "Adds PDB".to_owned(),
            proposal_ids: Vec::new(),
            forge_cli: GitForgeCliKind::GitHubGh,
            draft: true,
            dry_run: true,
        };

        let result = preview_gitops_pr(&req, &plan).unwrap();
        assert!(result.dry_run);
        assert_eq!(result.branch_name, "clustivo/opt-pdb");
        assert_eq!(
            result.touched_files,
            vec!["clusters/dev/payments/pdb-checkout.yaml"]
        );
        assert!(
            result
                .command_preview
                .iter()
                .any(|c| c.contains("git checkout -B clustivo/opt-pdb"))
        );
        assert!(
            result
                .command_preview
                .iter()
                .any(|c| c.contains("gh pr create --draft"))
        );
        assert!(
            !repo
                .path()
                .join("clusters/dev/payments/pdb-checkout.yaml")
                .exists(),
            "dry-run preview must not modify repository files"
        );
    }

    #[tokio::test]
    async fn execute_gitops_pr_commits_locally_and_records_redacted_audit_log() {
        let repo = init_temp_git_repo();
        let store = LocalStore::open_in_memory().unwrap();
        let plan = sample_plan("dev-1");
        let req = GitOpsPrRequest {
            cluster_id: ClusterId::from("dev-1"),
            repo_path: repo.path().to_string_lossy().into_owned(),
            branch_name: "clustivo/opt-dev-1".to_owned(),
            base_branch: "main".to_owned(),
            commit_message: "chore(gitops): add pdb".to_owned(),
            pr_title: "Optimize dev-1 Bearer super-secret-token-12345".to_owned(),
            pr_body_markdown: "## Summary".to_owned(),
            proposal_ids: vec!["opt:pdb:payments:checkout".to_owned()],
            forge_cli: GitForgeCliKind::GitLocalOnly,
            draft: true,
            dry_run: false,
        };

        let result = execute_gitops_pr(&req, &plan, Some(&store), 1_750_000_123_000)
            .await
            .unwrap();
        assert!(!result.dry_run);
        assert_eq!(result.branch_name, "clustivo/opt-dev-1");
        assert_eq!(result.pr_url, None);
        assert_eq!(
            result.touched_files,
            vec!["clusters/dev/payments/pdb-checkout.yaml"]
        );

        // Verify file was written atomically inside the repo.
        let written =
            fs::read_to_string(repo.path().join("clusters/dev/payments/pdb-checkout.yaml"))
                .unwrap();
        assert!(written.contains("kind: PodDisruptionBudget"));

        // Verify git HEAD is on the created feature branch with a real commit.
        let branch_out = std_command_no_window("git")
            .arg("-C")
            .arg(repo.path())
            .args(["rev-parse", "--abbrev-ref", "HEAD"])
            .output()
            .unwrap();
        assert!(branch_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&branch_out.stdout).trim(),
            "clustivo/opt-dev-1"
        );

        let log_out = std_command_no_window("git")
            .arg("-C")
            .arg(repo.path())
            .args(["log", "-1", "--pretty=%s"])
            .output()
            .unwrap();
        assert!(log_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&log_out.stdout).trim(),
            "chore(gitops): add pdb"
        );

        // Verify redacted audit_log entry was persisted.
        let entries = store
            .list_audit_entries(Some(&ClusterId::from("dev-1")), 10)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "gitops_pr_create");
        assert!(!entries[0].diff_summary.contains("super-secret-token-12345"));
        assert!(entries[0].diff_summary.contains("[REDACTED]"));
    }

    #[test]
    fn dr22_and_dr25_rejects_ntfs_git_aliases_ads_and_malformed_pr_urls() {
        for bad_path in [
            ".git./hooks/pre-commit",
            ".git /config",
            "dir/foo:bar.yaml",
            "dir/GIT~1/config",
            "dir/trailing-dot.",
            "dir/trailing-space ",
        ] {
            assert!(
                validate_relative_manifest_path(bad_path).is_err(),
                "DR-22: unsafe path `{bad_path}` must be rejected"
            );
        }
        assert!(validate_relative_manifest_path("clusters/dev/app.yaml").is_ok());

        // DR-25: extract_first_https_url rejects malformed/userinfo/non-https URLs.
        assert_eq!(extract_first_https_url("https:///only-path"), None);
        assert_eq!(
            extract_first_https_url("https://user:pass@github.com/org/repo/pull/1"),
            None
        );
        assert_eq!(
            extract_first_https_url("Opened https://github.com/org/repo/pull/42 successfully"),
            Some("https://github.com/org/repo/pull/42".to_owned())
        );
    }

    #[test]
    fn compute_diff_line_stats_counts_added_removed_and_provenance() {
        let stats = super::compute_diff_line_stats(
            "replicas: 2\nimage: app:v1\n",
            "replicas: 4\nimage: app:v1\nenv: []\n",
            Some("https://github.com/org/gitops-repo"),
        );
        assert_eq!(stats.added_lines, 2);
        assert_eq!(stats.removed_lines, 1);
        assert_eq!(
            stats.source_repo_hint.as_deref(),
            Some("https://github.com/org/gitops-repo")
        );
    }
}

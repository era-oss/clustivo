//! Structured revision diff engine built on `similar`.

use clustivo_types::{HelmDiffLine, HelmDiffLineKind, HelmReleaseDetail, HelmRevisionDiff};
use similar::{ChangeTag, TextDiff};

/// A single unified diff hunk with line ranges and `+added`/`-removed` counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelmDiffHunk {
    pub old_start: u32,
    pub old_len: u32,
    pub new_start: u32,
    pub new_len: u32,
    pub added: usize,
    pub removed: usize,
    pub lines: Vec<HelmDiffLine>,
}

/// Computes a structured values + manifest line diff between two decoded Helm v3 revisions.
#[must_use]
pub fn diff_helm_revisions(from: &HelmReleaseDetail, to: &HelmReleaseDetail) -> HelmRevisionDiff {
    let (values_diff, values_added, values_removed) =
        diff_text(&from.computed_values_yaml, &to.computed_values_yaml);
    let (manifest_diff, manifest_added, manifest_removed) =
        diff_text(&from.manifest_yaml, &to.manifest_yaml);

    HelmRevisionDiff {
        cluster_id: to.summary.cluster_id.clone(),
        namespace: to.summary.namespace.clone(),
        release_name: to.summary.name.clone(),
        from_revision: from.summary.revision,
        to_revision: to.summary.revision,
        values_diff,
        manifest_diff,
        values_added,
        values_removed,
        manifest_added,
        manifest_removed,
    }
}

/// Diffs two arbitrary text buffers (e.g., manifests or YAML values), returning structured
/// [`HelmDiffLine`] entries plus `(added, removed)` line counts.
#[must_use]
pub fn diff_text(from: &str, to: &str) -> (Vec<HelmDiffLine>, usize, usize) {
    let diff = TextDiff::from_lines(from, to);
    collect_diff_lines(&diff)
}

/// Computes both structured [`HelmDiffLine`] entries and a unified diff string in a single
/// `TextDiff` pass.
pub(crate) fn diff_text_and_unified(
    from_label: &str,
    to_label: &str,
    from: &str,
    to: &str,
    context_lines: usize,
) -> (Vec<HelmDiffLine>, usize, usize, String) {
    let diff = TextDiff::from_lines(from, to);
    let (lines, added, removed) = collect_diff_lines(&diff);
    let unified = diff
        .unified_diff()
        .context_radius(context_lines)
        .header(from_label, to_label)
        .to_string();
    (lines, added, removed, unified)
}

fn collect_diff_lines<'a>(diff: &TextDiff<'a, 'a, str>) -> (Vec<HelmDiffLine>, usize, usize) {
    let mut lines = Vec::new();
    let mut added = 0usize;
    let mut removed = 0usize;

    for change in diff.iter_all_changes() {
        let (kind, old_line, new_line) = match change.tag() {
            ChangeTag::Equal => (
                HelmDiffLineKind::Context,
                change.old_index().map(index_to_line_num),
                change.new_index().map(index_to_line_num),
            ),
            ChangeTag::Insert => {
                added += 1;
                (
                    HelmDiffLineKind::Added,
                    None,
                    change.new_index().map(index_to_line_num),
                )
            }
            ChangeTag::Delete => {
                removed += 1;
                (
                    HelmDiffLineKind::Removed,
                    change.old_index().map(index_to_line_num),
                    None,
                )
            }
        };

        lines.push(HelmDiffLine {
            kind,
            old_line,
            new_line,
            text: change.value().trim_end_matches(['\r', '\n']).to_owned(),
        });
    }

    (lines, added, removed)
}

/// Computes grouped unified diff hunks with configurable surrounding context lines.
#[must_use]
pub fn diff_hunks(from: &str, to: &str, context_lines: usize) -> Vec<HelmDiffHunk> {
    let diff = TextDiff::from_lines(from, to);
    let mut hunks = Vec::new();

    for group in diff.grouped_ops(context_lines) {
        let mut lines = Vec::new();
        let mut added = 0usize;
        let mut removed = 0usize;
        let mut old_start = None;
        let mut new_start = None;
        let mut old_len = 0u32;
        let mut new_len = 0u32;

        for op in &group {
            for change in diff.iter_changes(op) {
                match change.tag() {
                    ChangeTag::Equal => {
                        let o = change.old_index().map(index_to_line_num);
                        let n = change.new_index().map(index_to_line_num);
                        if old_start.is_none() {
                            old_start = o;
                        }
                        if new_start.is_none() {
                            new_start = n;
                        }
                        old_len += 1;
                        new_len += 1;
                        lines.push(HelmDiffLine {
                            kind: HelmDiffLineKind::Context,
                            old_line: o,
                            new_line: n,
                            text: change.value().trim_end_matches(['\r', '\n']).to_owned(),
                        });
                    }
                    ChangeTag::Insert => {
                        let n = change.new_index().map(index_to_line_num);
                        if new_start.is_none() {
                            new_start = n;
                        }
                        new_len += 1;
                        added += 1;
                        lines.push(HelmDiffLine {
                            kind: HelmDiffLineKind::Added,
                            old_line: None,
                            new_line: n,
                            text: change.value().trim_end_matches(['\r', '\n']).to_owned(),
                        });
                    }
                    ChangeTag::Delete => {
                        let o = change.old_index().map(index_to_line_num);
                        if old_start.is_none() {
                            old_start = o;
                        }
                        old_len += 1;
                        removed += 1;
                        lines.push(HelmDiffLine {
                            kind: HelmDiffLineKind::Removed,
                            old_line: o,
                            new_line: None,
                            text: change.value().trim_end_matches(['\r', '\n']).to_owned(),
                        });
                    }
                }
            }
        }

        hunks.push(HelmDiffHunk {
            old_start: old_start.unwrap_or(0),
            old_len,
            new_start: new_start.unwrap_or(0),
            new_len,
            added,
            removed,
            lines,
        });
    }

    hunks
}

/// Renders a standard unified diff string between `from` and `to`.
#[must_use]
pub fn format_unified_diff(
    from_label: &str,
    to_label: &str,
    from: &str,
    to: &str,
    context_lines: usize,
) -> String {
    TextDiff::from_lines(from, to)
        .unified_diff()
        .context_radius(context_lines)
        .header(from_label, to_label)
        .to_string()
}

fn index_to_line_num(idx: usize) -> u32 {
    u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX)
}

//! Local Helm/Kustomize Template Preview (`F-23.10`, `:templates-preview`).
//!
//! Renders offline `helm template` or `kubectl kustomize` manifests with values/set overrides,
//! Live Drift comparison toggle, rendered YAML document browser, and static `TemplateDiagnostic`
//! findings list.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    Language, LocalDriftEntry, LocalDriftStatus, LocalManifestSourceKind, RenderedTemplateDoc,
    SanitizerSeverity, TemplateDiagnostic, TemplatePreviewRequest,
};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, StateColors, TextInput};

use crate::components::status::{StatusGlyph, status_pill};
use crate::components::workbench::{KpiItem, empty_state_with_action, kpi_strip, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::ICON_CONFIG;
use crate::state::GuiAction;
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

fn source_kind_label(kind: LocalManifestSourceKind, lang: Language) -> &'static str {
    match kind {
        LocalManifestSourceKind::RawYaml => tr(lang, "templates_preview.src_raw_yaml"),
        LocalManifestSourceKind::Kustomize => tr(lang, "templates_preview.src_kustomize"),
        LocalManifestSourceKind::HelmChart => tr(lang, "templates_preview.src_helm_chart"),
    }
}

fn diag_colors(sev: SanitizerSeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        SanitizerSeverity::Error => theme.k8s.failed,
        SanitizerSeverity::Warn => theme.k8s.pending,
        SanitizerSeverity::Info => theme.kit.c.info,
    }
}

fn diag_glyph(sev: SanitizerSeverity) -> StatusGlyph {
    match sev {
        SanitizerSeverity::Error => StatusGlyph::Diamond,
        SanitizerSeverity::Warn => StatusGlyph::Triangle,
        SanitizerSeverity::Info => StatusGlyph::CircleFilled,
    }
}

fn diag_label(sev: SanitizerSeverity, lang: Language) -> &'static str {
    match sev {
        SanitizerSeverity::Error => tr(lang, "templates_preview.diag_error"),
        SanitizerSeverity::Warn => tr(lang, "templates_preview.diag_warn"),
        SanitizerSeverity::Info => tr(lang, "templates_preview.diag_info"),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let path_text = gui
        .widgets
        .templates_preview_path_edit
        .text
        .trim()
        .to_owned();
    // DR-21: Dedicated values-file input (preserves Windows drive letters like `C:\charts\values.yaml`)
    // separated cleanly from `--set` overrides (`key=value`).
    let values_files: Vec<String> = gui
        .widgets
        .templates_preview_values_file_edit
        .text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let set_overrides: Vec<(String, String)> = gui
        .widgets
        .templates_preview_set_edit
        .text
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let (k_part, v_part) = trimmed
                .split_once('=')
                .or_else(|| trimmed.split_once(':'))?;
            let key = k_part.trim();
            let val = v_part.trim();
            (!key.is_empty() && !val.is_empty()).then(|| (key.to_owned(), val.to_owned()))
        })
        .collect();

    let render_req = TemplatePreviewRequest {
        local_path: path_text.clone(),
        cluster_id: gui.active_cluster.clone(),
        namespace: gui.selected_single_namespace(),
        release_name: None,
        values_files,
        set_overrides,
        diff_against_live: false,
    };
    let drift_req = TemplatePreviewRequest {
        diff_against_live: true,
        ..render_req.clone()
    };

    let render_req_empty = render_req.clone();
    let render_btn = Button::new(tr(lang, "templates_preview.render_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RenderTemplatePreview(render_req.clone()));
        })
        .build(k)
        .key("templates-preview-render-btn");

    let mut root = col()
        .key("view-templates-preview")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(spacing::XL)
        .gap(spacing::LG)
        .child(workbench_header(
            tr(lang, "templates_preview.title"),
            tr(lang, "templates_preview.nav"),
            Some(&ICON_CONFIG),
            Some(render_btn),
            theme,
        ));

    // Form card: source path, values/set overrides, live drift toggle button
    let form_card = card_shell(theme)
        .key("templates-preview-form-card")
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
                    TextInput::new(&gui.widgets.templates_preview_path_edit)
                        .placeholder(tr(lang, "templates_preview.path_placeholder"))
                        .label(tr(lang, "templates_preview.source_path"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.templates_preview_path_edit)
                        .build(k)
                        .key("templates-preview-path-input")
                        .grow(1.0)
                        .min_w(220.0),
                )
                .child(
                    TextInput::new(&gui.widgets.templates_preview_values_file_edit)
                        .placeholder(tr(lang, "templates_preview.values_placeholder"))
                        .label(tr(lang, "templates_preview.values_file"))
                        .on_edit(|s: &mut S| {
                            &mut s.gui_mut().widgets.templates_preview_values_file_edit
                        })
                        .build(k)
                        .key("templates-preview-values-input")
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.templates_preview_set_edit)
                        .placeholder("replicaCount=2")
                        .label(tr(lang, "templates_preview.set_overrides"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.templates_preview_set_edit)
                        .build(k)
                        .key("templates-preview-set-input")
                        .grow(1.0)
                        .min_w(160.0),
                )
                .child(
                    Button::new(tr(lang, "templates_preview.diff_live"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(gui.active_cluster.is_none())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RenderTemplatePreview(drift_req.clone()));
                        })
                        .build(k)
                        .key("templates-preview-live-drift-btn"),
                ),
        );
    root = root.child(form_card);

    // BUG-P5-27: Fall back to `gui.last_template_preview` so offline Helm/Kustomize preview
    // renders identically when no cluster is selected or connected.
    let offline_mode = gui.active_cluster.is_none();
    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.template_preview.as_ref())
        .or(gui.last_template_preview.as_ref())
    else {
        return root.child(empty_state_with_action(
            Some(&ICON_CONFIG),
            tr(lang, "templates_preview.title"),
            tr(lang, "templates_preview.empty_detail"),
            Some(tr(lang, "templates_preview.render_btn")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::RenderTemplatePreview(render_req_empty.clone()),
                );
            }),
        ));
    };

    let mut body = col().w_full().min_w(0.0).gap(spacing::LG);

    let docs_str = report.documents.len().to_string();
    let drift_str = report.drift_entries.len().to_string();
    let diag_str = report.diagnostics.len().to_string();
    let has_diag_err = report
        .diagnostics
        .iter()
        .any(|d| d.severity == SanitizerSeverity::Error);
    let kpis = [
        KpiItem {
            key: "templates-preview-kpi-docs",
            label: tr(lang, "templates_preview.kpi_docs"),
            value: &docs_str,
            value_color: None,
            active: false,
        },
        KpiItem {
            key: "templates-preview-kpi-drift",
            label: tr(lang, "templates_preview.kpi_drift"),
            value: &drift_str,
            value_color: (!report.drift_entries.is_empty()).then_some(theme.k8s.pending.fg),
            active: false,
        },
        KpiItem {
            key: "templates-preview-kpi-diags",
            label: tr(lang, "templates_preview.diagnostics"),
            value: &diag_str,
            value_color: Some(if has_diag_err {
                theme.k8s.failed.fg
            } else if !report.diagnostics.is_empty() {
                theme.k8s.pending.fg
            } else {
                theme.k8s.running.fg
            }),
            active: false,
        },
    ];
    body = body.child(kpi_strip(&kpis, theme));

    // Summary bar
    let mut summary_row = row()
        .key("templates-preview-summary-strip")
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            source_kind_label(report.source_kind, lang),
            theme,
        ))
        .child(chip_pill(&report.source_path, theme));
    if offline_mode {
        summary_row = summary_row.child(status_pill(
            tr(lang, "templates_preview.offline_preview"),
            StatusGlyph::CirclePartial,
            theme.kit.c.info,
            theme,
        ));
    }
    summary_row = summary_row
        .child(chip_pill(
            &tr_fmt(lang, "templates_preview.docs_chip", &[("count", &docs_str)]),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(
                lang,
                "templates_preview.drift_chip",
                &[("count", &drift_str)],
            ),
            theme,
        ))
        .child(status_pill(
            &format!("{}: {diag_str}", tr(lang, "templates_preview.diagnostics")),
            if has_diag_err {
                StatusGlyph::Diamond
            } else if !report.diagnostics.is_empty() {
                StatusGlyph::Triangle
            } else {
                StatusGlyph::CircleFilled
            },
            if has_diag_err {
                theme.k8s.failed
            } else if !report.diagnostics.is_empty() {
                theme.k8s.pending
            } else {
                theme.k8s.running
            },
            theme,
        ));
    body = body.child(card_shell(theme).radius(radius::LG).child(summary_row));

    // CLI warnings (if any)
    for warn in &report.cli_warnings {
        body = body.child(
            card_shell(theme).child(
                text(warn.clone())
                    .font(k.ty.small)
                    .color(theme.k8s.pending.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            ),
        );
    }

    // Static diagnostics findings list
    let mut diag_card = card_shell(theme)
        .key("templates-preview-diagnostics-card")
        .gap(8.0)
        .child(
            text(tr(lang, "templates_preview.diagnostics"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
    if report.diagnostics.is_empty() {
        diag_card = diag_card.child(
            text(tr(lang, "templates_preview.zero_findings"))
                .font(k.ty.small)
                .color(theme.k8s.running.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, d) in report.diagnostics.iter().enumerate() {
            diag_card = diag_card.child(render_diagnostic_row(d, idx, lang, theme));
        }
    }
    body = body.child(diag_card);

    // Live cluster drift diff cards (`DR-21`)
    if !report.drift_entries.is_empty() {
        let mut drift_card = card_shell(theme)
            .key("templates-preview-drift-card")
            .gap(8.0)
            .child(
                text(format!(
                    "{} ({})",
                    tr(lang, "templates_preview.live_drift_title"),
                    report.drift_entries.len()
                ))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
            );
        for (idx, entry) in report.drift_entries.iter().enumerate() {
            drift_card = drift_card.child(render_drift_entry_card(entry, idx, lang, theme));
        }
        body = body.child(drift_card);
    }

    // Rendered YAML doc browser
    let mut docs_col = col()
        .key("templates-preview-docs-list")
        .w_full()
        .min_w(0.0)
        .gap(8.0);
    for (idx, doc) in report.documents.iter().enumerate() {
        docs_col = docs_col.child(render_doc_card(doc, idx, lang, theme));
    }
    body = body.child(docs_col);

    root.child(
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(k),
    )
}

fn render_diagnostic_row(
    d: &TemplateDiagnostic,
    idx: usize,
    lang: Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let loc = match d.line_no {
        Some(line) => format!("{}:{line}", d.file_path),
        None => d.file_path.clone(),
    };

    col()
        .key(format!("template-diag-{idx}"))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    diag_label(d.severity, lang),
                    diag_glyph(d.severity),
                    diag_colors(d.severity, theme),
                    theme,
                ))
                .child(chip_pill(&d.rule_id, theme))
                .child(chip_pill(&loc, theme)),
        )
        .child(
            text(d.message.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(d.remediation.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

fn render_drift_entry_card(
    entry: &LocalDriftEntry,
    idx: usize,
    lang: Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let (status_label, status_glyph, status_colors) = match entry.status {
        LocalDriftStatus::InSync => (
            tr(lang, "drift.in_sync"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        ),
        LocalDriftStatus::Drifted => (
            tr(lang, "drift.drifted"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        LocalDriftStatus::LocalOnly => (
            tr(lang, "templates_preview.local_only"),
            StatusGlyph::Triangle,
            theme.k8s.pending,
        ),
        LocalDriftStatus::ClusterOnly => (
            tr(lang, "templates_preview.cluster_only"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
        ),
        LocalDriftStatus::ParseError => (
            tr(lang, "templates_preview.parse_error"),
            StatusGlyph::Diamond,
            theme.k8s.failed,
        ),
    };
    let ns = entry
        .namespace
        .as_deref()
        .unwrap_or(tr(lang, "templates_preview.cluster_scoped"));
    let mut card = col()
        .key(format!("template-drift-{idx}"))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    status_label,
                    status_glyph,
                    status_colors,
                    theme,
                ))
                .child(chip_pill(&entry.kind, theme))
                .child(
                    text(format!("{ns}/{}", entry.name))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );
    if !entry.summary.is_empty() {
        card = card.child(
            text(entry.summary.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    // BUG-P5-29: Render unified live-vs-local drift diff lines cleanly (colored `+` / `-` lines)
    // for Drifted, LocalOnly, and ClusterOnly entries instead of raw live YAML.
    let live_str = entry.live_yaml.as_deref().unwrap_or("");
    let local_str = entry.local_yaml.as_str();
    if !live_str.is_empty() || !local_str.is_empty() {
        let diff_lines =
            build_unified_drift_diff(&format!("{ns}/{}.yaml", entry.name), live_str, local_str);
        let added = diff_lines
            .iter()
            .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
            .count();
        let removed = diff_lines
            .iter()
            .filter(|l| l.starts_with('-') && !l.starts_with("---"))
            .count();
        let mut diff_box = col()
            .key(format!("template-drift-diff-{idx}"))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(2.0)
            .radius(6.0)
            .fill(k.c.bg_base)
            .border(1.0, k.c.border_weak)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        &format!("+{added}"),
                        StatusGlyph::CircleFilled,
                        theme.k8s.running,
                        theme,
                    ))
                    .child(status_pill(
                        &format!("-{removed}"),
                        StatusGlyph::Diamond,
                        theme.k8s.failed,
                        theme,
                    ))
                    .child(chip_pill(
                        tr(lang, "templates_preview.unified_diff_chip"),
                        theme,
                    )),
            );
        for line in diff_lines.iter().take(120) {
            let (fg, bg) = if line.starts_with("+++") || line.starts_with("---") {
                (k.c.text_muted, None)
            } else if line.starts_with("@@") {
                (k.c.text_accent, None)
            } else if line.starts_with('+') {
                (theme.k8s.running.fg, Some(theme.k8s.running.bg))
            } else if line.starts_with('-') {
                (theme.k8s.failed.fg, Some(theme.k8s.failed.bg))
            } else {
                (k.c.text_muted, None)
            };
            let mut line_el = row().w_full().min_w(0.0).px(4.0).py(1.0).radius(3.0).child(
                text(line.clone())
                    .font(theme.ty_mono_code)
                    .color(fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
            if let Some(fill_c) = bg {
                line_el = line_el.fill(fill_c);
            }
            diff_box = diff_box.child(line_el);
        }
        if diff_lines.len() > 120 {
            diff_box = diff_box.child(
                text(tr_fmt(
                    lang,
                    "templates_preview.more_diff_lines",
                    &[("count", &(diff_lines.len() - 120).to_string())],
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        }
        card = card.child(diff_box);
    }
    card
}

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

const MAX_DRIFT_DIFF_CACHE_ENTRIES: usize = 128;

thread_local! {
    static DRIFT_DIFF_CACHE: RefCell<HashMap<u64, Vec<String>>> =
        RefCell::new(HashMap::new());
}

/// Computes a minimal line-oriented unified diff (`--- live/...`, `+++ local/...`, `@@`, `-`, `+`)
/// between live cluster YAML and rendered local template YAML (`BUG-P5-29`).
fn build_unified_drift_diff(path: &str, live_yaml: &str, local_yaml: &str) -> Vec<String> {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut h);
    live_yaml.len().hash(&mut h);
    live_yaml.hash(&mut h);
    local_yaml.len().hash(&mut h);
    local_yaml.hash(&mut h);
    let key = h.finish();

    if let Some(cached) = DRIFT_DIFF_CACHE.with(|c| c.borrow().get(&key).cloned()) {
        return cached;
    }

    let computed = compute_unified_drift_diff(path, live_yaml, local_yaml);
    DRIFT_DIFF_CACHE.with(|c| {
        let mut map = c.borrow_mut();
        if map.len() >= MAX_DRIFT_DIFF_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(key, computed.clone());
    });
    computed
}

fn compute_unified_drift_diff(path: &str, live_yaml: &str, local_yaml: &str) -> Vec<String> {
    let before: Vec<&str> = if live_yaml.is_empty() {
        Vec::new()
    } else {
        live_yaml.lines().collect()
    };
    let after: Vec<&str> = if local_yaml.is_empty() {
        Vec::new()
    } else {
        local_yaml.lines().collect()
    };

    let mut out = vec![format!("--- live/{path}"), format!("+++ local/{path}")];
    if before == after {
        out.push("@@ -1,0 +1,0 @@ (no drift)".to_owned());
        return out;
    }

    // Bounded LCS for readable unified diff hunks without quadratic blowup on huge manifests.
    let n = before.len();
    let m = after.len();
    if n.saturating_mul(m) <= 65_536 {
        let mut dp = vec![vec![0_u32; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i][j] = if before[i] == after[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        out.push(format!("@@ -1,{n} +1,{m} @@"));
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            if before[i] == after[j] {
                out.push(format!(" {}", before[i]));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push(format!("-{}", before[i]));
                i += 1;
            } else {
                out.push(format!("+{}", after[j]));
                j += 1;
            }
        }
        while i < n {
            out.push(format!("-{}", before[i]));
            i += 1;
        }
        while j < m {
            out.push(format!("+{}", after[j]));
            j += 1;
        }
    } else {
        out.push(format!("@@ -1,{n} +1,{m} @@"));
        for line in before {
            out.push(format!("-{line}"));
        }
        for line in after {
            out.push(format!("+{line}"));
        }
    }
    out
}

fn render_doc_card(
    doc: &RenderedTemplateDoc,
    idx: usize,
    lang: Language,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let ns = doc
        .namespace
        .as_deref()
        .unwrap_or(tr(lang, "templates_preview.cluster_scoped"));

    card_shell(theme)
        .key(format!("template-doc-{idx}"))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(&doc.kind, theme))
                .child(
                    text(format!("{ns}/{}", doc.name))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(&doc.api_version, theme))
                .child(chip_pill(&doc.source_file, theme)),
        )
        .child(h_divider(k.c.border_weak))
        .child(
            CodeView::new(&doc.rendered_yaml)
                .language("yaml")
                .line_numbers(true)
                .build(k),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_drift_diff_emits_removed_and_added_lines() {
        let live = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 2\n";
        let local = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 3\n";
        let lines = build_unified_drift_diff("default/api.yaml", live, local);
        assert!(lines.iter().any(|l| l == "--- live/default/api.yaml"));
        assert!(lines.iter().any(|l| l == "+++ local/default/api.yaml"));
        assert!(lines.iter().any(|l| l == "-  replicas: 2"));
        assert!(lines.iter().any(|l| l == "+  replicas: 3"));
    }

    #[test]
    fn unified_drift_diff_handles_local_only_manifests() {
        let lines = build_unified_drift_diff("default/new.yaml", "", "kind: ConfigMap\n");
        assert!(lines.iter().any(|l| l == "+kind: ConfigMap"));
        assert!(
            !lines
                .iter()
                .any(|l| l.starts_with('-') && !l.starts_with("---"))
        );
    }
}

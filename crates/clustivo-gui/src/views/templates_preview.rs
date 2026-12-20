//! Local Helm/Kustomize Template Preview (`F-23.10`, `:templates-preview`).
//!
//! Renders offline `helm template` or `kubectl kustomize` manifests with values/set overrides,
//! Live Drift comparison toggle, rendered YAML document browser, and static `TemplateDiagnostic`
//! findings list.

use clustivo_i18n::tr;
use clustivo_types::{
    LocalDriftEntry, LocalDriftStatus, LocalManifestSourceKind, RenderedTemplateDoc,
    SanitizerSeverity, TemplateDiagnostic, TemplatePreviewRequest,
};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, CodeView, ControlSize, ScrollBar, StateColors, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

fn source_kind_label(kind: LocalManifestSourceKind) -> &'static str {
    match kind {
        LocalManifestSourceKind::RawYaml => "Raw YAML",
        LocalManifestSourceKind::Kustomize => "Kustomize",
        LocalManifestSourceKind::HelmChart => "Helm Chart",
    }
}

fn diag_colors(sev: SanitizerSeverity, theme: &ClustivoTheme) -> StateColors {
    match sev {
        SanitizerSeverity::Error => theme.k8s.failed,
        SanitizerSeverity::Warn => theme.k8s.pending,
        SanitizerSeverity::Info => theme.kit.c.info,
    }
}

fn diag_label(sev: SanitizerSeverity) -> &'static str {
    match sev {
        SanitizerSeverity::Error => "Error",
        SanitizerSeverity::Warn => "Warn",
        SanitizerSeverity::Info => "Info",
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

    let render_btn = Button::new(tr(lang, "templates_preview.render_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "templates_preview.title"),
            tr(lang, "templates_preview.nav"),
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
                        .placeholder("./charts/app or ./k8s/overlays/prod")
                        .label(tr(lang, "templates_preview.source_path"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.templates_preview_path_edit)
                        .build(k)
                        .key("templates-preview-path-input")
                        .grow(1.0)
                        .min_w(220.0),
                )
                .child(
                    TextInput::new(&gui.widgets.templates_preview_values_file_edit)
                        .placeholder("./values-prod.yaml or C:\\charts\\values.yaml")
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RenderTemplatePreview(drift_req.clone()));
                        })
                        .build(k)
                        .key("templates-preview-live-drift-btn"),
                ),
        );
    root = root.child(form_card);

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.template_preview.as_ref())
        .or(gui.last_template_preview.as_ref())
    else {
        return root.child(empty_state(
            tr(lang, "templates_preview.title"),
            "Provide a local Helm chart or Kustomize directory and click Render Preview.",
            theme,
        ));
    };

    let mut body = col().w_full().min_w(0.0).gap(12.0);

    // Summary bar
    let summary_row = row()
        .key("templates-preview-summary-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(source_kind_label(report.source_kind), theme))
        .child(chip_pill(&report.source_path, theme))
        .child(chip_pill(
            &format!("Docs: {}", report.documents.len()),
            theme,
        ))
        .child(chip_pill(
            &format!("Drift: {}", report.drift_entries.len()),
            theme,
        ))
        .child(status_pill(
            &format!(
                "{}: {}",
                tr(lang, "templates_preview.diagnostics"),
                report.diagnostics.len()
            ),
            if report
                .diagnostics
                .iter()
                .any(|d| d.severity == SanitizerSeverity::Error)
            {
                theme.k8s.failed
            } else if !report.diagnostics.is_empty() {
                theme.k8s.pending
            } else {
                theme.k8s.running
            },
            theme,
        ));
    body = body.child(card_shell(theme).child(summary_row));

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
            text("Zero static diagnostic findings.")
                .font(k.ty.small)
                .color(theme.k8s.running.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, d) in report.diagnostics.iter().enumerate() {
            diag_card = diag_card.child(render_diagnostic_row(d, idx, theme));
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
            drift_card = drift_card.child(render_drift_entry_card(entry, idx, theme));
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
        docs_col = docs_col.child(render_doc_card(doc, idx, theme));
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

fn render_diagnostic_row(d: &TemplateDiagnostic, idx: usize, theme: &ClustivoTheme) -> El {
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
                    diag_label(d.severity),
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

fn render_drift_entry_card(entry: &LocalDriftEntry, idx: usize, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let (status_label, status_colors) = match entry.status {
        LocalDriftStatus::InSync => ("In Sync", theme.k8s.running),
        LocalDriftStatus::Drifted => ("Drifted", theme.k8s.pending),
        LocalDriftStatus::LocalOnly => ("Local Only", theme.k8s.pending),
        LocalDriftStatus::ClusterOnly => ("Cluster Only", theme.k8s.neutral),
        LocalDriftStatus::ParseError => ("Parse Error", theme.k8s.failed),
    };
    let ns = entry.namespace.as_deref().unwrap_or("cluster-scoped");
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
                .child(status_pill(status_label, status_colors, theme))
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
    if let Some(live_yaml) = &entry.live_yaml
        && !live_yaml.is_empty()
    {
        card = card.child(
            CodeView::new(live_yaml)
                .language("yaml")
                .line_numbers(true)
                .build(k),
        );
    }
    card
}

fn render_doc_card(doc: &RenderedTemplateDoc, idx: usize, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let ns = doc.namespace.as_deref().unwrap_or("cluster-scoped");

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

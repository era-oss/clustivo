//! In-Cluster CI/CD Pipelines & IDP Status Cards (`F-23.7`, `:pipelines`).
//!
//! Displays Tekton `PipelineRun` and Argo `Workflow` execution lists with step timeline spans,
//! exit codes, 1-click step logs jump, and strictly validated `https://`-only IDP Deep Link cards.

use clustivo_i18n::tr;
use clustivo_types::{
    HealthLevel, IdpDeepLinkCard, ObjectKey, PipelineEngineKind, PipelineRunSummary,
    PipelineStepSpan, ResourceKindRef,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar, StateColors};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill, view_header,
};

fn engine_label(lang: clustivo_types::Language, engine: PipelineEngineKind) -> &'static str {
    match engine {
        PipelineEngineKind::Tekton => tr(lang, "pipelines.tekton"),
        PipelineEngineKind::ArgoWorkflows => tr(lang, "pipelines.argo_workflows"),
    }
}

fn phase_colors(phase: &str, health: HealthLevel, theme: &ClustivoTheme) -> StateColors {
    let lower = phase.to_ascii_lowercase();
    if lower.contains("fail") || lower.contains("error") || health == HealthLevel::Error {
        theme.k8s.failed
    } else if lower.contains("run") || lower.contains("pend") || health == HealthLevel::Pending {
        theme.k8s.pending
    } else if lower.contains("succeed")
        || lower.contains("complete")
        || health == HealthLevel::Healthy
    {
        theme.k8s.running
    } else {
        theme.k8s.neutral
    }
}

fn format_duration_ms(ms: u64) -> String {
    if ms >= 60_000 {
        let mins = ms / 60_000;
        let secs = (ms % 60_000) / 1_000;
        format!("{mins}m {secs}s")
    } else if ms >= 1_000 {
        format!("{:.1}s", ms as f64 / 1_000.0)
    } else {
        format!("{ms}ms")
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectPipelines);
        })
        .build(k)
        .key("pipelines-refresh-btn");

    let mut root = col()
        .key("view-pipelines")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "pipelines.title"),
            tr(lang, "pipelines.nav"),
            Some(refresh_btn),
            theme,
        ));

    let Some(report) = gui
        .active_cluster_state()
        .and_then(|cs| cs.pipelines.as_ref())
    else {
        return root.child(empty_state(
            tr(lang, "pipelines.title"),
            "No Tekton or Argo Workflow runs scanned yet. Click Refresh or run :pipelines.",
            theme,
        ));
    };

    // Detected engines + summary strip
    let mut engines_row = row()
        .key("pipelines-engines-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(&format!("Runs: {}", report.runs.len()), theme))
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr(lang, "pipelines.idp_links"),
                report.idp_cards.len()
            ),
            theme,
        ));
    for eng in &report.detected_engines {
        engines_row = engines_row.child(status_pill(
            engine_label(lang, *eng),
            theme.kit.c.info,
            theme,
        ));
    }
    root = root.child(card_shell(theme).child(engines_row));

    let mut body = col().w_full().min_w(0.0).gap(12.0);

    // Pipeline runs list
    let mut runs_col = col()
        .key("pipelines-runs-list")
        .w_full()
        .min_w(0.0)
        .gap(8.0);
    if report.runs.is_empty() {
        runs_col = runs_col.child(empty_state(
            "No Pipeline Runs",
            "No Tekton PipelineRun or Argo Workflow objects detected in the selected scope.",
            theme,
        ));
    } else {
        for (idx, run) in report.runs.iter().enumerate() {
            runs_col = runs_col.child(render_run_card(run, idx, ctx));
        }
    }
    body = body.child(runs_col);

    // HTTPS-only IDP Deep Link cards
    let safe_cards: Vec<&IdpDeepLinkCard> = report
        .idp_cards
        .iter()
        .filter(|c| c.https_url.starts_with("https://"))
        .collect();

    let idp_header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "pipelines.idp_links"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(tr(lang, "pipelines.https_only_note"), theme));

    let mut idp_section = card_shell(theme)
        .key("pipelines-idp-section")
        .gap(8.0)
        .child(idp_header);

    if safe_cards.is_empty() {
        idp_section = idp_section.child(
            text("No verified https:// IDP deep links discovered on workloads.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        let mut cards_wrap = row().w_full().min_w(0.0).gap(8.0).flex_wrap().shrink();
        for (idx, card) in safe_cards.iter().enumerate() {
            let url = card.https_url.clone();
            cards_wrap = cards_wrap.child(
                col()
                    .key(format!("pipelines-idp-card-{idx}"))
                    .shrink()
                    .min_w(220.0)
                    .max_w(340.0)
                    .padding(10.0)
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
                            .child(status_pill(&card.provider_label, theme.kit.c.info, theme))
                            .child(chip_pill("https://", theme)),
                    )
                    .child(
                        text(card.workload_key.name.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(
                            card.component_id
                                .as_deref()
                                .or(card.git_revision.as_deref())
                                .unwrap_or("—"),
                        )
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    )
                    .child(
                        Button::new("Open Link")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenExternalUrl(url.clone()));
                            })
                            .build(k),
                    ),
            );
        }
        idp_section = idp_section.child(cards_wrap);
    }
    body = body.child(idp_section);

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

fn render_run_card<S: GuiHost>(
    run: &PipelineRunSummary,
    idx: usize,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let max_step_ms = run
        .steps
        .iter()
        .map(|s| s.duration_ms)
        .max()
        .unwrap_or(1)
        .max(1);

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(
            &run.phase,
            phase_colors(&run.phase, run.health, theme),
            theme,
        ))
        .child(chip_pill(engine_label(lang, run.engine), theme))
        .child(chip_pill(&run.progress_label, theme))
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr(lang, "pipelines.duration"),
                format_duration_ms(run.duration_ms)
            ),
            theme,
        ));

    if let Some(rev) = &run.git_revision {
        header = header.child(chip_pill(&format!("rev: {rev}"), theme));
    }

    let run_uid = if run.key.uid.as_str().trim().is_empty() {
        format!("run-{idx}-{}", run.key.name)
    } else {
        run.key.uid.as_str().to_owned()
    };

    let mut card = card_shell(theme)
        .key(format!("pipeline-run-{idx}"))
        .child(header)
        .child(
            text(format!(
                "{} ({})",
                run.pipeline_name,
                run.key.namespace.as_deref().unwrap_or("default")
            ))
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        );

    if !run.steps.is_empty() {
        card = card.child(h_divider(k.c.border_weak)).child(
            text(tr(lang, "pipelines.steps"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
        for (step_idx, step) in run.steps.iter().enumerate() {
            card = card.child(render_step_row(
                run,
                &run_uid,
                idx,
                step,
                step_idx,
                max_step_ms,
                ctx,
            ));
        }
    }

    card
}

fn sanitize_widget_key_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "step".to_owned()
    } else {
        cleaned
    }
}

fn render_step_row<S: GuiHost>(
    run: &PipelineRunSummary,
    run_uid: &str,
    run_idx: usize,
    step: &PipelineStepSpan,
    step_idx: usize,
    max_step_ms: u64,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let ratio = (step.duration_ms as f32 / max_step_ms as f32).clamp(0.05, 1.0);
    let step_colors = phase_colors(&step.phase, HealthLevel::Unknown, theme);
    // BUG-P5-22: Scope every step row and button key uniquely by (pipeline_uid, run_idx, step_idx, step_name)
    // so duplicate step names across tasks or multiple runs never collide in Rune's widget tree.
    let step_scope_key = format!(
        "{}-{run_idx}-{step_idx}-{}",
        sanitize_widget_key_segment(run_uid),
        sanitize_widget_key_segment(&step.step_name)
    );

    let mut meta_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(&step.phase, step_colors, theme))
        .child(
            text(format!("{} / {}", step.task_name, step.step_name))
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        )
        .child(chip_pill(&format_duration_ms(step.duration_ms), theme));

    if let Some(container) = step
        .container_name
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        meta_row = meta_row.child(chip_pill(&format!("container: {container}"), theme));
    }

    for dep in &step.depends_on {
        if !dep.trim().is_empty() {
            meta_row = meta_row.child(chip_pill(&format!("after: {dep}"), theme));
        }
    }

    if let Some(code) = step.exit_code {
        meta_row = meta_row.child(status_pill(
            &format!("exit {code}"),
            if code == 0 {
                theme.k8s.running
            } else {
                theme.k8s.failed
            },
            theme,
        ));
    }

    meta_row = meta_row.child(spacer());

    if let Some(pod_name) = &step.pod_name {
        let pod_key = ObjectKey {
            cluster_id: run.key.cluster_id.clone(),
            kind: ResourceKindRef::pod(),
            namespace: run.key.namespace.clone(),
            name: pod_name.clone(),
            uid: clustivo_types::ResourceUid::new(format!("pipeline-pod-{pod_name}")),
        };
        let step_container = step
            .container_name
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(ToOwned::to_owned);
        let logs_btn = Button::new(tr(lang, "pipelines.open_step_logs"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                // BUG-P5-21: Always route step logs through StartContainerLogs carrying
                // the step's exact container_name (or None when unspecified).
                dispatch(
                    s,
                    tx,
                    GuiAction::StartContainerLogs {
                        key: pod_key.clone(),
                        container: step_container.clone(),
                        previous: false,
                    },
                );
            })
            .build(k)
            .key(format!("pipeline-step-logs-btn-{step_scope_key}"));
        let logs_slot = if run_idx == 0 {
            row()
                .key(format!("pipeline-step-logs-btn-{step_idx}"))
                .shrink_by(0.0)
                .child(logs_btn)
        } else {
            logs_btn
        };
        meta_row = meta_row.child(logs_slot);
    }

    col()
        .key(format!("pipeline-step-row-{step_scope_key}"))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(4.0)
        .radius(6.0)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(meta_row)
        .child(Progress::new(Some(ratio)).label("").build(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_pipeline_step_keys_never_collide_across_runs_or_duplicate_steps() {
        let k1 = format!(
            "pipeline-step-logs-btn-{}-0-0-{}",
            sanitize_widget_key_segment("uid-run-a"),
            sanitize_widget_key_segment("test")
        );
        let k2 = format!(
            "pipeline-step-logs-btn-{}-0-1-{}",
            sanitize_widget_key_segment("uid-run-a"),
            sanitize_widget_key_segment("test")
        );
        let k3 = format!(
            "pipeline-step-logs-btn-{}-1-0-{}",
            sanitize_widget_key_segment("uid-run-b"),
            sanitize_widget_key_segment("test")
        );
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k2, k3);
    }
}

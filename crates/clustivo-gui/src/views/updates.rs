//! Dedicated Updates & About view (`ActiveView::Updates`, positioned above Settings):
//! - Hero Status Card with current -> target version comparison & contextual primary actions
//! - 4-step visual Stage Progress stepper (`Checking -> Downloading -> Verifying -> Ready`),
//!   live progress bar, bytes/percent readout, signing warnings, and error diagnostics
//! - Rendered Markdown Release Notes card (`rune_kit::Markdown`) with verification badges
//! - Update Preferences card (auto-check switch, check interval readout, channel, schedule,
//!   skipped version reset, install origin)
//! - About Clustivo card (Cluster Triad brand logo, version, OS/arch, SQLite schema,
//!   zero-telemetry/local-first badge, Copy System Info, GitHub/Releases/Report Issue links)

use clustivo_i18n::{format_age, format_bytes, tr, tr_fmt};
use clustivo_platform::{LATEST_SCHEMA_VERSION, current_build_target};
use clustivo_types::{
    DEFAULT_UPDATE_REPO, InstallOrigin, UpdateChannel, UpdateReleaseInfo, UpdateStage, UpdateState,
};
use rune::{El, Icon, ScrollSpec, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Markdown, ScrollBar, StateColors, Switch};

use crate::components::status::{StatusGlyph, status_pill};
use crate::components::workbench::{persistent_error_banner, workbench_header};
use crate::host::GuiHost;
use crate::sidebar_icons::{ICON_CLUSTIVO_BRAND_DARK, ICON_CLUSTIVO_BRAND_LIGHT, ICON_UPDATES};
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static ICON_ARROW_RIGHT: Icon = Icon {
    name: "clustivo-updates-arrow-right",
    view: 16.0,
    body: r#"<path d="M3 8H13M9.2 4.2L13 8L9.2 11.8" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

const RELEASES_URL: &str = "https://github.com/era-oss/clustivo/releases";
const REPO_URL: &str = "https://github.com/era-oss/clustivo";
const ISSUES_URL: &str = "https://github.com/era-oss/clustivo/issues/new/choose";

/// Renders the dedicated **Updates & About** view.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let us = &gui.config.update_settings;
    let snap = &gui.update_status;
    let current_ver = env!("CARGO_PKG_VERSION");

    let checking_now = matches!(gui.update_state, UpdateState::Checking);
    let active_release = extract_release_info(&gui.update_state);

    let header_trailing = row()
        .shrink()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(chip_pill(&format!("v{current_ver}"), theme))
        .child(chip_pill(us.channel.label(), theme))
        .child(status_pill(
            snap.install_origin.method_label(),
            StatusGlyph::CirclePartial,
            k.c.info,
            theme,
        ))
        .child(
            Button::new(if checking_now {
                tr(lang, "update.checking")
            } else {
                tr(lang, "updates.check_now")
            })
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .disabled(checking_now)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
            })
            .build(k)
            .key("updates-header-check-btn"),
        );

    let header = col()
        .key("updates-page-header")
        .w_full()
        .min_w(0.0)
        .child(workbench_header(
            tr(lang, "updates.title"),
            &format!("v{current_ver} · {}", us.channel.label()),
            Some(&ICON_UPDATES),
            Some(header_trailing),
            theme,
        ));

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(header)
        .child(render_hero_status_card(ctx, active_release));

    if should_show_progress_card(&gui.update_state, snap.signing_warning.as_deref()) {
        content = content.child(render_progress_and_diagnostics_card(ctx));
    }

    let show_trampoline_log = matches!(gui.update_state, UpdateState::Error { .. })
        || gui.last_trampoline_log_tail.as_deref().is_some_and(|t| {
            let lower = t.to_ascii_lowercase();
            lower.contains("rollback") || lower.contains("error") || lower.contains("fail")
        });
    if show_trampoline_log
        && let Some(tail) = gui
            .last_trampoline_log_tail
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let tail_copy = tail.to_owned();
        content = content.child(
            card_shell(theme)
                .key("updates-trampoline-log-card")
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(lang, "updates.trampoline_title"))
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "updates.copy_log"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyText {
                                            label: tr(lang, "updates.trampoline_label").to_owned(),
                                            text: tail_copy.clone(),
                                            sensitive: false,
                                        },
                                    );
                                })
                                .build(k),
                        ),
                )
                .child(
                    col()
                        .w_full()
                        .min_w(0.0)
                        .padding(8.0)
                        .radius(6.0)
                        .fill(k.c.bg_deep)
                        .border(1.0, k.c.border_weak)
                        .child(
                            text(tail)
                                .font(theme.ty_mono_code)
                                .color(k.c.text_muted)
                                .selectable(true)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                ),
        );
    }

    if let Some(info) = active_release {
        content = content.child(render_release_notes_card(ctx, info));
    }

    content = content
        .child(render_preferences_card(ctx))
        .child(render_about_card(ctx));

    col()
        .key("updates-view")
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

fn extract_release_info(state: &UpdateState) -> Option<&UpdateReleaseInfo> {
    match state {
        UpdateState::Available(info) => Some(info.as_ref()),
        UpdateState::ExternallyManaged { release, .. } => release.as_deref(),
        _ => None,
    }
}

fn should_show_progress_card(state: &UpdateState, signing_warning: Option<&str>) -> bool {
    signing_warning.is_some()
        || matches!(
            state,
            UpdateState::Checking
                | UpdateState::Downloading(..)
                | UpdateState::Verifying { .. }
                | UpdateState::StagedReady { .. }
                | UpdateState::Error { .. }
        )
}

fn status_accent_and_badge(
    state: &UpdateState,
    lang: clustivo_types::Language,
    theme: &ClustivoTheme,
) -> (StateColors, StatusGlyph, String, String, Option<String>) {
    let k = &theme.kit;
    let current_ver = env!("CARGO_PKG_VERSION");
    match state {
        UpdateState::Checking => (
            k.c.info,
            StatusGlyph::CirclePartial,
            tr(lang, "update.checking").to_owned(),
            tr(lang, "updates.checking_detail").to_owned(),
            None,
        ),
        UpdateState::Available(info) => (
            k.c.info,
            StatusGlyph::CirclePartial,
            tr_fmt(lang, "update.available", &[("ver", &info.latest_version)]),
            tr_fmt(
                lang,
                "updates.available_detail",
                &[("ver", &info.latest_version)],
            ),
            Some(info.latest_version.clone()),
        ),
        UpdateState::UpToDate {
            current_version, ..
        } => (
            theme.k8s.running,
            StatusGlyph::CircleFilled,
            tr(lang, "update.up_to_date").to_owned(),
            tr_fmt(
                lang,
                "updates.up_to_date_detail",
                &[("ver", current_version)],
            ),
            None,
        ),
        UpdateState::Downloading(p) => (
            k.c.info,
            StatusGlyph::CirclePartial,
            stage_label(p.stage, lang).to_owned(),
            p.detail.clone(),
            None,
        ),
        UpdateState::Verifying { detail } => (
            k.c.info,
            StatusGlyph::CirclePartial,
            tr(lang, "update.stage.verifying").to_owned(),
            detail.clone(),
            None,
        ),
        UpdateState::StagedReady { target_version, .. } => (
            theme.k8s.running,
            StatusGlyph::CircleFilled,
            tr(lang, "update.smoke_probe_passed").to_owned(),
            tr_fmt(lang, "updates.staged_detail", &[("ver", target_version)]),
            Some(target_version.clone()),
        ),
        UpdateState::ExternallyManaged { origin, release } => {
            let manager = origin
                .manager_name()
                .unwrap_or_else(|| tr(lang, "update.package_manager_fallback"));
            let target = release.as_ref().map(|r| r.latest_version.clone());
            let subtitle = match &target {
                Some(ver) => tr_fmt(
                    lang,
                    "updates.external_available_detail",
                    &[("ver", ver), ("manager", manager)],
                ),
                None => tr_fmt(
                    lang,
                    "updates.external_managed_detail",
                    &[("manager", manager)],
                ),
            };
            (
                theme.k8s.pending,
                StatusGlyph::Triangle,
                tr_fmt(lang, "update.external_title", &[("manager", manager)]),
                subtitle,
                target,
            )
        }
        UpdateState::Unavailable { reason } => (
            theme.k8s.pending,
            StatusGlyph::Triangle,
            tr(lang, "update.unavailable").to_owned(),
            reason.clone(),
            None,
        ),
        UpdateState::Error { message } => (
            theme.k8s.failed,
            StatusGlyph::Diamond,
            tr(lang, "update.error_title").to_owned(),
            message.clone(),
            None,
        ),
        UpdateState::Idle => (
            theme.k8s.neutral,
            StatusGlyph::CircleDashed,
            tr(lang, "update.not_checked").to_owned(),
            tr_fmt(lang, "updates.idle_detail", &[("ver", current_ver)]),
            None,
        ),
    }
}

fn stage_label(stage: UpdateStage, lang: clustivo_types::Language) -> &'static str {
    match stage {
        UpdateStage::Checking => tr(lang, "update.stage.checking"),
        UpdateStage::Downloading => tr(lang, "update.stage.downloading"),
        UpdateStage::Verifying => tr(lang, "update.stage.verifying"),
        UpdateStage::Installing => tr(lang, "update.stage.installing"),
        UpdateStage::Finalizing => tr(lang, "update.stage.finalizing"),
        UpdateStage::Completed => tr(lang, "update.stage.completed"),
    }
}

fn fmt_last_checked(ts: Option<i64>, now_ms: i64, lang: clustivo_types::Language) -> String {
    ts.map(|ms| {
        let age = format_age(lang, ms, now_ms.max(ms));
        tr_fmt(lang, "enum.time.ago", &[("age", &age)])
    })
    .unwrap_or_else(|| tr(lang, "settings.never_checked").to_owned())
}

fn fmt_next_check(
    ts: Option<i64>,
    now_ms: i64,
    lang: clustivo_types::Language,
    hrs: u32,
) -> String {
    ts.map(|ms| format_age(lang, now_ms, ms.max(now_ms)))
        .unwrap_or_else(|| format!("{hrs}h"))
}

fn render_hero_status_card<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    active_release: Option<&UpdateReleaseInfo>,
) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let snap = &gui.update_status;
    let current_ver = env!("CARGO_PKG_VERSION");

    let (accent, glyph, badge_text, subtitle, target_ver) =
        status_accent_and_badge(&gui.update_state, lang, theme);

    let mut version_line = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(status_pill(&badge_text, glyph, accent, theme))
        .child(
            text(format!("v{current_ver}"))
                .font(theme.ty_page_title)
                .color(k.c.text_base),
        );

    if let Some(target) = &target_ver {
        version_line = version_line
            .child(
                icon(&ICON_ARROW_RIGHT, 14.0)
                    .color(k.c.text_muted)
                    .a11y_hidden(),
            )
            .child(
                text(format!("v{target}"))
                    .font(theme.ty_page_title)
                    .color(accent.fg),
            );
    }

    let mut actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();

    match &gui.update_state {
        UpdateState::Available(info) => {
            let skip_ver = info.latest_version.clone();
            let release_url = info.release_url.clone();
            actions = actions
                .child(
                    Button::new(tr(lang, "update.download_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DownloadAndStageUpdate);
                        })
                        .build(k)
                        .key("updates-download-btn"),
                )
                .child(
                    Button::new(tr(lang, "update.open_release_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(release_url.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "update.skip_version_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SkipUpdateVersion(skip_ver.clone()));
                        })
                        .build(k),
                );
        }
        UpdateState::Downloading(p) => {
            let cancel_disabled = matches!(
                p.stage,
                UpdateStage::Verifying
                    | UpdateStage::Installing
                    | UpdateStage::Finalizing
                    | UpdateStage::Completed
            );
            actions = actions.child(
                Button::new(tr(lang, "update.cancel_download_btn"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(cancel_disabled)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CancelUpdate);
                    })
                    .build(k)
                    .key("updates-cancel-btn"),
            );
        }
        UpdateState::Verifying { .. } => {
            actions = actions.child(
                Button::new(tr(lang, "update.cancel_download_btn"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(true)
                    .build(k)
                    .key("updates-cancel-verify-btn"),
            );
        }
        UpdateState::StagedReady {
            sha256_verified, ..
        } => {
            if gui.update_restart_confirm_armed {
                actions = actions
                    .child(
                        Button::new(tr(lang, "update.confirm_restart_anyway"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ApplyStagedUpdate);
                            })
                            .build(k)
                            .key("updates-confirm-restart-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "update.cancel_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CancelUpdateRestartConfirm);
                            })
                            .build(k),
                    );
            } else {
                actions = actions.child(
                    Button::new(tr(lang, "update.restart_now_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ApplyStagedUpdate);
                        })
                        .build(k)
                        .key("updates-restart-now-btn"),
                );
            }
            if !sha256_verified.is_empty() {
                let short_hash = &sha256_verified[..sha256_verified.len().min(12)];
                actions = actions.child(chip_pill(&format!("SHA-256: {short_hash}…"), theme));
            }
        }
        UpdateState::Error { .. } => {
            actions = actions.child(
                Button::new(tr(lang, "update.retry_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
                    })
                    .build(k)
                    .key("updates-retry-btn"),
            );
        }
        _ => {
            let release_url = active_release
                .map(|r| r.release_url.clone())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| RELEASES_URL.to_owned());
            actions = actions
                .child(
                    Button::new(tr(lang, "updates.check_now"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(matches!(gui.update_state, UpdateState::Checking))
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "update.open_release_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(release_url.clone()));
                        })
                        .build(k),
                );
        }
    }

    let mut body = col()
        .grow(1.0)
        .min_w(0.0)
        .padding(14.0)
        .gap(10.0)
        .child(version_line)
        .child(
            text(subtitle)
                .font(k.ty.small)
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
                .center_y()
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "update.last_checked_label"),
                        fmt_last_checked(snap.last_checked_epoch_ms, ctx.now_ms, lang)
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "updates.next_check"),
                        fmt_next_check(
                            snap.next_check_epoch_ms,
                            ctx.now_ms,
                            lang,
                            gui.config
                                .update_settings
                                .check_interval_hours
                                .clamp(1, 168),
                        )
                    ),
                    theme,
                ))
                .child(chip_pill(tr(lang, "update.verified_note"), theme)),
        );

    if let UpdateState::ExternallyManaged { origin, release } = &gui.update_state
        && let Some(cmd_text) = origin.guided_upgrade_command()
    {
        let release_url = release
            .as_ref()
            .map(|r| r.release_url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| RELEASES_URL.to_owned());
        body = body.child(
            row()
                .key("updates-external-cmd-row")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .padding(10.0)
                .radius(6.0)
                .fill(k.c.bg_deep)
                .border(1.0, k.c.border_weak)
                .child(
                    text(cmd_text)
                        .font(theme.ty_mono_code)
                        .color(k.c.text_accent)
                        .selectable(true)
                        .wrap()
                        .grow(1.0)
                        .min_w(160.0),
                )
                .child(
                    Button::new(tr(lang, "update.copy_command_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CopyExternalUpgradeCommand);
                        })
                        .build(k)
                        .key("updates-copy-cmd-btn"),
                )
                .child(
                    Button::new(tr(lang, "update.open_release_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(release_url.clone()));
                        })
                        .build(k),
                ),
        );
    }

    body = body.child(actions);

    row()
        .key("updates-hero-card")
        .w_full()
        .min_w(0.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(el().w(4.0).radius(2.0).fill(accent.fg).a11y_hidden())
        .child(body)
}

fn render_progress_and_diagnostics_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let snap = &gui.update_status;

    let (active_step, fraction, detail_line, bytes_line) = match &gui.update_state {
        UpdateState::Checking => (
            0usize,
            0.05_f32,
            tr(lang, "updates.checking_releases").to_owned(),
            None,
        ),
        UpdateState::Downloading(p) => {
            let step = match p.stage {
                UpdateStage::Checking => 0,
                UpdateStage::Downloading => 1,
                UpdateStage::Verifying | UpdateStage::Installing | UpdateStage::Finalizing => 2,
                UpdateStage::Completed => 3,
            };
            let bytes = p.total_bytes.filter(|&t| t > 0).map(|total| {
                format!(
                    "{} / {}",
                    format_bytes(lang, p.downloaded_bytes),
                    format_bytes(lang, total)
                )
            });
            (step, p.overall_fraction(), p.detail.clone(), bytes)
        }
        UpdateState::Verifying { detail } => (2, 0.87, detail.clone(), None),
        UpdateState::StagedReady { target_version, .. } => (
            3,
            1.0,
            tr_fmt(
                lang,
                "updates.staged_ready_line",
                &[("ver", target_version)],
            ),
            None,
        ),
        UpdateState::Error { message } => (0, 0.0, message.clone(), None),
        _ => (0, 0.0, String::new(), None),
    };

    let steps = [
        tr(lang, "update.stage.checking"),
        tr(lang, "update.stage.downloading"),
        tr(lang, "update.stage.verifying"),
        tr(lang, "col.ready"),
    ];
    let is_error = matches!(gui.update_state, UpdateState::Error { .. });

    let mut stepper = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for (idx, label) in steps.iter().enumerate() {
        let done = !is_error && idx < active_step;
        let current = !is_error && idx == active_step;
        let color = if is_error && idx == 0 {
            theme.k8s.failed
        } else if done {
            theme.k8s.running
        } else if current {
            k.c.info
        } else {
            theme.k8s.neutral
        };
        let glyph = if is_error && idx == 0 {
            StatusGlyph::Diamond
        } else if done {
            StatusGlyph::CircleFilled
        } else if current {
            StatusGlyph::CirclePartial
        } else {
            StatusGlyph::CircleDashed
        };
        stepper = stepper.child(status_pill(label, glyph, color, theme));
        if idx + 1 < steps.len() {
            stepper = stepper.child(
                icon(&ICON_ARROW_RIGHT, 12.0)
                    .color(k.c.text_faint)
                    .a11y_hidden(),
            );
        }
    }

    let pct = (fraction.clamp(0.0, 1.0) * 100.0).round() as u32;
    let bar_fill_color = if is_error {
        theme.k8s.failed.fg
    } else if active_step >= 3 {
        theme.k8s.running.fg
    } else {
        k.c.text_accent
    };
    let bar = row()
        .w_full()
        .h(8.0)
        .radius(4.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak)
        .child(
            el().grow(fraction.max(0.01))
                .h_full()
                .radius(4.0)
                .fill(if fraction > 0.0 {
                    bar_fill_color
                } else {
                    rune::Color::TRANSPARENT
                })
                .a11y_hidden(),
        )
        .child(el().grow((1.0 - fraction).max(0.0)).h_full().a11y_hidden());

    let mut card = card_shell(theme)
        .key("updates-progress-card")
        .gap(10.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "updates.pipeline_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("{pct}%"), theme)),
        )
        .child(stepper);

    if !is_error {
        card = card.child(bar);
    }

    let mut detail_row = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(detail_line)
                .font(k.ty.small)
                .color(if is_error {
                    theme.k8s.failed.fg
                } else {
                    k.c.text_muted
                })
                .wrap()
                .grow(1.0)
                .min_w(160.0),
        );
    if let Some(b) = bytes_line {
        detail_row = detail_row.child(chip_pill(&b, theme));
    }
    card = card.child(detail_row);

    if is_error {
        card = card.child(persistent_error_banner(
            "updates-error-banner",
            tr(lang, "update.error_title"),
            tr(lang, "updates.trampoline_hint"),
            Some(tr(lang, "update.retry_btn")),
            tr(lang, "action.close"),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
            }),
            move |s: &mut S, _tx: &mut Tx| {
                s.gui_mut().update_state = UpdateState::Idle;
                s.gui_mut().bump_revision();
            },
        ));
    }

    if let Some(warn) = &snap.signing_warning {
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .radius(6.0)
                .fill(theme.k8s.pending.bg)
                .border(1.0, theme.k8s.pending.border)
                .child(
                    text(format!(
                        "{}: {warn}",
                        tr(lang, "update.signing_warning_title")
                    ))
                    .font(k.ty.small)
                    .color(theme.k8s.pending.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                ),
        );
    }

    card
}

fn render_release_notes_card<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    info: &UpdateReleaseInfo,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let release_url = if info.release_url.is_empty() {
        RELEASES_URL.to_owned()
    } else {
        info.release_url.clone()
    };

    let mut hdr = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr_fmt(
                lang,
                "updates.notes_title",
                &[("ver", &info.latest_version)],
            ))
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .grow(1.0)
            .min_w(140.0),
        )
        .child(chip_pill(info.channel.label(), theme));

    if info.sha256_url.is_some() {
        hdr = hdr.child(status_pill(
            "SHA-256",
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ));
    }
    if info.minisig_url.is_some() {
        hdr = hdr.child(status_pill(
            "Minisign",
            StatusGlyph::CircleFilled,
            theme.k8s.running,
            theme,
        ));
    }
    hdr = hdr.child(
        Button::new(tr(lang, "update.open_release_btn"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::OpenExternalUrl(release_url.clone()));
            })
            .build(k),
    );

    let mut card = card_shell(theme)
        .key("updates-release-notes-card")
        .gap(8.0)
        .child(hdr);

    if let Some(asset_name) = &info.asset_name {
        let size_str = info
            .asset_size
            .map(|b| format_bytes(lang, b))
            .unwrap_or_else(|| "—".to_owned());
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(
                    &format!("{}: {asset_name}", tr(lang, "update.asset_label")),
                    theme,
                ))
                .child(chip_pill(&size_str, theme)),
        );
    }

    card = card.child(h_divider(k.c.border_muted));

    if let Some(notes) = info
        .notes_excerpt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        card = card.child(Markdown::new(notes).build(k));
    } else {
        card = card.child(
            text(tr(lang, "updates.no_notes_detail"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    card
}

fn render_preferences_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let us = &gui.config.update_settings;
    let snap = &gui.update_status;
    let interval_hrs = us.check_interval_hours.clamp(1, 168);

    card_shell(theme)
        .key("updates-prefs-card")
        .gap(10.0)
        .child(
            text(tr(lang, "updates.prefs_title"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "update.auto_check"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Switch::new(us.auto_check)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleAutoCheckUpdates);
                        })
                        .build(k)
                        .label(tr(lang, "update.auto_check")),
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
                    text(format!("{}:", tr(lang, "update.channel_label")))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(
                    Button::new(tr(lang, "update.channel.stable"))
                        .variant(if us.channel == UpdateChannel::Stable {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetUpdateChannel(UpdateChannel::Stable));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "update.channel.beta"))
                        .variant(if us.channel == UpdateChannel::Beta {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetUpdateChannel(UpdateChannel::Beta));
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
                    text(tr(lang, "updates.check_interval"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(interval_preset_btn(ctx, 1, "1h", interval_hrs))
                .child(interval_preset_btn(ctx, 6, "6h", interval_hrs))
                .child(interval_preset_btn(ctx, 12, "12h", interval_hrs))
                .child(interval_preset_btn(ctx, 24, "24h", interval_hrs))
                .child(interval_preset_btn(ctx, 168, "7d", interval_hrs)),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "update.last_checked_label"),
                        fmt_last_checked(snap.last_checked_epoch_ms, ctx.now_ms, lang)
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "updates.next_check"),
                        fmt_next_check(snap.next_check_epoch_ms, ctx.now_ms, lang, interval_hrs)
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "updates.skipped_chip",
                        &[(
                            "ver",
                            us.skipped_version
                                .as_deref()
                                .unwrap_or(tr(lang, "settings.empty_list")),
                        )],
                    ),
                    theme,
                ))
                .child(
                    Button::new(tr(lang, "update.clear_skipped_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(us.skipped_version.is_none())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SkipUpdateVersion(String::new()));
                        })
                        .build(k),
                ),
        )
        .child(
            text(tr_fmt(
                lang,
                "updates.origin_line",
                &[
                    ("origin", snap.install_origin.method_label()),
                    ("mode", origin_mode_label(&snap.install_origin, lang)),
                ],
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        )
}

fn interval_preset_btn<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    hours: u32,
    label: &str,
    active_hours: u32,
) -> El {
    let k = &ctx.theme.kit;
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(if active_hours == hours {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetUpdateCheckIntervalHours(hours));
        })
        .build(k)
        .key(format!("updates-interval-{hours}h-btn"))
}

fn origin_mode_label(origin: &InstallOrigin, lang: clustivo_types::Language) -> &'static str {
    if origin.is_self_updatable() {
        tr(lang, "updates.self_update_enabled")
    } else {
        tr(lang, "updates.managed_externally")
    }
}

fn render_about_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let brand_icon = if theme.dark {
        &ICON_CLUSTIVO_BRAND_DARK
    } else {
        &ICON_CLUSTIVO_BRAND_LIGHT
    };

    let meta_grid = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(meta_tile(
            tr(lang, "updates.meta_version"),
            &format!("v{}", env!("CARGO_PKG_VERSION")),
            theme,
        ))
        .child(meta_tile(
            tr(lang, "updates.meta_os_arch"),
            &current_build_target(),
            theme,
        ))
        .child(meta_tile(
            tr(lang, "update.install_origin_label"),
            gui.update_status.install_origin.method_label(),
            theme,
        ))
        .child(meta_tile(
            tr(lang, "updates.meta_sqlite"),
            &format!("v{LATEST_SCHEMA_VERSION}"),
            theme,
        ))
        .child(meta_tile(
            tr(lang, "updates.meta_db_wal"),
            &gui.db_storage_stats
                .as_ref()
                .map(|st| {
                    tr_fmt(
                        lang,
                        "updates.meta_db_wal_fmt",
                        &[
                            ("db", &format_bytes(lang, st.db_bytes)),
                            ("wal", &format_bytes(lang, st.wal_bytes)),
                            ("errors", &st.app_error_log_rows.to_string()),
                        ],
                    )
                })
                .unwrap_or_else(|| "—".to_owned()),
            theme,
        ))
        .child(meta_tile(
            tr(lang, "updates.meta_theme_locale"),
            &format!("{:?} · {:?}", gui.config.theme, lang),
            theme,
        ))
        .child(meta_tile(
            tr(lang, "updates.meta_license"),
            "GPL-3.0-only",
            theme,
        ));

    card_shell(theme)
        .key("updates-about-card")
        .gap(12.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(icon(brand_icon, 40.0).a11y_hidden())
                .child(
                    col()
                        .grow(1.0)
                        .min_w(160.0)
                        .gap(2.0)
                        .child(
                            row()
                                .w_full()
                                .min_w(0.0)
                                .gap(8.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(
                                    text(tr(lang, "updates.about_section"))
                                        .font(theme.ty_section)
                                        .color(k.c.text_base),
                                )
                                .child(chip_pill(&format!("v{}", env!("CARGO_PKG_VERSION")), theme))
                                .child(status_pill(
                                    tr(lang, "updates.zero_telemetry"),
                                    StatusGlyph::CircleFilled,
                                    theme.k8s.running,
                                    theme,
                                )),
                        )
                        .child(
                            text(tr(lang, "updates.about_tagline"))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                ),
        )
        .child(h_divider(k.c.border_muted))
        .child(meta_grid)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "updates.copy_system_info"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            let sys_info_md = format_system_info_markdown(s.gui());
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: tr(lang, "updates.sys_info_label").to_owned(),
                                    text: sys_info_md,
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k)
                        .key("updates-copy-sysinfo-btn"),
                )
                .child(
                    Button::new("GitHub")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(REPO_URL.to_owned()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "updates.releases_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(RELEASES_URL.to_owned()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "updates.report_issue_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(ISSUES_URL.to_owned()));
                        })
                        .build(k),
                ),
        )
}

fn meta_tile(label: &str, value: &str, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    col()
        .min_w(160.0)
        .grow(1.0)
        .padding(8.0)
        .gap(2.0)
        .radius(6.0)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak)
        .child(text(label).font(theme.ty_overline).color(k.c.text_muted))
        .child(
            text(value)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

fn format_system_info_markdown(gui: &crate::state::GuiState) -> String {
    let raw = format!(
        "### Clustivo System Info\n\
         - **Version:** `v{}`\n\
         - **Repository:** `{DEFAULT_UPDATE_REPO}`\n\
         - **Target:** `{}`\n\
         - **Install Origin:** `{}`\n\
         - **Update Channel:** `{}`\n\
         - **Auto-Check:** `{}` (every `{}h`)\n\
         - **SQLite Schema:** `v{LATEST_SCHEMA_VERSION}`\n\
         - **Theme / Locale:** `{:?}` / `{:?}`\n\
         - **License:** `GPL-3.0-only`\n\
         - **Telemetry:** Disabled (local-first)",
        env!("CARGO_PKG_VERSION"),
        current_build_target(),
        gui.update_status.install_origin.method_label(),
        gui.config.update_settings.channel.label(),
        gui.config.update_settings.auto_check,
        gui.config
            .update_settings
            .check_interval_hours
            .clamp(1, 168),
        gui.config.theme,
        gui.config.language,
    );
    let (redacted, _) = clustivo_core::redact_diagnostic_text(&raw, true);
    redacted
}

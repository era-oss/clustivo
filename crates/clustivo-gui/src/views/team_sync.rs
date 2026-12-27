//! Encrypted Team/Org Sync & Shared Spaces (`F-23.1`, `:sync`).
//!
//! Configures Local/Git/WebDAV/S3 encrypted sync spaces with E2E encrypted badge,
//! `allow_import_plugins` opt-in warning (`SEC-06`), spaces list, and Preview Diff / Pull / Push
//! / Conflict Resolution controls.

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{
    Language, RedactedSecret, SyncConflictResolution, TeamSyncBackendKind, TeamSyncConfig,
    TeamSyncSpaceSummary,
};
use rune::{El, Icon, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, Switch, TextInput};

use crate::components::status::{StatusGlyph, status_pill};
use crate::components::workbench::{empty_state_with_action, workbench_header};
use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, h_divider};

static ICON_TEAM_SYNC: Icon = Icon {
    name: "clustivo-team-sync",
    view: 16.0,
    body: r#"<path d="M13 6.5A5.2 5.2 0 0 0 4.2 4.2L3 5.4M3 5.4V2.8M3 5.4H5.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M3 9.5A5.2 5.2 0 0 0 11.8 11.8L13 10.6M13 10.6V13.2M13 10.6H10.4" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

fn backend_kind_label(backend: &TeamSyncBackendKind, lang: Language) -> &'static str {
    match backend {
        TeamSyncBackendKind::LocalDirectory { .. } => tr(lang, "sync.backend_local_dir"),
        TeamSyncBackendKind::GitRepo { .. } => tr(lang, "sync.backend_git_repo"),
        TeamSyncBackendKind::WebDav { .. } => tr(lang, "sync.backend_webdav"),
        TeamSyncBackendKind::S3Compatible { .. } => tr(lang, "sync.backend_s3"),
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
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ListTeamSyncSpaces);
        })
        .build(k)
        .key("team-sync-refresh-btn");

    let root = col()
        .key("view-team-sync")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(workbench_header(
            tr(lang, "sync.title"),
            tr(lang, "sync.nav"),
            Some(&ICON_TEAM_SYNC),
            Some(refresh_btn),
            theme,
        ));

    let sync_cfg = &gui.config.team_sync;
    let active_space = {
        let edit_val = gui.widgets.team_sync_space_edit.text.trim();
        if !edit_val.is_empty() {
            edit_val.to_owned()
        } else if !sync_cfg.space_id.is_empty() {
            sync_cfg.space_id.clone()
        } else {
            "team-default".to_owned()
        }
    };
    let allow_plugins = sync_cfg.allow_import_plugins;
    let passphrase_opt = {
        let p = gui.widgets.team_sync_passphrase_edit.text.trim();
        (!p.is_empty()).then(|| RedactedSecret::new(p.to_owned()))
    };
    let backend_secret_opt = {
        let s = gui.widgets.team_sync_backend_secret_edit.text.trim();
        (!s.is_empty()).then(|| RedactedSecret::new(s.to_owned()))
    };
    let location_val = gui.widgets.team_sync_location_edit.text.trim().to_owned();
    let extra_val = gui.widgets.team_sync_extra_edit.text.trim().to_owned();

    let resolved_backend = match &sync_cfg.backend {
        TeamSyncBackendKind::LocalDirectory { path } => TeamSyncBackendKind::LocalDirectory {
            path: if location_val.is_empty() {
                path.clone()
            } else {
                location_val.clone()
            },
        },
        TeamSyncBackendKind::GitRepo {
            repo_path,
            remote_name,
            branch,
            subdir,
        } => TeamSyncBackendKind::GitRepo {
            repo_path: if location_val.is_empty() {
                repo_path.clone()
            } else {
                location_val.clone()
            },
            remote_name: remote_name.clone(),
            branch: if extra_val.is_empty() {
                branch.clone()
            } else {
                extra_val.clone()
            },
            subdir: subdir.clone(),
        },
        TeamSyncBackendKind::WebDav {
            endpoint_url,
            username,
            keychain_secret_ref,
            allow_insecure_http,
        } => TeamSyncBackendKind::WebDav {
            endpoint_url: if location_val.is_empty() {
                endpoint_url.clone()
            } else {
                location_val.clone()
            },
            username: if extra_val.is_empty() {
                username.clone()
            } else {
                Some(extra_val.clone())
            },
            keychain_secret_ref: keychain_secret_ref.clone(),
            allow_insecure_http: *allow_insecure_http,
        },
        TeamSyncBackendKind::S3Compatible {
            endpoint_url,
            bucket,
            region,
            object_prefix,
            keychain_access_key_ref,
            keychain_secret_key_ref,
            allow_insecure_http,
        } => TeamSyncBackendKind::S3Compatible {
            endpoint_url: if location_val.is_empty() {
                endpoint_url.clone()
            } else {
                location_val.clone()
            },
            bucket: if extra_val.is_empty() {
                bucket.clone()
            } else {
                extra_val.clone()
            },
            region: region.clone(),
            object_prefix: object_prefix.clone(),
            keychain_access_key_ref: keychain_access_key_ref.clone(),
            keychain_secret_key_ref: keychain_secret_key_ref.clone(),
            allow_insecure_http: *allow_insecure_http,
        },
    };

    let cfg_to_save = TeamSyncConfig {
        enabled: true,
        space_id: active_space.clone(),
        backend: resolved_backend,
        ..sync_cfg.clone()
    };
    let is_local = matches!(sync_cfg.backend, TeamSyncBackendKind::LocalDirectory { .. });
    let is_git = matches!(sync_cfg.backend, TeamSyncBackendKind::GitRepo { .. });
    let is_webdav = matches!(sync_cfg.backend, TeamSyncBackendKind::WebDav { .. });
    let is_s3 = matches!(sync_cfg.backend, TeamSyncBackendKind::S3Compatible { .. });
    let cfg_toggle_plugins = TeamSyncConfig {
        allow_import_plugins: !allow_plugins,
        ..sync_cfg.clone()
    };
    let space_for_preview = active_space.clone();
    let space_for_pull = active_space.clone();
    let space_for_push = active_space.clone();

    // Backend configuration & E2E encrypted status card
    let config_card = card_shell(theme)
        .key("team-sync-config-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    tr(lang, "sync.encrypted_badge"),
                    StatusGlyph::CircleFilled,
                    theme.k8s.running,
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "sync.backend"),
                        backend_kind_label(&sync_cfg.backend, lang)
                    ),
                    theme,
                ))
                .child(
                    Button::new(tr(lang, "sync.btn_local"))
                        .variant(if is_local {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            s.gui_mut().config.team_sync.backend =
                                TeamSyncBackendKind::LocalDirectory {
                                    path: s.gui().widgets.team_sync_location_edit.text.clone(),
                                };
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key("team-sync-backend-local"),
                )
                .child(
                    Button::new(tr(lang, "sync.btn_git"))
                        .variant(if is_git {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            s.gui_mut().config.team_sync.backend = TeamSyncBackendKind::GitRepo {
                                repo_path: s.gui().widgets.team_sync_location_edit.text.clone(),
                                remote_name: "origin".to_owned(),
                                branch: "main".to_owned(),
                                subdir: String::new(),
                            };
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key("team-sync-backend-git"),
                )
                .child(
                    Button::new("WebDAV")
                        .variant(if is_webdav {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            s.gui_mut().config.team_sync.backend = TeamSyncBackendKind::WebDav {
                                endpoint_url: s.gui().widgets.team_sync_location_edit.text.clone(),
                                username: None,
                                keychain_secret_ref: None,
                                allow_insecure_http: false,
                            };
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key("team-sync-backend-webdav"),
                )
                .child(
                    Button::new("S3")
                        .variant(if is_s3 {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, _tx: &mut Tx| {
                            s.gui_mut().config.team_sync.backend =
                                TeamSyncBackendKind::S3Compatible {
                                    endpoint_url: s
                                        .gui()
                                        .widgets
                                        .team_sync_location_edit
                                        .text
                                        .clone(),
                                    bucket: s.gui().widgets.team_sync_extra_edit.text.clone(),
                                    region: "us-east-1".to_owned(),
                                    object_prefix: String::new(),
                                    keychain_access_key_ref: None,
                                    keychain_secret_key_ref: None,
                                    allow_insecure_http: false,
                                };
                            s.gui_mut().bump_revision();
                        })
                        .build(k)
                        .key("team-sync-backend-s3"),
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
                    TextInput::new(&gui.widgets.team_sync_location_edit)
                        .placeholder("/path/to/sync or https://sync.example.com")
                        .label(tr(lang, "sync.backend_location"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.team_sync_location_edit)
                        .build(k)
                        .key("team-sync-location-input")
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.team_sync_extra_edit)
                        .placeholder(tr(lang, "sync.extra_placeholder"))
                        .label(tr(lang, "sync.backend_extra"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.team_sync_extra_edit)
                        .build(k)
                        .key("team-sync-extra-input")
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    TextInput::new(&gui.widgets.team_sync_backend_secret_edit)
                        .placeholder("••••••••••••")
                        .label(tr(lang, "sync.backend_secret"))
                        .secure()
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.team_sync_backend_secret_edit)
                        .build(k)
                        .key("team-sync-backend-secret-input")
                        .grow(1.0)
                        .min_w(160.0),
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
                    TextInput::new(&gui.widgets.team_sync_space_edit)
                        .placeholder("team-default")
                        .label(tr(lang, "sync.space_id"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.team_sync_space_edit)
                        .build(k)
                        .key("team-sync-space-input")
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.team_sync_passphrase_edit)
                        .placeholder("••••••••••••")
                        .label(tr(lang, "sync.passphrase"))
                        .secure()
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.team_sync_passphrase_edit)
                        .build(k)
                        .key("team-sync-passphrase-input")
                        .grow(1.0)
                        .min_w(180.0),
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
                    Button::new(tr(lang, "sync.save_config_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ConfigureTeamSync {
                                    config: cfg_to_save.clone(),
                                    passphrase: passphrase_opt.clone(),
                                    backend_secret: backend_secret_opt.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key("team-sync-save-btn"),
                )
                .child(
                    Button::new(tr(lang, "sync.preview"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PreviewTeamSyncDiff(space_for_preview.clone()),
                            );
                        })
                        .build(k)
                        .key("team-sync-preview-btn"),
                )
                .child(
                    Button::new(tr(lang, "sync.pull"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PullTeamSyncSpace {
                                    space_id: space_for_pull.clone(),
                                    allow_import_plugins: allow_plugins,
                                },
                            );
                        })
                        .build(k)
                        .key("team-sync-pull-btn"),
                )
                .child(
                    Button::new(tr(lang, "sync.push"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PushTeamSyncSpace {
                                    space_id: space_for_push.clone(),
                                    force: false,
                                },
                            );
                        })
                        .build(k)
                        .key("team-sync-push-btn"),
                ),
        )
        .child(h_divider(k.c.border_weak))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "sync.allow_plugins_warn"))
                        .font(k.ty.small)
                        .color(theme.k8s.pending.fg)
                        .wrap()
                        .grow(1.0)
                        .min_w(200.0),
                )
                .child(
                    Switch::new(allow_plugins)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ConfigureTeamSync {
                                    config: cfg_toggle_plugins.clone(),
                                    passphrase: None,
                                    backend_secret: None,
                                },
                            );
                        })
                        .build(k)
                        .label(tr(lang, "sync.allow_plugins_label")),
                ),
        );

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(config_card);

    // Latest status / conflict resolution banner
    if let Some(status) = &gui.team_sync_status {
        let mut status_card = card_shell(theme)
            .key("team-sync-status-card")
            .border(
                1.0,
                if status.conflict_detected {
                    theme.k8s.pending.border
                } else {
                    k.c.border_weak
                },
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        if status.conflict_detected {
                            tr(lang, "sync.conflict_title")
                        } else {
                            &status.action
                        },
                        if status.conflict_detected {
                            StatusGlyph::Triangle
                        } else {
                            StatusGlyph::CircleFilled
                        },
                        if status.conflict_detected {
                            theme.k8s.pending
                        } else {
                            theme.k8s.running
                        },
                        theme,
                    ))
                    .child(chip_pill(
                        &tr_fmt(
                            lang,
                            "sync.rev_badge",
                            &[
                                ("space", &status.space_id),
                                ("rev", &status.revision.to_string()),
                            ],
                        ),
                        theme,
                    )),
            );
        if let Some(msg) = &status.message {
            status_card = status_card.child(
                text(msg.clone())
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        if status.conflict_detected {
            let sid_remote = status.space_id.clone();
            let sid_local = status.space_id.clone();
            let sid_merge = status.space_id.clone();
            status_card = status_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .child(
                        Button::new(tr(lang, "sync.accept_remote"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ResolveTeamSyncConflict {
                                        space_id: sid_remote.clone(),
                                        resolution: SyncConflictResolution::AcceptRemote,
                                    },
                                );
                            })
                            .build(k)
                            .key("team-sync-accept-remote-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "sync.keep_local"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ResolveTeamSyncConflict {
                                        space_id: sid_local.clone(),
                                        resolution: SyncConflictResolution::KeepLocalForcePush,
                                    },
                                );
                            })
                            .build(k)
                            .key("team-sync-keep-local-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "sync.merge"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ResolveTeamSyncConflict {
                                        space_id: sid_merge.clone(),
                                        resolution: SyncConflictResolution::MergeNonConflicting,
                                    },
                                );
                            })
                            .build(k)
                            .key("team-sync-merge-btn"),
                    ),
            );
        }
        body = body.child(status_card);
    }

    // Discovered spaces list
    if gui.team_sync_spaces.is_empty() {
        body = body.child(empty_state_with_action(
            Some(&ICON_TEAM_SYNC),
            tr(lang, "sync.title"),
            tr(lang, "sync.empty_detail"),
            Some(tr(lang, "shell.refresh")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ListTeamSyncSpaces);
            }),
        ));
    } else {
        let mut list_col = col()
            .key("team-sync-spaces-list")
            .w_full()
            .min_w(0.0)
            .gap(8.0);
        for (idx, space) in gui.team_sync_spaces.iter().enumerate() {
            list_col = list_col.child(render_space_card(space, idx, allow_plugins, ctx));
        }
        body = body.child(list_col);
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
            .child(body)
            .scroll_bar(k),
    )
}

fn render_space_card<S: GuiHost>(
    space: &TeamSyncSpaceSummary,
    idx: usize,
    allow_plugins: bool,
    ctx: &ViewRenderCtx<'_, S>,
) -> El {
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let sid_preview = space.space_id.clone();
    let sid_pull = space.space_id.clone();

    let mut card = card_shell(theme)
        .key(format!("team-sync-space-{idx}"))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(
                    if space.has_conflict {
                        tr(lang, "sync.conflict_title")
                    } else {
                        tr(lang, "drift.in_sync")
                    },
                    if space.has_conflict {
                        StatusGlyph::Triangle
                    } else {
                        StatusGlyph::CircleFilled
                    },
                    if space.has_conflict {
                        theme.k8s.pending
                    } else {
                        theme.k8s.running
                    },
                    theme,
                ))
                .child(
                    text(format!("{} ({})", space.space_name, space.space_id))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &tr_fmt(
                        lang,
                        "sync.rev_compare",
                        &[
                            ("local", &space.local_revision.to_string()),
                            ("remote", &space.remote_revision.to_string()),
                        ],
                    ),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "sync.preview"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PreviewTeamSyncDiff(sid_preview.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "sync.pull"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::PullTeamSyncSpace {
                                    space_id: sid_pull.clone(),
                                    allow_import_plugins: allow_plugins,
                                },
                            );
                        })
                        .build(k),
                ),
        );

    if !space.diff_summary.is_empty() {
        card = card.child(h_divider(k.c.border_weak)).child(
            text(space.diff_summary.join(" • "))
                .font(theme.ty_mono_num)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    card
}

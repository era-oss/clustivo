//! Tabbed Settings Workbench (`F-01.9`, `F-01.10`, `F-02.4`, `F-07.4`, `F-10.4`, `F-14.2`,
//! `F-15.1`, `F-15.3`, `F-15.4`, `F-16.4`, `F-17.6`).

use std::sync::{Mutex, OnceLock};

use clustivo_i18n::{format_age, tr, tr_fmt};
use clustivo_types::{
    AiProviderKind, CloudProviderKind, ClusterWorkspaceDef, DiagnosticExportFormat, Language,
    NetworkProfile, NetworkTransport, RedactedSecret, SidebarPersona, SshConfigHostSource,
    ThemeKind, UpdateChannel, UpdateStage, UpdateState, WasmExtensionInstallSpec,
    WasmHostDispatchRequest,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, Switch, TextInput};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, SettingsSubTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, h_divider, kv_row, status_pill, view_header,
};

fn alias_scope_cluster_store() -> &'static Mutex<bool> {
    static STORE: OnceLock<Mutex<bool>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(false))
}

fn is_alias_scope_cluster() -> bool {
    alias_scope_cluster_store()
        .lock()
        .map(|g| *g)
        .unwrap_or(false)
}

fn set_alias_scope_cluster(per_cluster: bool) {
    if let Ok(mut guard) = alias_scope_cluster_store().lock() {
        *guard = per_cluster;
    }
}

/// Allocates the next unused local SOCKS5 port (`>= 1080`) across existing SSH bastion
/// [`NetworkProfile`] entries so simultaneous SSH bastions never collide on port `1080` (`BUG-P1-03`).
fn allocate_unique_ssh_socks_port(profiles: &[NetworkProfile]) -> u16 {
    let mut port: u16 = 1080;
    loop {
        let used = profiles.iter().any(|p| {
            matches!(
                p.transport,
                NetworkTransport::SshBastion {
                    dynamic_socks_port,
                    ..
                } if dynamic_socks_port == port
            )
        });
        if !used || port == u16::MAX {
            return port;
        }
        port = port.saturating_add(1);
    }
}

/// Resolves whether an SSH bastion profile should pass `-F <path>` (`BUG-P1-03`).
///
/// Hosts discovered from `~/.ssh/config` or `Include`d files under it MUST omit `-F` so OpenSSH
/// reads `~/.ssh/config` with all global `Host *` and `ProxyJump` target aliases intact.
fn resolve_ssh_config_override(source: SshConfigHostSource, source_path: &str) -> Option<String> {
    match source {
        SshConfigHostSource::UserSshConfig | SshConfigHostSource::IncludedConfig => None,
        SshConfigHostSource::VsCodeRemoteSsh | SshConfigHostSource::Coder => {
            let trimmed = source_path.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
    }
}

fn cloud_provider_label(provider: CloudProviderKind, lang: Language) -> &'static str {
    match provider {
        CloudProviderKind::AwsEks => tr(lang, "enum.cloud.aws_eks"),
        CloudProviderKind::AzureAks => tr(lang, "enum.cloud.azure_aks"),
        CloudProviderKind::GcpGke => tr(lang, "enum.cloud.gcp_gke"),
    }
}

fn ssh_source_label(source: SshConfigHostSource, lang: Language) -> &'static str {
    match source {
        SshConfigHostSource::UserSshConfig => tr(lang, "enum.ssh.user_config"),
        SshConfigHostSource::IncludedConfig => tr(lang, "enum.ssh.included_config"),
        SshConfigHostSource::VsCodeRemoteSsh => tr(lang, "enum.ssh.vscode_remote"),
        SshConfigHostSource::Coder => tr(lang, "enum.ssh.coder"),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let save_btn = Button::new(tr(lang, "settings.save"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SaveSettings);
        })
        .build(k)
        .key("settings-save-btn");

    let mut tab_bar = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
    for tab in SettingsSubTab::ALL {
        let active = gui.settings_sub_tab == tab;
        tab_bar = tab_bar.child(
            Button::new(tab.label_for(lang))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetSettingsSubTab(tab));
                })
                .build(k),
        );
    }

    let body_tab = match gui.settings_sub_tab {
        SettingsSubTab::General => render_general(ctx),
        SettingsSubTab::Safety => render_safety(ctx),
        SettingsSubTab::Network => render_network(ctx),
        SettingsSubTab::Cloud => render_cloud(ctx),
        SettingsSubTab::Keymaps => render_keymaps(ctx),
        SettingsSubTab::Ecosystem => render_ecosystem(ctx),
        SettingsSubTab::Updates => render_updates(ctx),
    };

    col()
        .key("settings-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(16.0)
                .gap(12.0)
                .child(view_header(
                    tr(lang, "nav.settings"),
                    "Appearance, SafetyGuard, Network/SSH, Cloud Wizards, Keymaps, Plugins/MCP & Updates",
                    Some(save_btn),
                    theme,
                ))
                .child(tab_bar)
                .child(h_divider(k.c.border_weak))
                .child(body_tab),
        )
        .scroll_bar(k)
}

fn render_general<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut theme_buttons = row().w_full().min_w(0.0).gap(8.0).flex_wrap().shrink();
    for tk in ThemeKind::ALL {
        let label = match tk {
            ThemeKind::Adaptive => tr(lang, "theme.adaptive"),
            ThemeKind::StudioLight => tr(lang, "theme.studio_light"),
            ThemeKind::HighContrast => tr(lang, "theme.high_contrast"),
            ThemeKind::K9sDense => tr(lang, "theme.k9s_dense"),
        };
        theme_buttons = theme_buttons.child(
            Button::new(label)
                .variant(if gui.config.theme == tk {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTheme(tk));
                })
                .build(k)
                .key(format!("settings-theme-{tk:?}")),
        );
    }

    let mut lang_buttons = row().w_full().min_w(0.0).gap(8.0).flex_wrap().shrink();
    for l in Language::ALL {
        lang_buttons = lang_buttons.child(
            Button::new(l.native_name())
                .variant(if gui.config.language == l {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLanguage(l));
                })
                .build(k)
                .key(format!("settings-lang-{}", l.code())),
        );
    }

    let scale_pct = (gui.config.clamped_font_scale() * 100.0).round() as u32;
    let font_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(format!("{}: {scale_pct}%", tr(lang, "settings.font_scale")))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(spacer())
        .child(scale_btn("90%", 0.9, ctx))
        .child(scale_btn("100%", 1.0, ctx))
        .child(scale_btn("115%", 1.15, ctx))
        .child(scale_btn("130%", 1.3, ctx));

    let persona_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "settings.persona"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "settings.persona.operator"))
                .variant(if gui.config.persona == SidebarPersona::Operator {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSidebarPersona(SidebarPersona::Operator),
                    );
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "settings.persona.developer"))
                .variant(if gui.config.persona == SidebarPersona::Developer {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetSidebarPersona(SidebarPersona::Developer),
                    );
                })
                .build(k),
        );

    let appearance_card = card_shell(theme)
        .gap(10.0)
        .child(
            text(tr(lang, "settings.section.appearance"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        )
        .child(
            text(tr(lang, "settings.theme"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(theme_buttons)
        .child(
            text(tr(lang, "settings.language"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(lang_buttons)
        .child(font_row)
        .child(
            text(tr(lang, "settings.section.behavior"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        )
        .child(persona_row)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    text(tr(lang, "settings.reduced_motion"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    Switch::new(gui.config.reduced_motion)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleReducedMotion);
                        })
                        .build(k)
                        .label(tr(lang, "settings.reduced_motion")),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    text(tr(lang, "settings.tray_enabled"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    Switch::new(gui.config.tray_enabled)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleTrayEnabled);
                        })
                        .build(k)
                        .label(tr(lang, "settings.tray_enabled")),
                ),
        );

    let diagnostics_card = card_shell(theme)
        .key("settings-diagnostics-card")
        .gap(10.0)
        .child(
            text(tr(lang, "settings.diagnostics_card"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(tr(lang, "settings.diagnostics_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(kv_row("clustivo.log", &gui.app_error_log_file_path, theme))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "nav.error_logs"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetActiveView(ActiveView::ErrorLogs));
                        })
                        .build(k)
                        .key("settings-open-error-logs-btn"),
                )
                .child(
                    Button::new(tr(lang, "error_logs.btn_open_file"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenAppLogFile);
                        })
                        .build(k)
                        .key("settings-open-log-file-btn"),
                )
                .child(
                    Button::new(tr(lang, "error_logs.btn_export_md"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ExportDiagnosticReport(DiagnosticExportFormat::Markdown),
                            );
                        })
                        .build(k)
                        .key("settings-export-diag-btn"),
                ),
        );

    // F-19 User-Space Daemon Settings Card
    let ds = &gui.daemon_status;
    let daemon_status_label = if ds.running {
        tr(lang, "daemon.status.running")
    } else if gui.config.daemon_enabled {
        tr(lang, "daemon.status.stopped")
    } else {
        tr(lang, "daemon.status.standalone")
    };
    let daemon_status_colors = if ds.running {
        theme.k8s.running
    } else if gui.config.daemon_enabled {
        theme.k8s.pending
    } else {
        theme.k8s.neutral
    };
    let daemon_uptime = if ds.running {
        let mins = ds.uptime_secs / 60;
        let hrs = mins / 60;
        if hrs > 0 {
            format!("{hrs}h {}m", mins % 60)
        } else if mins > 0 {
            format!("{mins}m {}s", ds.uptime_secs % 60)
        } else {
            format!("{}s", ds.uptime_secs)
        }
    } else {
        "—".to_owned()
    };
    let daemon_card = card_shell(theme)
        .key("settings-daemon-card")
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
                    text(tr(lang, "daemon.card_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    daemon_status_label,
                    daemon_status_colors,
                    theme,
                )),
        )
        .child(
            text(tr(lang, "daemon.card_subtitle"))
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
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "daemon.enable_toggle"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Switch::new(gui.config.daemon_enabled)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleDaemonEnabled);
                        })
                        .build(k)
                        .label(tr(lang, "daemon.enable_toggle")),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "daemon.keep_alive_toggle"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Switch::new(gui.config.daemon_keep_alive_on_close)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleDaemonKeepAlive);
                        })
                        .build(k)
                        .label(tr(lang, "daemon.keep_alive_toggle")),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "daemon.field.pid"),
                        ds.pid.map_or_else(|| "—".to_owned(), |p| p.to_string())
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!("{}: {daemon_uptime}", tr(lang, "daemon.field.uptime")),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "daemon.field.clients"),
                        ds.connected_clients
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "daemon.field.clusters"),
                        ds.connected_clusters
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "daemon.field.port_forwards"),
                        ds.active_port_forwards
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "daemon.field.ssh_tunnels"),
                        ds.active_ssh_tunnels
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "daemon.field.mcp"),
                        if ds.mcp_running { "ON" } else { "OFF" }
                    ),
                    theme,
                )),
        )
        .child(kv_row(
            tr(lang, "daemon.field.endpoint"),
            if ds.endpoint.is_empty() {
                "—"
            } else {
                &ds.endpoint
            },
            theme,
        ))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "daemon.btn.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RefreshDaemonStatus);
                        })
                        .build(k)
                        .key("settings-daemon-refresh-btn"),
                )
                .child(
                    Button::new(if ds.running {
                        tr(lang, "daemon.btn.restart")
                    } else {
                        tr(lang, "daemon.btn.start")
                    })
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RestartDaemon);
                    })
                    .build(k)
                    .key("settings-daemon-restart-btn"),
                )
                .child(
                    Button::new(tr(lang, "daemon.btn.stop"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(!ds.running)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StopDaemon);
                        })
                        .build(k)
                        .key("settings-daemon-stop-btn"),
                )
                .child(
                    Button::new(tr(lang, "daemon.btn.quit_all_stop"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::QuitAllAndStopDaemon);
                        })
                        .build(k)
                        .key("settings-daemon-quit-all-btn"),
                ),
        );

    // F-23.2 Self-Hosted Multi-Tenant Web Server Card
    let ws = &gui.web_server_state;
    let ws_cfg = &gui.config.web_server;
    let ws_bind_display = if ws.running && !ws.bind_address.is_empty() {
        ws.bind_address.clone()
    } else {
        ws_cfg.bind_address.clone()
    };
    let mut web_card = card_shell(theme)
        .key("settings-web-server-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "web_server.card_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    if ws.running {
                        tr(lang, "web_server.status_running")
                    } else {
                        tr(lang, "web_server.status_stopped")
                    },
                    if ws.running {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                ))
                .child(chip_pill(
                    if ws.read_only || ws_cfg.read_only {
                        tr(lang, "web_server.read_only")
                    } else {
                        "Read-Write"
                    },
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
                .child(chip_pill(
                    &format!("{}: {ws_bind_display}", tr(lang, "web_server.bind_addr")),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {:?}",
                        tr(lang, "web_server.auth_mode"),
                        ws_cfg.auth_mode
                    ),
                    theme,
                ))
                .child(chip_pill(
                    if ws.tls_enabled || ws_cfg.tls_cert_path.is_some() {
                        tr(lang, "web_server.tls_badge")
                    } else {
                        "HTTP (loopback)"
                    },
                    theme,
                )),
        );
    if let Some(url) = &ws.listen_url {
        web_card = web_card.child(kv_row("URL", url, theme));
    }
    if ws.running {
        web_card = web_card.child(kv_row(
            "Bearer Auth",
            "•••••••••••• (ephemeral OS-CSPRNG token, copy on demand)",
            theme,
        ));
    }
    if let Some(err) = &ws.last_error {
        web_card = web_card.child(
            text(err.clone())
                .font(k.ty.small)
                .color(theme.k8s.failed.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    web_card = web_card
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "web_server.read_only"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Switch::new(ws_cfg.read_only)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            s.gui_mut().config.web_server.read_only =
                                !s.gui().config.web_server.read_only;
                            dispatch(s, tx, GuiAction::SaveSettings);
                        })
                        .build(k)
                        .label(tr(lang, "web_server.read_only")),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "web_server.allow_remote"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Switch::new(ws_cfg.allow_remote)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            s.gui_mut().config.web_server.allow_remote =
                                !s.gui().config.web_server.allow_remote;
                            dispatch(s, tx, GuiAction::SaveSettings);
                        })
                        .build(k)
                        .label(tr(lang, "web_server.allow_remote")),
                ),
        );
    if ws_cfg.allow_remote {
        web_card = web_card.child(
            text(tr(lang, "web_server.remote_auth_required"))
                .font(k.ty.small)
                .color(theme.k8s.pending.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }
    let mut web_actions = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(if ws.running {
                tr(lang, "web_server.stop_btn")
            } else {
                tr(lang, "web_server.start_btn")
            })
            .variant(if ws.running {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Submit
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                if s.gui().web_server_state.running {
                    dispatch(s, tx, GuiAction::StopWebServer);
                } else {
                    let cfg = s.gui().config.web_server.clone();
                    dispatch(s, tx, GuiAction::StartWebServer(cfg));
                }
            })
            .build(k)
            .key("settings-web-server-toggle-btn"),
        );
    if ws.running {
        // BUG-P5-05: Copy live ephemeral Bearer token directly into auto-clearing clipboard.
        web_actions = web_actions.child(
            Button::new(if lang == Language::Vi {
                "Sao Chép Bearer Token"
            } else {
                "Copy Bearer Token"
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::CopyEphemeralAuthToken {
                        service: "web".to_owned(),
                        as_mcp_json: false,
                    },
                );
            })
            .build(k)
            .key("settings-web-copy-token-btn"),
        );
    }
    web_actions = web_actions.child(
        Button::new(tr(lang, "shell.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::GetWebServerStatus);
            })
            .build(k),
    );
    web_card = web_card.child(web_actions);

    // F-20.8 Saved Workspaces Manager Card
    let mut workspaces_card = card_shell(theme)
        .key("settings-workspaces-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "workspace.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{} saved", gui.config.cluster_workspaces.len()),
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
                .child(
                    TextInput::new(&gui.widgets.workspace_name_edit)
                        .placeholder("Workspace name (e.g. Prod EU)")
                        .label(tr(lang, "workspace.new"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.workspace_name_edit)
                        .build(k)
                        .key("settings-workspace-name-input")
                        .grow(1.0)
                        .min_w(160.0),
                )
                .child(
                    Button::new(tr(lang, "workspace.new"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.workspace_name_edit.text.trim().to_owned();
                            if name.is_empty() {
                                return;
                            }
                            s.gui_mut().widgets.workspace_name_edit = rune::TextEdit::new("");
                            let id = name
                                .to_ascii_lowercase()
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                                .collect::<String>();
                            let cluster_ids = if !s.gui().selected_clusters.is_empty() {
                                s.gui().selected_clusters.clone()
                            } else {
                                s.gui().active_cluster.iter().cloned().collect()
                            };
                            let default_namespaces =
                                s.gui().selected_single_namespace().into_iter().collect();
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveClusterWorkspace(ClusterWorkspaceDef {
                                    id,
                                    name,
                                    cluster_ids,
                                    default_namespaces,
                                    color_hex: None,
                                }),
                            );
                        })
                        .build(k)
                        .key("settings-workspace-create-btn"),
                ),
        );
    for ws_def in &gui.config.cluster_workspaces {
        let is_active = gui.active_workspace_id.as_deref() == Some(ws_def.id.as_str());
        let sw_id = ws_def.id.clone();
        let rm_id = ws_def.id.clone();
        workspaces_card = workspaces_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(ws_def.name.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("{} clusters", ws_def.cluster_ids.len()),
                    theme,
                ))
                .child(spacer())
                .child(
                    Button::new(if is_active {
                        "Active ✓"
                    } else {
                        tr(lang, "workspace.switch")
                    })
                    .variant(if is_active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        let next = if is_active { None } else { Some(sw_id.clone()) };
                        dispatch(s, tx, GuiAction::SelectClusterWorkspace(next));
                    })
                    .build(k),
                )
                .child(
                    Button::new("×")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DeleteClusterWorkspace(rm_id.clone()));
                        })
                        .build(k)
                        .label(tr(lang, "action.delete")),
                ),
        );
    }

    // T4-47: Kubeconfig Extra Paths & API QPS/Burst Card
    let mut kube_paths_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for (idx, p) in gui.config.kubeconfig_paths.iter().enumerate() {
        kube_paths_row = kube_paths_row.child(
            Button::new(format!("{p} ×"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if idx < s.gui().config.kubeconfig_paths.len() {
                        s.gui_mut().config.kubeconfig_paths.remove(idx);
                        dispatch(s, tx, GuiAction::SaveSettings);
                    }
                })
                .build(k),
        );
    }
    let mut rate_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            &format!(
                "API QPS: {:.0} · Burst: {}",
                gui.config.api_qps, gui.config.api_burst
            ),
            theme,
        ));
    for (qps, burst) in [(15.0_f32, 30u32), (30.0, 60), (50.0, 100), (100.0, 200)] {
        let active = (gui.config.api_qps - qps).abs() < 0.5 && gui.config.api_burst == burst;
        rate_row = rate_row.child(
            Button::new(format!("{qps:.0}/{burst}"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    s.gui_mut().config.api_qps = qps;
                    s.gui_mut().config.api_burst = burst;
                    dispatch(s, tx, GuiAction::SaveSettings);
                })
                .build(k),
        );
    }
    let kubeconfig_card = card_shell(theme)
        .key("settings-kubeconfig-paths-card")
        .gap(8.0)
        .child(
            text(tr(lang, "settings.kubeconfig_card_title"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .shrink()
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
                .child(
                    TextInput::new(&gui.widgets.extra_kubeconfig_path_edit)
                        .placeholder("/path/to/kubeconfig or folder")
                        .label(tr(lang, "settings.extra_kubeconfig_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.extra_kubeconfig_path_edit)
                        .build(k)
                        .key("settings-extra-kubeconfig-path-input")
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "settings.add_path_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let path = s
                                .gui()
                                .widgets
                                .extra_kubeconfig_path_edit
                                .text
                                .trim()
                                .to_owned();
                            if !path.is_empty() && !s.gui().config.kubeconfig_paths.contains(&path)
                            {
                                s.gui_mut().config.kubeconfig_paths.push(path);
                                s.gui_mut().widgets.extra_kubeconfig_path_edit =
                                    rune::TextEdit::new("");
                                dispatch(s, tx, GuiAction::SaveSettings);
                            }
                        })
                        .build(k)
                        .key("settings-add-kubeconfig-path-btn"),
                )
                .child(
                    Button::new(tr(lang, "settings.reload_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SaveSettings);
                            dispatch(s, tx, GuiAction::ReloadKubeconfigs);
                        })
                        .build(k)
                        .key("settings-reload-kubeconfigs-btn"),
                ),
        )
        .child(kube_paths_row)
        .child(rate_row);

    col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(appearance_card)
        .child(render_v020_theme_and_tls_card(ctx))
        .child(render_v020_custom_gvks_card(ctx))
        .child(render_v020_notifications_card(ctx))
        .child(daemon_card)
        .child(web_card)
        .child(workspaces_card)
        .child(kubeconfig_card)
        .child(diagnostics_card)
}

fn render_v020_theme_and_tls_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let active_cid = gui.active_cluster.clone();
    let current_sni = active_cid
        .as_ref()
        .and_then(|c| gui.config.cluster_overrides.get(c))
        .and_then(|p| p.tls_server_name_override.clone())
        .unwrap_or_default();

    let mut theme_chips = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    theme_chips = theme_chips.child(
        Button::new("Built-in")
            .variant(if gui.config.active_custom_theme_id.is_none() {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetActiveCustomThemeId(None));
            })
            .build(k),
    );
    for pack in &gui.custom_themes {
        let tid = pack.id.clone();
        let active = gui.config.active_custom_theme_id.as_deref() == Some(pack.id.as_str());
        theme_chips = theme_chips.child(
            Button::new(pack.name.clone())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetActiveCustomThemeId(Some(tid.clone())));
                })
                .build(k),
        );
    }

    card_shell(theme)
        .key("settings-v020-theme-card")
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text("Theme Packs, Accent & Vibrancy (F-21.8)")
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(160.0),
                )
                .child(
                    Button::new("Reload Themes")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ListCustomThemes);
                        })
                        .build(k),
                ),
        )
        .child(theme_chips)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.settings_custom_accent_edit)
                        .placeholder("#38BDF8")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_custom_accent_edit)
                        .build(k)
                        .w(140.0),
                )
                .child(
                    Button::new("Apply Accent")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.settings_custom_accent_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetCustomAccentHex(Some(val)));
                        })
                        .build(k),
                )
                .child(
                    Button::new("Clear Accent")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            s.gui_mut().widgets.settings_custom_accent_edit.text.clear();
                            dispatch(s, tx, GuiAction::SetCustomAccentHex(None));
                        })
                        .build(k),
                )
                .child(
                    Switch::new(gui.config.sidebar_vibrancy)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleSidebarVibrancy);
                        })
                        .build(k),
                )
                .child(
                    text("Sidebar vibrancy (native translucency)")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .min_w(0.0),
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
                    text(format!(
                        "Cluster TLS SNI override ({})",
                        if current_sni.is_empty() {
                            "default"
                        } else {
                            &current_sni
                        }
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .grow(1.0)
                    .min_w(160.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_tls_sni_edit)
                        .placeholder("kubernetes.default.svc")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_tls_sni_edit)
                        .build(k)
                        .w(180.0),
                )
                .child(
                    Button::new("Set SNI")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            if let Some(cid) = s.gui().active_cluster.clone() {
                                let val = s.gui().widgets.settings_tls_sni_edit.text.clone();
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetClusterTlsSniOverride {
                                        cluster_id: cid,
                                        sni: Some(val),
                                    },
                                );
                            }
                        })
                        .build(k),
                ),
        )
}

fn render_v020_custom_gvks_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let active_cid = gui.active_cluster.clone();
    let pinned: Vec<clustivo_types::ResourceKindRef> = active_cid
        .as_ref()
        .and_then(|c| gui.config.cluster_overrides.get(c))
        .map(|p| p.pinned_gvks.clone())
        .unwrap_or_default();

    let mut chips = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for gvk in pinned {
        let key = gvk.canonical_key();
        let label = format!("{} ×", gvk.kind);
        let cid_opt = active_cid.clone();
        chips = chips.child(
            Button::new(label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if let Some(cid) = cid_opt.clone() {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RemoveClusterPinnedGvk {
                                cluster_id: cid,
                                gvk_key: key.clone(),
                            },
                        );
                    }
                })
                .build(k),
        );
    }

    card_shell(theme)
        .key("settings-v020-gvks-card")
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(format!(
                        "Custom GVKs & views.toml ({} view configs)",
                        gui.custom_views.len()
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .wrap()
                    .grow(1.0)
                    .min_w(160.0),
                )
                .child(
                    Button::new("Reload views.toml")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::LoadCustomViews);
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
                    TextInput::new(&gui.widgets.settings_pinned_gvk_group_edit)
                        .placeholder("group (e.g. apps)")
                        .on_edit(|s: &mut S| {
                            &mut s.gui_mut().widgets.settings_pinned_gvk_group_edit
                        })
                        .build(k)
                        .w(130.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_pinned_gvk_version_edit)
                        .placeholder("v1")
                        .on_edit(|s: &mut S| {
                            &mut s.gui_mut().widgets.settings_pinned_gvk_version_edit
                        })
                        .build(k)
                        .w(72.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_pinned_gvk_kind_edit)
                        .placeholder("Kind (e.g. Rollout)")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_pinned_gvk_kind_edit)
                        .build(k)
                        .w(150.0),
                )
                .child(
                    Button::new("Pin GVK")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            if let Some(cid) = s.gui().active_cluster.clone() {
                                let group = s
                                    .gui()
                                    .widgets
                                    .settings_pinned_gvk_group_edit
                                    .text
                                    .trim()
                                    .to_owned();
                                let version = s
                                    .gui()
                                    .widgets
                                    .settings_pinned_gvk_version_edit
                                    .text
                                    .trim()
                                    .to_owned();
                                let kind = s
                                    .gui()
                                    .widgets
                                    .settings_pinned_gvk_kind_edit
                                    .text
                                    .trim()
                                    .to_owned();
                                if !kind.is_empty() && !version.is_empty() {
                                    let plural = format!("{}s", kind.to_ascii_lowercase());
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::AddClusterPinnedGvk {
                                            cluster_id: cid,
                                            gvk: clustivo_types::ResourceKindRef {
                                                group,
                                                version,
                                                kind,
                                                plural,
                                                namespaced: true,
                                                short_names: Vec::new(),
                                                category: clustivo_types::ResourceCategory::Custom,
                                            },
                                        },
                                    );
                                }
                            }
                        })
                        .build(k),
                ),
        )
        .child(chips)
}

fn render_v020_notifications_card<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let n = &gui.config.desktop_notifications;

    card_shell(theme)
        .key("settings-v020-notifications-card")
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text("Background Desktop Notifications (F-22.4)")
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new("Send Test Alert")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::TestDesktopNotification {
                                    title: "Clustivo Test Alert".to_owned(),
                                    body: "Desktop notifications are configured and working."
                                        .to_owned(),
                                },
                            );
                        })
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(
                            Switch::new(n.enabled)
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleDesktopNotificationsEnabled);
                                })
                                .build(k),
                        )
                        .child(text("Enabled").font(k.ty.small).color(k.c.text_base)),
                )
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(
                            Switch::new(n.notify_crashloop)
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleDesktopNotifyCrashLoop);
                                })
                                .build(k),
                        )
                        .child(
                            text("CrashLoopBackOff")
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        ),
                )
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(
                            Switch::new(n.notify_node_not_ready)
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleDesktopNotifyNodeNotReady);
                                })
                                .build(k),
                        )
                        .child(text("Node NotReady").font(k.ty.small).color(k.c.text_muted)),
                )
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(
                            Switch::new(n.notify_firing_alerts)
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleDesktopNotifyFiringAlerts);
                                })
                                .build(k),
                        )
                        .child(text("Firing Alerts").font(k.ty.small).color(k.c.text_muted)),
                ),
        )
}

fn scale_btn<S: GuiHost>(label: &str, scale: f32, ctx: &ViewRenderCtx<'_, S>) -> El {
    let dispatch = ctx.dispatch;
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetFontScale(scale));
        })
        .build(&ctx.theme.kit)
}

fn render_safety<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut safety_card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.section.safety_locks"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .gap(8.0)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(
                            text(tr(lang, "settings.global_read_only"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(
                            text("Blocks all cluster mutations globally; inspection, logs, and dry-run diffs remain enabled.")
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                )
                .child(
                    Switch::new(gui.config.global_read_only)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleGlobalReadOnly);
                        })
                        .build(k)
                        .label(tr(lang, "settings.global_read_only"))
                        .key("settings-global-ro-switch"),
                ),
        );

    for cid in &gui.cluster_order {
        let name = gui.cluster_display_name(cid);
        let ro = gui.is_read_only(Some(cid));
        let prod = gui.is_production(Some(cid));
        let toggle_cid = cid.clone();
        let mut r = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .py(4.0)
            .child(
                text(name)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        if prod {
            r = r.child(status_pill(
                tr(lang, "shell.prod_badge"),
                theme.k8s.prod_lock,
                theme,
            ));
        }
        r = r.child(spacer()).child(
            Button::new(if ro { "Read-Only" } else { "Writable" })
                .variant(if ro {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleClusterReadOnly(toggle_cid.clone()));
                })
                .build(k),
        );
        safety_card = safety_card.child(r);
    }

    let audit_card = card_shell(theme).gap(6.0).child(
        row()
            .w_full()
            .center_y()
            .child(
                text(format!(
                    "{} ({})",
                    tr(lang, "settings.section.audit_trail"),
                    gui.audit_log.len()
                ))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0),
            )
            .child(
                Button::new(tr(lang, "shell.refresh"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::LoadAuditHistory);
                    })
                    .build(k),
            ),
    );

    col()
        .w_full()
        .gap(10.0)
        .child(safety_card)
        .child(audit_card)
}

fn render_network<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut proxy_list = col().w_full().min_w(0.0).gap(6.0);
    for (idx, p) in gui.config.network_profiles.iter().enumerate() {
        let mut ssh_config_chip: Option<String> = None;
        let is_ssh_bastion = matches!(p.transport, NetworkTransport::SshBastion { .. });
        let transport_label = match &p.transport {
            NetworkTransport::Direct => tr(lang, "network.direct").to_owned(),
            NetworkTransport::HttpProxy { url, username } => format!(
                "{} {url}{}",
                tr(lang, "network.http_proxy"),
                username
                    .as_deref()
                    .map(|u| format!(" ({u})"))
                    .unwrap_or_default()
            ),
            NetworkTransport::Socks5 { url, username } => format!(
                "{} {url}{}",
                tr(lang, "network.socks5"),
                username
                    .as_deref()
                    .map(|u| format!(" ({u})"))
                    .unwrap_or_default()
            ),
            NetworkTransport::SshBastion {
                host_alias,
                ssh_config_path,
                dynamic_socks_port,
            } => {
                // BUG-P1-03: Surface configured SOCKS port (`:port`) and custom `-F` config path clearly.
                if let Some(cfg_path) = ssh_config_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ssh_config_chip = Some(format!("-F {cfg_path}"));
                }
                format!(
                    "{} {host_alias} (:{dynamic_socks_port})",
                    tr(lang, "network.ssh_bastion")
                )
            }
        };
        let no_proxy_txt = if p.no_proxy.is_empty() {
            "none".to_owned()
        } else {
            p.no_proxy.join(",")
        };
        let pid_del = p.id.clone();
        let mut prof_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(chip_pill(&format!("{} [{}]", p.name, p.id), theme))
            .child(chip_pill(&transport_label, theme));
        if let Some(cfg_chip) = &ssh_config_chip {
            prof_row = prof_row.child(chip_pill(cfg_chip, theme));
        }
        prof_row = prof_row
            .child(chip_pill(&format!("NO_PROXY: {no_proxy_txt}"), theme))
            .child(if p.keychain_secret_ref.is_some() {
                status_pill("Keychain", theme.k8s.running, theme)
            } else {
                chip_pill("No secret", theme)
            })
            .child(spacer());
        if is_ssh_bastion {
            prof_row = prof_row
                .child(
                    Button::new(":port -1")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            if let Some(prof) = s.gui_mut().config.network_profiles.get_mut(idx)
                                && let NetworkTransport::SshBastion {
                                    dynamic_socks_port, ..
                                } = &mut prof.transport
                                && *dynamic_socks_port > 1024
                            {
                                *dynamic_socks_port -= 1;
                                dispatch(s, tx, GuiAction::SaveSettings);
                            }
                        })
                        .build(k)
                        .key(format!("settings-ssh-port-dec-{idx}")),
                )
                .child(
                    Button::new(":port +1")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            if let Some(prof) = s.gui_mut().config.network_profiles.get_mut(idx)
                                && let NetworkTransport::SshBastion {
                                    dynamic_socks_port, ..
                                } = &mut prof.transport
                                && *dynamic_socks_port < u16::MAX
                            {
                                *dynamic_socks_port += 1;
                                dispatch(s, tx, GuiAction::SaveSettings);
                            }
                        })
                        .build(k)
                        .key(format!("settings-ssh-port-inc-{idx}")),
                );
        }
        prof_row = prof_row.child(
            Button::new("Delete")
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if idx < s.gui().config.network_profiles.len() {
                        s.gui_mut().config.network_profiles.remove(idx);
                        for ov in s.gui_mut().config.cluster_overrides.values_mut() {
                            if ov.network_profile_id.as_deref() == Some(pid_del.as_str()) {
                                ov.network_profile_id = None;
                            }
                        }
                        dispatch(s, tx, GuiAction::SaveSettings);
                    }
                })
                .build(k),
        );
        proxy_list = proxy_list.child(prof_row);
    }

    let proxy_card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.section.proxies"))
                .font(theme.ty_section)
                .color(k.c.text_base),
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
                    TextInput::new(&gui.widgets.settings_proxy_url_edit)
                        .placeholder("socks5://127.0.0.1:1080 or http://proxy:8080")
                        .label("Proxy URL")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_proxy_url_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_proxy_password_edit)
                        .placeholder("Keychain password (optional)")
                        .label("Proxy Keychain Password")
                        .secure()
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_proxy_password_edit)
                        .build(k)
                        .w(180.0),
                )
                .child(
                    Button::new(tr(lang, "network.add_profile"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let url = s.gui().widgets.settings_proxy_url_edit.text.clone();
                            dispatch(
                                s,
                                tx,
                                GuiAction::AddNetworkProxyProfile {
                                    name: "Custom Proxy".to_owned(),
                                    url,
                                },
                            );
                        })
                        .build(k),
                ),
        )
        .child(
            text(format!(
                "Configured profiles: {} (passwords stored via OS keychain refs, never plaintext TOML)",
                gui.config.network_profiles.len()
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        )
        .child(proxy_list);

    let mut cluster_net_card = card_shell(theme).gap(6.0).child(
        text("Per-Cluster Network Profile Assignment")
            .font(theme.ty_section)
            .color(k.c.text_base),
    );
    if gui.cluster_order.is_empty() {
        cluster_net_card = cluster_net_card.child(
            text("Connect or load clusters to assign proxy/SSH profiles per cluster.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for cid in &gui.cluster_order {
            let assigned = gui
                .config
                .cluster_overrides
                .get(cid)
                .and_then(|o| o.network_profile_id.as_deref());
            let ca_override = gui
                .config
                .cluster_overrides
                .get(cid)
                .and_then(|o| o.ca_bundle_path.as_deref())
                .filter(|s| !s.trim().is_empty());
            let cid_direct = cid.clone();
            let mut pills = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(gui.cluster_display_name(cid))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                );
            if let Some(ca_path) = ca_override {
                let short = std::path::Path::new(ca_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(ca_path);
                pills = pills.child(chip_pill(&format!("CA: {short}"), theme));
            }
            pills = pills.child(spacer()).child(
                Button::new(tr(lang, "network.direct"))
                    .variant(if assigned.is_none() {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::AssignClusterNetworkProfile {
                                cluster_id: cid_direct.clone(),
                                profile_id: None,
                            },
                        );
                    })
                    .build(k),
            );
            for prof in &gui.config.network_profiles {
                let cid_p = cid.clone();
                let pid = prof.id.clone();
                let is_sel = assigned == Some(prof.id.as_str());
                pills = pills.child(
                    Button::new(prof.name.clone())
                        .variant(if is_sel {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::AssignClusterNetworkProfile {
                                    cluster_id: cid_p.clone(),
                                    profile_id: Some(pid.clone()),
                                },
                            );
                        })
                        .build(k),
                );
            }
            cluster_net_card = cluster_net_card.child(pills);
        }
    }

    let mut ssh_card = card_shell(theme).gap(6.0).child(
        row()
            .w_full()
            .center_y()
            .child(
                text(tr(lang, "ssh.picker_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new("Scan ~/.ssh/config")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ListSshConfigHosts);
                    })
                    .build(k),
            ),
    );
    if gui.ssh_config_hosts.is_empty() {
        ssh_card = ssh_card.child(
            text(tr(lang, "ssh.picker_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        // T4-07 & BUG-P1-03: Clickable SSH host pills -> 1-click Create SSH Bastion Profile
        // with unique non-colliding SOCKS port allocation and safe `-F` preservation.
        let mut pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for h in gui.ssh_config_hosts.iter().take(16) {
            let alias = h.alias.clone();
            let src_path = h.source_path.clone();
            let source = h.source;
            let user_tag = h
                .user
                .as_deref()
                .map(|u| format!("{u}@"))
                .unwrap_or_default();
            let port_tag = h.port.map(|p| format!(":{p}")).unwrap_or_default();
            let cfg_tag = resolve_ssh_config_override(source, &src_path)
                .map(|p| format!(" -F {p}"))
                .unwrap_or_default();
            pills = pills.child(
                Button::new(format!(
                    "+ {user_tag}{}{port_tag} ({}{cfg_tag})",
                    h.alias,
                    ssh_source_label(source, lang)
                ))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let id = s.gui_mut().alloc_proxy_profile_id();
                    let dynamic_socks_port =
                        allocate_unique_ssh_socks_port(&s.gui().config.network_profiles);
                    let ssh_config_path = resolve_ssh_config_override(source, &src_path);
                    s.gui_mut().config.network_profiles.push(NetworkProfile {
                        id,
                        name: format!("SSH: {alias} (:{dynamic_socks_port})"),
                        transport: NetworkTransport::SshBastion {
                            host_alias: alias.clone(),
                            ssh_config_path,
                            dynamic_socks_port,
                        },
                        no_proxy: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
                        keychain_secret_ref: None,
                    });
                    dispatch(s, tx, GuiAction::SaveSettings);
                })
                .build(k),
            );
        }
        ssh_card = ssh_card.child(pills);
    }

    let prom_card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.section.prometheus"))
                .font(theme.ty_section)
                .color(k.c.text_base),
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
                    TextInput::new(&gui.widgets.settings_prom_url_edit)
                        .placeholder("https://mimir.example.com/prometheus")
                        .label("Prometheus URL")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_prom_url_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_prom_org_edit)
                        .placeholder("X-Scope-OrgID")
                        .label("Tenant Org ID")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_prom_org_edit)
                        .build(k)
                        .w(150.0),
                )
                .child(
                    Button::new(tr(lang, "action.apply"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let url = s.gui().widgets.settings_prom_url_edit.text.clone();
                            let org_id = s.gui().widgets.settings_prom_org_edit.text.clone();
                            dispatch(s, tx, GuiAction::SaveExternalPrometheus { url, org_id });
                        })
                        .build(k),
                ),
        );

    let ca_target_cluster = gui
        .active_cluster
        .clone()
        .or_else(|| gui.cluster_order.first().cloned());
    let mut ca_card = card_shell(theme).gap(8.0).child(
        text(tr(lang, "settings.section.ca_bundle"))
            .font(theme.ty_section)
            .color(k.c.text_base),
    );
    if let Some(target_cid) = ca_target_cluster {
        let current_ca = gui
            .config
            .cluster_overrides
            .get(&target_cid)
            .and_then(|o| o.ca_bundle_path.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(tr(lang, "settings.empty_list"));
        let apply_cid = target_cid.clone();
        let clear_cid = target_cid.clone();
        ca_card = ca_card
            .child(
                text(format!(
                    "Cluster: {} · Active CA: {}",
                    gui.cluster_display_name(&target_cid),
                    current_ca
                ))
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
                    .child(
                        TextInput::new(&gui.widgets.settings_ca_bundle_edit)
                            .placeholder("/path/to/corp-ca-bundle.pem")
                            .label("Custom CA Bundle Path")
                            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_ca_bundle_edit)
                            .build(k)
                            .grow(1.0)
                            .min_w(180.0),
                    )
                    .child(
                        Button::new("Apply CA")
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                let raw = s.gui().widgets.settings_ca_bundle_edit.text.clone();
                                let path = if raw.trim().is_empty() {
                                    None
                                } else {
                                    Some(raw)
                                };
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetClusterCaBundlePath {
                                        cluster_id: apply_cid.clone(),
                                        path,
                                    },
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("Clear CA")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetClusterCaBundlePath {
                                        cluster_id: clear_cid.clone(),
                                        path: None,
                                    },
                                );
                            })
                            .build(k),
                    ),
            );
    } else {
        ca_card = ca_card.child(
            text("Connect or load a cluster to configure a custom PEM CA bundle path.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    col()
        .w_full()
        .gap(10.0)
        .child(proxy_card)
        .child(cluster_net_card)
        .child(ca_card)
        .child(ssh_card)
        .child(prom_card)
}

fn render_cloud<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut providers = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y();
    for (prov, label) in [
        (CloudProviderKind::AwsEks, tr(lang, "cloud.eks")),
        (CloudProviderKind::AzureAks, tr(lang, "cloud.aks")),
        (CloudProviderKind::GcpGke, tr(lang, "cloud.gke")),
    ] {
        providers = providers.child(
            Button::new(label)
                .variant(if gui.selected_cloud_provider == prov {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetCloudProvider(prov));
                })
                .build(k),
        );
    }
    let active_prov = gui.selected_cloud_provider;
    providers = providers.child(spacer()).child(
        Button::new(tr(lang, "cloud.discover"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::DiscoverCloudClusters(active_prov));
            })
            .build(k)
            .key("settings-cloud-discover-btn"),
    );

    let mut card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "cloud.wizards_title"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(providers)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.catalog_search_edit)
                        .placeholder("Filter region / account / profile (optional)")
                        .label("Cloud Region or Profile Filter")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.catalog_search_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                ),
        );

    let filter_q = gui
        .widgets
        .catalog_search_edit
        .text
        .trim()
        .to_ascii_lowercase();
    let filtered_cloud: Vec<_> = gui
        .discovered_cloud_clusters
        .iter()
        .filter(|c| {
            filter_q.is_empty()
                || c.name.to_ascii_lowercase().contains(&filter_q)
                || c.region.to_ascii_lowercase().contains(&filter_q)
                || c.account_or_project
                    .to_ascii_lowercase()
                    .contains(&filter_q)
        })
        .collect();

    if filtered_cloud.is_empty() {
        card = card.child(
            text("Choose AWS EKS, Azure AKS, or GCP GKE above to discover clusters via your local CLI.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for c in filtered_cloud {
            let imp = c.clone();
            let mut row_c = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(chip_pill(cloud_provider_label(c.provider, lang), theme))
                .child(
                    text(format!("{} ({})", c.name, c.region))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(120.0),
                );
            if !c.account_or_project.is_empty() {
                row_c = row_c.child(chip_pill(&c.account_or_project, theme));
            }
            // T4-55: Show `already_imported` badge clearly
            if c.already_imported {
                row_c = row_c.child(status_pill("Already Imported", theme.k8s.running, theme));
            }
            row_c = row_c.child(
                Button::new(tr(lang, "cloud.import"))
                    .variant(if c.already_imported {
                        ButtonVariant::Outline
                    } else {
                        ButtonVariant::Submit
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ImportCloudCluster(imp.clone()));
                    })
                    .build(k),
            );
            card = card.child(row_c);
        }
    }

    card
}

fn render_keymaps<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut keymaps_card = card_shell(theme)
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
                    text(tr(lang, "settings.keymaps"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    Button::new(format!("? {}", tr(lang, "shell.shortcuts_title")))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleShortcutsHelp);
                        })
                        .build(k)
                        .key("settings-open-shortcuts-btn"),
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
                    TextInput::new(&gui.widgets.settings_keymap_action_edit)
                        .placeholder("action (e.g. open_palette)")
                        .label("Action")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_keymap_action_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_keymap_chord_edit)
                        .placeholder("chord (e.g. ctrl+k)")
                        .label("Chord")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_keymap_chord_edit)
                        .build(k)
                        .w(120.0),
                )
                .child(
                    Button::new("Bind")
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let action = s.gui().widgets.settings_keymap_action_edit.text.clone();
                            let chord = s.gui().widgets.settings_keymap_chord_edit.text.clone();
                            dispatch(s, tx, GuiAction::AddKeymapEntry { action, chord });
                        })
                        .build(k),
                ),
        );

    if !gui.keymaps.is_empty() {
        let mut custom_list = col().w_full().min_w(0.0).gap(4.0);
        for binding in &gui.keymaps {
            let rm_act = binding.action.clone();
            custom_list = custom_list.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(chip_pill(&binding.chord, theme))
                    .child(
                        text(binding.action.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RemoveKeymapEntry(rm_act.clone()));
                            })
                            .build(k)
                            .label(tr(lang, "action.delete")),
                    ),
            );
        }
        keymaps_card = keymaps_card
            .child(h_divider(k.c.border_muted))
            .child(custom_list);
    }

    let mut builtin_shortcuts = col().w_full().min_w(0.0).gap(4.0);
    for (chord, desc) in [
        ("Ctrl/Cmd+K", "Global Fuzzy Command Palette"),
        ("Ctrl/Cmd+Shift+F", "Cross-Cluster Global Search (:find)"),
        (":", "k9s Command Mode (:po, :deploy, :helm, :san, :errors)"),
        ("/ or Ctrl+F", "Focus Property Filter DSL"),
        ("Ctrl+Shift+Z / Alt+Z", "Toggle Error Zoom"),
        ("Ctrl/Cmd+1..9", "Switch Hotbar Cluster #1..#9"),
        (
            "j / k / Enter / y / l / s / f",
            "Navigate, Inspect, YAML, Logs, Shell, Port-Forward",
        ),
        ("?", "Open full Keyboard Shortcuts Cheat Sheet"),
    ] {
        builtin_shortcuts = builtin_shortcuts.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(chip_pill(chord, theme))
                .child(
                    text(desc)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    keymaps_card = keymaps_card
        .child(h_divider(k.c.border_muted))
        .child(
            text(tr(lang, "shell.shortcuts_title").to_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        )
        .child(builtin_shortcuts);

    let mut preset_links_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text("Presets:")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (p_name, p_tpl) in [
        (
            "Grafana Explore",
            "https://grafana.local/explore?namespace={namespace}&pod={pod}&from={from}&to={to}",
        ),
        (
            "Datadog Logs",
            "https://app.datadoghq.com/logs?query=kube_namespace:{namespace}%20pod_name:{pod}",
        ),
        ("Argo CD", "https://argocd.local/applications/{workload}"),
    ] {
        preset_links_row = preset_links_row.child(
            Button::new(format!("+ {p_name}"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::AddExternalLinkTemplate {
                            name: p_name.to_owned(),
                            url_template: p_tpl.to_owned(),
                        },
                    );
                })
                .build(k),
        );
    }

    let mut links_card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.external_links"))
                .font(theme.ty_section)
                .color(k.c.text_base),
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
                    TextInput::new(&gui.widgets.settings_ext_link_name_edit)
                        .placeholder("Grafana Logs")
                        .label("Link Name")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_ext_link_name_edit)
                        .build(k)
                        .w(140.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_ext_link_url_edit)
                        .placeholder("https://grafana.local/explore?pod={pod}&workload={workload}")
                        .label("URL Template")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_ext_link_url_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new("Add Link")
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.settings_ext_link_name_edit.text.clone();
                            let url_template =
                                s.gui().widgets.settings_ext_link_url_edit.text.clone();
                            dispatch(
                                s,
                                tx,
                                GuiAction::AddExternalLinkTemplate { name, url_template },
                            );
                        })
                        .build(k),
                ),
        )
        .child(preset_links_row);

    // T4-56: Editable / deletable external_links rows
    if gui.config.external_links.is_empty() {
        links_card = links_card.child(
            text("No external links configured yet.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (idx, link) in gui.config.external_links.iter().enumerate() {
            let edit_name = link.name.clone();
            let edit_url = link.url_template.clone();
            links_card = links_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill(&link.name, theme))
                    .child(
                        text(link.url_template.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0)
                            .min_w(120.0),
                    )
                    .child(
                        Button::new("Edit")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                                s.gui_mut().widgets.settings_ext_link_name_edit =
                                    rune::TextEdit::new(edit_name.clone());
                                s.gui_mut().widgets.settings_ext_link_url_edit =
                                    rune::TextEdit::new(edit_url.clone());
                                if idx < s.gui().config.external_links.len() {
                                    s.gui_mut().config.external_links.remove(idx);
                                }
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                if idx < s.gui().config.external_links.len() {
                                    s.gui_mut().config.external_links.remove(idx);
                                    dispatch(s, tx, GuiAction::SaveSettings);
                                }
                            })
                            .build(k)
                            .label(tr(lang, "action.delete")),
                    ),
            );
        }
    }

    let bin_card = card_shell(theme)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "settings.section.cli_overrides"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(chip_pill(
                    if gui.profile.has_kubectl_cli {
                        "kubectl OK"
                    } else {
                        "kubectl missing"
                    },
                    theme,
                ))
                .child(chip_pill(
                    if gui.profile.has_helm_cli {
                        "helm OK"
                    } else {
                        "helm missing"
                    },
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
                .child(
                    TextInput::new(&gui.widgets.settings_kubectl_path_edit)
                        .placeholder("kubectl path")
                        .label("kubectl Path")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_kubectl_path_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_helm_path_edit)
                        .placeholder("helm path")
                        .label("helm Path")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_helm_path_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    Button::new("Save Paths")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let kubectl_path =
                                s.gui().widgets.settings_kubectl_path_edit.text.clone();
                            let helm_path = s.gui().widgets.settings_helm_path_edit.text.clone();
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveKubeBinaryOverride {
                                    kubectl_path,
                                    helm_path,
                                },
                            );
                        })
                        .build(k),
                ),
        );

    // BUG-P1-06: K9s Command Aliases (`aliases.toml`) editor wired to `GuiAction::SaveAliases`.
    let active_cluster_key = gui.active_cluster.as_ref().map(|c| c.as_str().to_owned());
    let active_cluster_disp = gui
        .active_cluster
        .as_ref()
        .map(|c| gui.cluster_display_name(c));
    let per_cluster_scope = is_alias_scope_cluster() && active_cluster_key.is_some();
    let active_cid_for_add = active_cluster_key.clone();
    let mut aliases_card = card_shell(theme)
        .key("settings-aliases-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(if lang == Language::Vi {
                        "Bí Danh Lệnh k9s (aliases.toml)"
                    } else {
                        "K9s Command Aliases (aliases.toml)"
                    })
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0),
                )
                .child(chip_pill(
                    &format!("global: {}", gui.global_aliases.len()),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "cluster: {}",
                        gui.cluster_aliases
                            .values()
                            .map(std::collections::BTreeMap::len)
                            .sum::<usize>()
                    ),
                    theme,
                ))
                .child(
                    Button::new(tr(lang, "settings.reload_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::LoadAliases);
                        })
                        .build(k)
                        .key("settings-aliases-reload-btn"),
                )
                .child(
                    Button::new(if lang == Language::Vi {
                        "Lưu aliases.toml"
                    } else {
                        "Save aliases.toml"
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        let global = s.gui().global_aliases.clone();
                        let clusters = s.gui().cluster_aliases.clone();
                        dispatch(s, tx, GuiAction::SaveAliases { global, clusters });
                    })
                    .build(k)
                    .key("settings-aliases-save-btn"),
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
                    Button::new(if lang == Language::Vi {
                        "Toàn Cục ([global])"
                    } else {
                        "Global ([global])"
                    })
                    .variant(if !per_cluster_scope {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                        set_alias_scope_cluster(false);
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key("settings-aliases-scope-global-btn"),
                )
                .child(
                    Button::new(match &active_cluster_disp {
                        Some(name) => format!("Cluster ({name})"),
                        None => "Cluster (none)".to_owned(),
                    })
                    .variant(if per_cluster_scope {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .disabled(active_cluster_key.is_none())
                    .on_press_tx(move |s: &mut S, _tx: &mut Tx| {
                        set_alias_scope_cluster(true);
                        s.gui_mut().bump_revision();
                    })
                    .build(k)
                    .key("settings-aliases-scope-cluster-btn"),
                )
                .child(
                    TextInput::new(&gui.widgets.form_kv_key_edit)
                        .placeholder("pp")
                        .label(if lang == Language::Vi {
                            "Bí danh"
                        } else {
                            "Alias"
                        })
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_kv_key_edit)
                        .build(k)
                        .key("settings-alias-key-input")
                        .w(110.0),
                )
                .child(
                    TextInput::new(&gui.widgets.form_kv_val_edit)
                        .placeholder("pods")
                        .label(if lang == Language::Vi {
                            "Lệnh đích"
                        } else {
                            "Target Kind / Command"
                        })
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.form_kv_val_edit)
                        .build(k)
                        .key("settings-alias-target-input")
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    Button::new(if lang == Language::Vi {
                        "+ Thêm Bí Danh"
                    } else {
                        "+ Add Alias"
                    })
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        let alias = s.gui().widgets.form_kv_key_edit.text.trim().to_owned();
                        let target = s.gui().widgets.form_kv_val_edit.text.trim().to_owned();
                        if alias.is_empty() || target.is_empty() {
                            return;
                        }
                        let mut global = s.gui().global_aliases.clone();
                        let mut clusters = s.gui().cluster_aliases.clone();
                        if per_cluster_scope && let Some(cid) = active_cid_for_add.as_ref() {
                            clusters
                                .entry(cid.clone())
                                .or_default()
                                .insert(alias, target);
                        } else {
                            global.insert(alias, target);
                        }
                        s.gui_mut().widgets.form_kv_key_edit = rune::TextEdit::new("");
                        s.gui_mut().widgets.form_kv_val_edit = rune::TextEdit::new("");
                        dispatch(s, tx, GuiAction::SaveAliases { global, clusters });
                    })
                    .build(k)
                    .key("settings-alias-add-btn"),
                ),
        );

    if gui.global_aliases.is_empty() && gui.cluster_aliases.is_empty() {
        aliases_card = aliases_card.child(
            text(if lang == Language::Vi {
                "Chưa có bí danh tùy chỉnh trong aliases.toml (ví dụ: :pp → pods, :gw → gateways)."
            } else {
                "No custom aliases loaded from aliases.toml yet (e.g. :pp → pods, :gw → gateways)."
            })
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    } else {
        for (alias, target) in &gui.global_aliases {
            let rm_key = alias.clone();
            aliases_card = aliases_card.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(chip_pill("global", theme))
                    .child(chip_pill(&format!(":{alias}"), theme))
                    .child(
                        text(format!("→ {target}"))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                let mut global = s.gui().global_aliases.clone();
                                global.remove(&rm_key);
                                let clusters = s.gui().cluster_aliases.clone();
                                dispatch(s, tx, GuiAction::SaveAliases { global, clusters });
                            })
                            .build(k)
                            .key(format!("settings-alias-rm-global-{alias}"))
                            .label(tr(lang, "action.delete")),
                    ),
            );
        }
        for (cid, map) in &gui.cluster_aliases {
            for (alias, target) in map {
                let rm_cid = cid.clone();
                let rm_key = alias.clone();
                aliases_card = aliases_card.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            &format!("cluster:{cid}"),
                            theme.kit.c.info,
                            theme,
                        ))
                        .child(chip_pill(&format!(":{alias}"), theme))
                        .child(
                            text(format!("→ {target}"))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            Button::new("×")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    let global = s.gui().global_aliases.clone();
                                    let mut clusters = s.gui().cluster_aliases.clone();
                                    if let Some(m) = clusters.get_mut(&rm_cid) {
                                        m.remove(&rm_key);
                                        if m.is_empty() {
                                            clusters.remove(&rm_cid);
                                        }
                                    }
                                    dispatch(s, tx, GuiAction::SaveAliases { global, clusters });
                                })
                                .build(k)
                                .key(format!("settings-alias-rm-cluster-{cid}-{alias}"))
                                .label(tr(lang, "action.delete")),
                        ),
                );
            }
        }
    }

    col()
        .w_full()
        .gap(10.0)
        .child(keymaps_card)
        .child(aliases_card)
        .child(links_card)
        .child(bin_card)
}

fn render_ecosystem<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let mut plugins_card = card_shell(theme).gap(6.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                text(tr(lang, "plugins.title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .min_w(120.0),
            )
            .child(
                Button::new(tr(lang, "plugins.reload"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ReloadPlugins);
                    })
                    .build(k)
                    .key("settings-reload-plugins-btn"),
            ),
    );
    for p in &gui.plugin_defs {
        let pid = p.id.clone();
        plugins_card = plugins_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(p.name.clone())
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(120.0),
                )
                .child(
                    Button::new(tr(lang, "plugins.run"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunPluginAction(pid.clone()));
                        })
                        .build(k),
                ),
        );
    }

    let presets_card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "presets.title"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            text(tr(lang, "presets.sanitized_note"))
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
                .child(
                    TextInput::new(&gui.widgets.settings_preset_name_edit)
                        .placeholder("team-default")
                        .label("Preset Name")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_preset_name_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    Button::new(tr(lang, "presets.export"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let name = s.gui().widgets.settings_preset_name_edit.text.clone();
                            dispatch(s, tx, GuiAction::ExportWorkspacePreset(name));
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
                    TextInput::new(&gui.widgets.settings_preset_import_edit)
                        .placeholder("/path/to/preset.toml or raw TOML")
                        .label("Import Preset Path or TOML")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_preset_import_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "presets.import"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let input = s.gui().widgets.settings_preset_import_edit.text.clone();
                            dispatch(s, tx, GuiAction::ImportWorkspacePreset(input));
                        })
                        .build(k)
                        .key("settings-import-preset-btn"),
                ),
        );

    let pricing_card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.pricing"))
                .font(theme.ty_section)
                .color(k.c.text_base),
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
                    TextInput::new(&gui.widgets.settings_cpu_price_edit)
                        .placeholder("$/vCPU-hr")
                        .label("CPU $/hr")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_cpu_price_edit)
                        .build(k)
                        .w(100.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_mem_price_edit)
                        .placeholder("$/GiB-hr")
                        .label("Mem $/hr")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_mem_price_edit)
                        .build(k)
                        .w(100.0),
                )
                .child(
                    TextInput::new(&gui.widgets.settings_gpu_price_edit)
                        .placeholder("$/GPU-hr")
                        .label("GPU $/hr")
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.settings_gpu_price_edit)
                        .build(k)
                        .w(100.0),
                )
                .child(
                    Button::new("Update Prices")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let cpu = s.gui().widgets.settings_cpu_price_edit.text.clone();
                            let memory = s.gui().widgets.settings_mem_price_edit.text.clone();
                            let gpu = s.gui().widgets.settings_gpu_price_edit.text.clone();
                            dispatch(s, tx, GuiAction::SavePricingSheet { cpu, memory, gpu });
                        })
                        .build(k),
                ),
        );

    // T4-41: AI Opt-In, Provider, Endpoint, Model & Keychain API Key Card
    let ai_cfg = &gui.config.ai_config;
    let mut ai_provider_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for (prov, lbl) in [
        (AiProviderKind::AcpCli, "Local ACP CLI"),
        (AiProviderKind::Anthropic, "Anthropic"),
        (AiProviderKind::OpenAiCompatible, "OpenAI-Compat"),
        (AiProviderKind::Ollama, "Ollama"),
    ] {
        let active = ai_cfg.provider == prov;
        ai_provider_row = ai_provider_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let cur = s.gui().config.ai_config.clone();
                    dispatch(
                        s,
                        tx,
                        GuiAction::SaveAiSettings {
                            enabled: cur.enabled,
                            provider: prov,
                            endpoint: cur.endpoint_url.unwrap_or_default(),
                            model: cur.model.unwrap_or_default(),
                            api_key: None,
                        },
                    );
                })
                .build(k),
        );
    }

    let ai_card = card_shell(theme)
        .key("settings-ai-opt-in-card")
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
                    text(tr(lang, "ai.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    if ai_cfg.enabled {
                        "Enabled"
                    } else {
                        "Opt-In Off"
                    },
                    if ai_cfg.enabled {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                ))
                .child(
                    Switch::new(ai_cfg.enabled)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            let cur = s.gui().config.ai_config.clone();
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveAiSettings {
                                    enabled: !cur.enabled,
                                    provider: cur.provider,
                                    endpoint: cur.endpoint_url.unwrap_or_default(),
                                    model: cur.model.unwrap_or_default(),
                                    api_key: None,
                                },
                            );
                        })
                        .build(k)
                        .key("settings-ai-enable-switch")
                        .label("Enable Opt-In AI Agent"),
                ),
        )
        .child(ai_provider_row)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    TextInput::new(&gui.widgets.ai_endpoint_edit)
                        .placeholder(
                            ai_cfg
                                .endpoint_url
                                .as_deref()
                                .unwrap_or("API Endpoint (optional, e.g. http://127.0.0.1:11434)"),
                        )
                        .label(tr(lang, "settings.ai_endpoint_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.ai_endpoint_edit)
                        .build(k)
                        .key("settings-ai-endpoint-input")
                        .grow(1.0)
                        .min_w(160.0),
                )
                .child(
                    TextInput::new(&gui.widgets.ai_model_edit)
                        .placeholder(ai_cfg.model.as_deref().unwrap_or("Model ID"))
                        .label(tr(lang, "settings.ai_model_label"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.ai_model_edit)
                        .build(k)
                        .w(150.0),
                )
                .child(
                    TextInput::new(&gui.widgets.ai_api_key_edit)
                        .placeholder("BYOK API Key (OS Keychain)")
                        .label(tr(lang, "settings.ai_api_key_label"))
                        .secure()
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.ai_api_key_edit)
                        .build(k)
                        .key("settings-ai-api-key-input")
                        .w(170.0),
                )
                .child(
                    Button::new(tr(lang, "settings.save_ai_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let cur = s.gui().config.ai_config.clone();
                            let ep_raw = s.gui().widgets.ai_endpoint_edit.text.trim().to_owned();
                            let endpoint = if ep_raw.is_empty() {
                                cur.endpoint_url.unwrap_or_default()
                            } else {
                                ep_raw
                            };
                            let m_raw = s.gui().widgets.ai_model_edit.text.trim().to_owned();
                            let model = if m_raw.is_empty() {
                                cur.model.unwrap_or_default()
                            } else {
                                m_raw
                            };
                            let key_raw =
                                std::mem::take(&mut s.gui_mut().widgets.ai_api_key_edit.text);
                            let api_key =
                                (!key_raw.trim().is_empty()).then(|| RedactedSecret::new(key_raw));
                            s.gui_mut().widgets.ai_api_key_edit = rune::TextEdit::new("");
                            dispatch(
                                s,
                                tx,
                                GuiAction::SaveAiSettings {
                                    enabled: cur.enabled,
                                    provider: cur.provider,
                                    endpoint,
                                    model,
                                    api_key,
                                },
                            );
                        })
                        .build(k)
                        .key("settings-save-ai-btn"),
                ),
        )
        .child(
            text(format!(
                "Keychain ref: {} (secrets never saved in config.toml)",
                ai_cfg.keychain_api_key_ref.as_deref().unwrap_or("none")
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );

    let mcp_running = gui.mcp_status.as_ref().is_some_and(|m| m.running);
    let mcp_endpoint_url = match &gui.mcp_status {
        Some(st) if st.port > 0 => format!("http://127.0.0.1:{}", st.port),
        Some(st) if !st.bind_address.is_empty() => format!("http://{}", st.bind_address),
        _ => "http://127.0.0.1:7443".to_owned(),
    };
    let mcp_status_text = if mcp_running {
        tr_fmt(lang, "mcp.running", &[("addr", &mcp_endpoint_url)])
    } else {
        tr(lang, "mcp.stopped").to_owned()
    };
    let mcp_url_copy = mcp_endpoint_url.clone();

    let mcp_card = card_shell(theme)
        .key("settings-mcp-card")
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(tr(lang, "mcp.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(chip_pill(tr(lang, "mcp.read_only_badge"), theme))
                .child(status_pill(
                    &mcp_status_text,
                    if mcp_running {
                        theme.k8s.running
                    } else {
                        theme.k8s.neutral
                    },
                    theme,
                ))
                .child(
                    Button::new(if mcp_running {
                        tr(lang, "mcp.stop")
                    } else {
                        tr(lang, "mcp.start")
                    })
                    .variant(if mcp_running {
                        ButtonVariant::Danger
                    } else {
                        ButtonVariant::Submit
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            if mcp_running {
                                GuiAction::StopMcpServer
                            } else {
                                GuiAction::StartMcpServer
                            },
                        );
                    })
                    .build(k)
                    .key("settings-mcp-toggle-btn"),
                ),
        )
        .child(kv_row("MCP Endpoint", &mcp_endpoint_url, theme))
        .child(kv_row(
            "Bearer Auth",
            "•••••••••••• (ephemeral OS-CSPRNG token, loopback only)",
            theme,
        ))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new("Copy Endpoint URL")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    label: "MCP URL".to_owned(),
                                    text: mcp_url_copy.clone(),
                                    sensitive: false,
                                },
                            );
                        })
                        .build(k),
                )
                .child(
                    Button::new(if lang == Language::Vi {
                        "Sao Chép Bearer Token"
                    } else {
                        "Copy Bearer Token"
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!mcp_running)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        // BUG-21: Copy live ephemeral MCP Bearer token into auto-clearing clipboard.
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyEphemeralAuthToken {
                                service: "mcp".to_owned(),
                                as_mcp_json: false,
                            },
                        );
                    })
                    .build(k)
                    .key("settings-mcp-copy-token-btn"),
                )
                .child(
                    Button::new(if lang == Language::Vi {
                        "Sao Chép MCP Client JSON"
                    } else {
                        "Copy MCP Client JSON"
                    })
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(!mcp_running)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        // BUG-21: Copy ready-to-paste Claude/Cursor MCP JSON with the live
                        // ephemeral Bearer token (never hardcoded placeholder, never persisted).
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyEphemeralAuthToken {
                                service: "mcp".to_owned(),
                                as_mcp_json: true,
                            },
                        );
                    })
                    .build(k)
                    .key("settings-mcp-copy-json-btn"),
                ),
        )
        .child(h_divider(k.c.border_muted))
        // F-23.10 WASM Extension Registry Manager
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text(format!(
                        "{} ({})",
                        tr(lang, "wasm.registry_title"),
                        gui.wasm_extensions.len()
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "wasm.extensions_reload"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ListWasmExtensions);
                        })
                        .build(k)
                        .key("settings-refresh-wasm-btn"),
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
                    TextInput::new(&gui.widgets.wasm_install_path_edit)
                        .placeholder("/path/to/extension-dir or package.tar.gz")
                        .label(tr(lang, "wasm.install_btn"))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.wasm_install_path_edit)
                        .build(k)
                        .grow(1.0)
                        .min_w(180.0),
                )
                .child(
                    Button::new(tr(lang, "wasm.install_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let src = s
                                .gui()
                                .widgets
                                .wasm_install_path_edit
                                .text
                                .trim()
                                .to_owned();
                            if !src.is_empty() {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::InstallWasmExtension(WasmExtensionInstallSpec {
                                        source_path: src,
                                        expected_sha256: None,
                                        enable_after_install: true,
                                    }),
                                );
                            }
                        })
                        .build(k)
                        .key("settings-wasm-install-btn"),
                ),
        );

    let mut mcp_card = mcp_card;
    if gui.wasm_extensions.is_empty() {
        mcp_card = mcp_card.child(
            text(tr(lang, "wasm.extensions_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for ext in &gui.wasm_extensions {
            let mut caps = row().w_full().min_w(0.0).gap(5.0).flex_wrap().shrink();
            caps = caps.child(status_pill(
                &format!("ABI v{}", ext.abi_version),
                if ext.valid {
                    theme.k8s.running
                } else {
                    theme.k8s.failed
                },
                theme,
            ));
            if !ext.sha256_hex.is_empty() {
                let short_sha: String = ext.sha256_hex.chars().take(12).collect();
                caps = caps.child(status_pill(
                    &format!("{}: {short_sha}…", tr(lang, "wasm.sha256_verified")),
                    theme.k8s.running,
                    theme,
                ));
            }
            if ext.has_abi_v1_descriptor {
                caps = caps.child(chip_pill("ABI v1 descriptor", theme));
            }
            if ext.signature_verified {
                caps = caps.child(status_pill("Ed25519 Signed", theme.k8s.running, theme));
            }
            for cap in &ext.capabilities {
                caps = caps.child(chip_pill(cap, theme));
            }

            let ext_id_toggle = ext.id.clone();
            let ext_enabled = ext.enabled;
            let ext_id_rm = ext.id.clone();
            let ext_id_disp = ext.id.clone();
            let first_cap = ext
                .capabilities
                .first()
                .cloned()
                .unwrap_or_else(|| "custom_column".to_owned());

            let mut ext_col = col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(6.0)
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
                        .child(
                            text(format!("{} v{}", ext.name, ext.version))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(120.0),
                        )
                        .child(status_pill(
                            if ext.valid { "valid" } else { "invalid" },
                            if ext.valid {
                                theme.k8s.running
                            } else {
                                theme.k8s.failed
                            },
                            theme,
                        ))
                        .child(
                            Button::new(if ext_enabled {
                                tr(lang, "wasm.disable")
                            } else {
                                tr(lang, "wasm.enable")
                            })
                            .variant(if ext_enabled {
                                ButtonVariant::Outline
                            } else {
                                ButtonVariant::Submit
                            })
                            .control_size(ControlSize::Small)
                            .disabled(!ext.valid)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetWasmExtensionEnabled {
                                        extension_id: ext_id_toggle.clone(),
                                        enabled: !ext_enabled,
                                    },
                                );
                            })
                            .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "wasm.abi_v1_dispatch"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .disabled(!ext.valid || !ext_enabled)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::DispatchWasmExtensionReadOnly(
                                            WasmHostDispatchRequest {
                                                extension_id: ext_id_disp.clone(),
                                                capability: first_cap.clone(),
                                                cluster_id: s.gui().active_cluster.clone(),
                                                input_json: "{}".to_owned(),
                                            },
                                        ),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new(tr(lang, "wasm.remove"))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RemoveWasmExtension(ext_id_rm.clone()),
                                    );
                                })
                                .build(k),
                        ),
                )
                .child(caps);
            if let Some(err) = &ext.error {
                ext_col = ext_col.child(
                    text(err.clone())
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            mcp_card = mcp_card.child(ext_col);
        }
    }

    if let Some(res) = &gui.last_wasm_dispatch {
        mcp_card = mcp_card.child(
            row()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .radius(6.0)
                .fill(k.c.layer_02)
                .child(status_pill(
                    if res.ok {
                        "Dispatch OK"
                    } else {
                        "Dispatch Error"
                    },
                    if res.ok {
                        theme.k8s.running
                    } else {
                        theme.k8s.failed
                    },
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{} · {} ({}ms)",
                        res.extension_id, res.capability, res.duration_ms
                    ),
                    theme,
                ))
                .child(
                    text(
                        res.error
                            .as_deref()
                            .unwrap_or(res.output_json.as_str())
                            .to_owned(),
                    )
                    .font(theme.ty_mono_code)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                ),
        );
    }

    col()
        .w_full()
        .gap(10.0)
        .child(ai_card)
        .child(plugins_card)
        .child(presets_card)
        .child(pricing_card)
        .child(mcp_card)
}

fn render_updates<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let us = &gui.config.update_settings;
    let snap = &gui.update_status;
    let is_active_transfer = matches!(
        gui.update_state,
        UpdateState::Downloading(..) | UpdateState::Verifying { .. }
    );
    // BUG-06: Disable Cancel during non-cancellable Verifying / Installing / Finalizing / Completed phases.
    let cancel_disabled = matches!(gui.update_state, UpdateState::Verifying { .. })
        || matches!(
            &gui.update_state,
            UpdateState::Downloading(p)
                if matches!(
                    p.stage,
                    UpdateStage::Verifying
                        | UpdateStage::Installing
                        | UpdateStage::Finalizing
                        | UpdateStage::Completed
                )
        );
    let transfer_stage_label = match &gui.update_state {
        UpdateState::Verifying { .. } => tr(lang, "update.stage.verifying"),
        UpdateState::Downloading(p) => match p.stage {
            UpdateStage::Checking => tr(lang, "update.stage.checking"),
            UpdateStage::Downloading => tr(lang, "update.stage.downloading"),
            UpdateStage::Verifying => tr(lang, "update.stage.verifying"),
            UpdateStage::Installing => tr(lang, "update.stage.installing"),
            UpdateStage::Finalizing => tr(lang, "update.stage.finalizing"),
            UpdateStage::Completed => tr(lang, "update.stage.completed"),
        },
        _ => tr(lang, "update.stage.downloading"),
    };

    let fmt_ts = |ts: Option<i64>| -> String {
        ts.map(|ms| {
            let age = format_age(lang, ms, ctx.now_ms.max(ms));
            tr_fmt(lang, "enum.time.ago", &[("age", &age)])
        })
        .unwrap_or_else(|| tr(lang, "settings.never_checked").to_owned())
    };
    let fmt_next = |ts: Option<i64>| -> String {
        ts.map(|ms| format_age(lang, ctx.now_ms, ms.max(ctx.now_ms)))
            .unwrap_or_else(|| "12h".to_owned())
    };

    let mut card = card_shell(theme)
        .key("settings-updates-card")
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
                    text(tr(lang, "settings.section.updates_prefs"))
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(chip_pill(&format!("v{}", env!("CARGO_PKG_VERSION")), theme))
                .child(status_pill(
                    snap.install_origin.method_label(),
                    k.c.info,
                    theme,
                ))
                .child(
                    Button::new(tr(lang, "update.open_modal_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenUpdateModal);
                        })
                        .build(k)
                        .key("settings-open-update-modal-btn"),
                )
                .child(
                    Button::new(tr(lang, "update.check_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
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
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "update.last_checked_label"),
                        fmt_ts(snap.last_checked_epoch_ms)
                    ),
                    theme,
                ))
                .child(chip_pill(
                    &format!(
                        "{}: {}",
                        tr(lang, "update.next_check_label"),
                        fmt_next(snap.next_check_epoch_ms)
                    ),
                    theme,
                )),
        );

    // Version comparison tiles (current vs latest) + result/error line.
    let current_ver = env!("CARGO_PKG_VERSION");
    let (status_label, latest_text) = match &gui.update_state {
        UpdateState::Checking => (
            status_pill(tr(lang, "update.checking"), k.c.info, theme),
            "…".to_owned(),
        ),
        UpdateState::Available(info) => (
            status_pill(
                &tr_fmt(lang, "update.available", &[("ver", &info.latest_version)]),
                k.c.info,
                theme,
            ),
            format!("v{}", info.latest_version),
        ),
        UpdateState::UpToDate {
            current_version, ..
        } => (
            status_pill(tr(lang, "update.up_to_date"), theme.k8s.running, theme),
            format!("v{current_version}"),
        ),
        UpdateState::StagedReady { target_version, .. } => (
            status_pill(tr(lang, "update.stage.completed"), theme.k8s.running, theme),
            format!("v{target_version}"),
        ),
        UpdateState::Unavailable { .. } => (
            status_pill(tr(lang, "update.unavailable"), theme.k8s.pending, theme),
            tr(lang, "update.not_checked").to_owned(),
        ),
        UpdateState::Error { .. } => (
            status_pill(tr(lang, "update.error_title"), theme.k8s.failed, theme),
            tr(lang, "update.not_checked").to_owned(),
        ),
        UpdateState::ExternallyManaged { origin, release } => (
            status_pill(
                &tr_fmt(
                    lang,
                    "update.external_title",
                    &[(
                        "manager",
                        origin
                            .manager_name()
                            .unwrap_or_else(|| tr(lang, "update.package_manager_fallback")),
                    )],
                ),
                theme.k8s.pending,
                theme,
            ),
            release
                .as_ref()
                .map(|r| format!("v{}", r.latest_version))
                .unwrap_or_else(|| "—".to_owned()),
        ),
        _ => (
            status_pill(tr(lang, "update.not_checked"), theme.k8s.neutral, theme),
            "—".to_owned(),
        ),
    };
    card = card
        .child(
            row()
                .key("settings-update-status-row")
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_label)
                .child(chip_pill(
                    &format!("{}: v{current_ver}", tr(lang, "update.current_version")),
                    theme,
                ))
                .child(chip_pill(
                    &format!("{}: {}", tr(lang, "update.latest_version"), latest_text),
                    theme,
                )),
        )
        .child(
            text(tr(lang, "update.verified_note"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );

    if let UpdateState::Error { message } = &gui.update_state {
        card = card.child(
            row()
                .key("settings-update-error-row")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .padding(8.0)
                .radius(6.0)
                .fill(theme.k8s.failed.bg)
                .border(1.0, theme.k8s.failed.border)
                .child(
                    text(message.clone())
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .grow(1.0)
                        .min_w(140.0),
                )
                .child(
                    Button::new(tr(lang, "update.retry_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
                        })
                        .build(k)
                        .key("settings-update-retry-btn"),
                ),
        );
    }

    if let UpdateState::ExternallyManaged { origin, release } = &gui.update_state
        && let Some(cmd_text) = origin.guided_upgrade_command()
    {
        let release_url = release
            .as_ref()
            .map(|r| r.release_url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "https://github.com/era-oss/clustivo/releases".to_owned());
        card = card.child(
            row()
                .key("settings-update-external-cmd-row")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .padding(8.0)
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
                        .min_w(140.0),
                )
                .child(
                    Button::new(tr(lang, "update.copy_command_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CopyExternalUpgradeCommand);
                        })
                        .build(k)
                        .key("settings-update-copy-cmd-btn"),
                )
                .child(
                    Button::new(tr(lang, "update.open_release_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(release_url.clone()));
                        })
                        .build(k),
                ),
        );
    }

    if let UpdateState::Available(info) = &gui.update_state {
        let size_str = info
            .asset_size
            .map(|b| clustivo_i18n::format_bytes(lang, b))
            .unwrap_or_else(|| "—".to_owned());
        let mut details = card_shell(theme)
            .key("settings-update-details-card")
            .gap(4.0)
            .child(kv_row(
                tr(lang, "update.available"),
                &format!("v{} → v{}", info.current_version, info.latest_version),
                theme,
            ))
            .child(kv_row(
                tr(lang, "update.asset_label"),
                &format!("{} ({size_str})", info.asset_name.as_deref().unwrap_or("—")),
                theme,
            ))
            .child(kv_row(
                tr(lang, "update.checksum_label"),
                info.sha256_url
                    .as_deref()
                    .unwrap_or(tr(lang, "update.not_published")),
                theme,
            ));
        let skip_ver = info.latest_version.clone();
        let release_url = info.release_url.clone();
        details = details.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    Button::new(tr(lang, "update.download_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DownloadAndStageUpdate);
                        })
                        .build(k)
                        .key("settings-update-download-btn"),
                )
                .child(
                    Button::new(tr(lang, "update.open_release_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenExternalUrl(release_url.clone()));
                        })
                        .build(k),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "update.skip_version_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SkipUpdateVersion(skip_ver.clone()));
                        })
                        .build(k),
                ),
        );
        card = card.child(details);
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

    if is_active_transfer {
        card = card.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(status_pill(transfer_stage_label, k.c.info, theme))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "update.cancel_download_btn"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(cancel_disabled)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CancelUpdate);
                        })
                        .build(k)
                        .key("settings-cancel-update-btn"),
                ),
        );
    }

    if let UpdateState::StagedReady { target_version, .. } = &gui.update_state {
        let mut staged_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(status_pill(
                tr(lang, "update.smoke_probe_passed"),
                theme.k8s.running,
                theme,
            ))
            .child(chip_pill(&format!("v{target_version}"), theme))
            .child(spacer());
        if gui.update_restart_confirm_armed {
            staged_row = staged_row
                .child(
                    Button::new(tr(lang, "update.confirm_restart_anyway"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ApplyStagedUpdate);
                        })
                        .build(k)
                        .key("settings-confirm-restart-anyway-btn"),
                )
                .child(
                    Button::new(tr(lang, "update.cancel_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CancelUpdateRestartConfirm);
                        })
                        .build(k)
                        .key("settings-cancel-restart-confirm-btn"),
                );
        } else {
            staged_row = staged_row.child(
                Button::new(tr(lang, "update.restart_now_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyStagedUpdate);
                    })
                    .build(k)
                    .key("settings-staged-restart-now-btn"),
            );
        }
        card = card.child(staged_row);
    }

    card.child(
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetUpdateChannel(UpdateChannel::Beta));
                    })
                    .build(k),
            ),
    )
    .child(
        row()
            .w_full()
            .center_y()
            .gap(8.0)
            .child(
                text(tr(lang, "update.auto_check"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            )
            .child(spacer())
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
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(chip_pill(
                &format!(
                    "Skipped: {}",
                    us.skipped_version
                        .as_deref()
                        .unwrap_or(tr(lang, "settings.empty_list"))
                ),
                theme,
            ))
            .child(
                Button::new(tr(lang, "update.clear_skipped_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(us.skipped_version.is_none())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SkipUpdateVersion(String::new()));
                    })
                    .build(k),
            ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_unique_ssh_socks_port_skips_in_use_ports() {
        let profiles = vec![
            NetworkProfile {
                id: "p1".to_owned(),
                name: "bastion-a".to_owned(),
                transport: NetworkTransport::SshBastion {
                    host_alias: "bastion-a".to_owned(),
                    ssh_config_path: None,
                    dynamic_socks_port: 1080,
                },
                no_proxy: Vec::new(),
                keychain_secret_ref: None,
            },
            NetworkProfile {
                id: "p2".to_owned(),
                name: "bastion-b".to_owned(),
                transport: NetworkTransport::SshBastion {
                    host_alias: "bastion-b".to_owned(),
                    ssh_config_path: None,
                    dynamic_socks_port: 1081,
                },
                no_proxy: Vec::new(),
                keychain_secret_ref: None,
            },
        ];
        assert_eq!(allocate_unique_ssh_socks_port(&profiles), 1082);
        assert_eq!(allocate_unique_ssh_socks_port(&[]), 1080);
    }

    #[test]
    fn resolve_ssh_config_override_omits_flag_for_user_and_included_configs() {
        assert_eq!(
            resolve_ssh_config_override(SshConfigHostSource::UserSshConfig, "~/.ssh/config"),
            None
        );
        assert_eq!(
            resolve_ssh_config_override(
                SshConfigHostSource::IncludedConfig,
                "~/.ssh/config.d/10-prod.conf"
            ),
            None
        );
        assert_eq!(
            resolve_ssh_config_override(SshConfigHostSource::Coder, "/etc/coder/ssh_config")
                .as_deref(),
            Some("/etc/coder/ssh_config")
        );
    }
}

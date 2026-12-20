//! Tabbed Settings Workbench (`F-01.9`, `F-01.10`, `F-02.4`, `F-07.4`, `F-10.4`, `F-14.2`,
//! `F-15.1`, `F-15.3`, `F-15.4`, `F-16.4`, `F-17.6`).

use clustivo_i18n::{format_age, tr, tr_fmt};
use clustivo_types::{
    CloudProviderKind, DiagnosticExportFormat, Language, SidebarPersona, SshConfigHostSource,
    ThemeKind, UpdateChannel, UpdateState,
};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, Switch, TextInput};

use crate::host::GuiHost;
use crate::state::{ActiveView, GuiAction, SettingsSubTab};
use crate::views::{
    ViewRenderCtx, card_shell, chip_pill, h_divider, kv_row, status_pill, view_header,
};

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

    col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(appearance_card)
        .child(diagnostics_card)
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

    let mut proxy_list = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
    for p in &gui.config.network_profiles {
        let transport_label = match &p.transport {
            clustivo_types::NetworkTransport::Direct => tr(lang, "network.direct"),
            clustivo_types::NetworkTransport::HttpProxy { .. } => tr(lang, "network.http_proxy"),
            clustivo_types::NetworkTransport::Socks5 { .. } => tr(lang, "network.socks5"),
            clustivo_types::NetworkTransport::SshBastion { .. } => tr(lang, "network.ssh_bastion"),
        };
        let secret_tag = if p.keychain_secret_ref.is_some() {
            " · keychain"
        } else {
            ""
        };
        proxy_list = proxy_list.child(chip_pill(
            &format!("{} ({transport_label}) [{}]{secret_tag}", p.name, p.id),
            theme,
        ));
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
        let mut pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        for h in gui.ssh_config_hosts.iter().take(12) {
            pills = pills.child(chip_pill(
                &format!("{} ({})", h.alias, ssh_source_label(h.source, lang)),
                theme,
            ));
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
        .child(providers);

    if gui.discovered_cloud_clusters.is_empty() {
        card = card.child(
            text("Choose AWS EKS, Azure AKS, or GCP GKE above to discover clusters via your local CLI.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for c in &gui.discovered_cloud_clusters {
            let imp = c.clone();
            card = card.child(
                row()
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
                            .grow(1.0)
                            .min_w(120.0),
                    )
                    .child(
                        Button::new(tr(lang, "cloud.import"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ImportCloudCluster(imp.clone()));
                            })
                            .build(k),
                    ),
            );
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

    let keymaps_card = card_shell(theme)
        .gap(8.0)
        .child(
            text(tr(lang, "settings.keymaps"))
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

    let links_card = card_shell(theme)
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
                        .placeholder("https://grafana.local/explore?pod={pod}")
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
        .child(
            text(format!(
                "Saved external links: {}",
                gui.config.external_links.len()
            ))
            .font(k.ty.small)
            .color(k.c.text_muted),
        );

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

    col()
        .w_full()
        .gap(10.0)
        .child(keymaps_card)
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

    let mcp_running = gui.mcp_status.as_ref().is_some_and(|m| m.running);
    let mcp_status_text = if let Some(st) = &gui.mcp_status
        && st.running
    {
        tr_fmt(lang, "mcp.running", &[("addr", &st.bind_address)])
    } else {
        tr(lang, "mcp.stopped").to_owned()
    };
    let mcp_card = card_shell(theme)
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
                        .grow(1.0)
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
        .child(h_divider(k.c.border_muted))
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
                        tr(lang, "wasm.extensions_title"),
                        gui.wasm_extensions.len()
                    ))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .grow(1.0)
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
            for cap in &ext.capabilities {
                caps = caps.child(chip_pill(cap, theme));
            }
            let mut ext_col = col()
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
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
                        )),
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

    col()
        .w_full()
        .gap(10.0)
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
    let transfer_stage_label = match &gui.update_state {
        UpdateState::Verifying { .. } => tr(lang, "update.stage.verifying"),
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
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CancelUpdate);
                        })
                        .build(k)
                        .key("settings-cancel-update-btn"),
                ),
        );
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

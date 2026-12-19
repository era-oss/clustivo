//! Resilient Port-Forward Manager Dock view (`:pf`) with active tunnels table,
//! Rx/Tx byte counters, Open URL / Copy / Stop controls, and inline Quick Create bar.

use clustivo_i18n::{format_bytes, tr};
use clustivo_types::{HealthLevel, PortForwardState, PortForwardTarget};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, h_divider, status_pill};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    // Inline Quick Create Port-Forward bar
    let target_input = TextInput::new(&gui.widgets.pf_target_edit)
        .placeholder("ns/service-or-pod")
        .label("Target resource")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_target_edit)
        .build(k)
        .w(180.0);
    let remote_input = TextInput::new(&gui.widgets.pf_remote_port_edit)
        .placeholder("8080")
        .label("Remote port")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_remote_port_edit)
        .build(k)
        .w(72.0);
    let local_input = TextInput::new(&gui.widgets.pf_local_port_edit)
        .placeholder("0=auto")
        .label("Local port")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.pf_local_port_edit)
        .build(k)
        .w(72.0);

    let quick_bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(tr(lang, "nav.port_forwards"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .shrink_by(0.0),
        )
        .child(
            Button::new(if gui.pf_draft_is_service {
                "Service"
            } else {
                "Pod"
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::TogglePfTargetKind);
            })
            .build(k),
        )
        .child(target_input)
        .child(text(":").font(theme.ty_mono_num).color(k.c.text_muted))
        .child(remote_input)
        .child(text("→ 127.0.0.1:").font(k.ty.small).color(k.c.text_muted))
        .child(local_input)
        .child(
            Button::new("Start Tunnel")
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StartQuickPortForward);
                })
                .build(k),
        )
        .child(spacer())
        .child(chip_pill(
            &format!("{} active", gui.port_forwards.len()),
            theme,
        ));

    let body = if gui.port_forwards.is_empty() {
        empty_state(
            "No Active Port-Forwards",
            "Use the Quick Create bar above or press `f` on any Pod/Service to launch an auto-reconnecting tunnel.",
            theme,
        )
    } else {
        let mut list = col().w_full().min_w(0.0).padding(10.0).gap(8.0);
        for status in gui.port_forwards.values() {
            let target_str = match &status.spec.target {
                PortForwardTarget::Pod { name, remote_port } => {
                    format!("pod/{name}:{remote_port}")
                }
                PortForwardTarget::Service { name, service_port } => {
                    format!("svc/{name}:{service_port}")
                }
            };
            let (state_label, health) = match &status.state {
                PortForwardState::Active => ("Active".to_owned(), HealthLevel::Healthy),
                PortForwardState::Starting => ("Starting".to_owned(), HealthLevel::Pending),
                PortForwardState::Rebinding(r) => (format!("Rebinding: {r}"), HealthLevel::Warning),
                PortForwardState::Stopped => ("Stopped".to_owned(), HealthLevel::Unknown),
                PortForwardState::Error(e) => (format!("Error: {e}"), HealthLevel::Error),
            };
            let colors = theme.status_colors(&state_label, health);
            let url = format!(
                "http://{}:{}",
                status.spec.local_host, status.bound_local_port
            );
            let open_url = url.clone();
            let copy_url = url.clone();
            let stop_id = status.spec.id.clone();

            list = list.child(
                card_shell(theme).child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            text(url)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_accent)
                                .shrink_by(0.0),
                        )
                        .child(
                            text(format!("→ {}/{}", status.spec.namespace, target_str))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(100.0),
                        )
                        .child(status_pill(&state_label, colors, theme))
                        .child(chip_pill(
                            &format!("{} conn", status.active_connections),
                            theme,
                        ))
                        .child(chip_pill(
                            &format!(
                                "Rx {} / Tx {}",
                                format_bytes(lang, status.bytes_in),
                                format_bytes(lang, status.bytes_out)
                            ),
                            theme,
                        ))
                        .child(
                            Button::new("Open")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyPortForwardUrl(open_url.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new("Copy")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyPortForwardUrl(copy_url.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(
                            Button::new("Stop")
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::StopPortForward(stop_id.clone()));
                                })
                                .build(k),
                        ),
                ),
            );
        }

        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(list)
            .scroll_bar(k)
    };

    col()
        .key("port-forward-dock-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(quick_bar)
        .child(h_divider(k.c.border_weak))
        .child(body)
}

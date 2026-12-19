//! Resilient Port-Forward Manager Dock view (`:pf`, Track F upgradeable module).

use clustivo_i18n::tr;
use clustivo_types::{HealthLevel, PortForwardState, PortForwardTarget};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, empty_state, status_pill};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    if gui.port_forwards.is_empty() {
        return empty_state(
            tr(lang, "nav.port_forwards"),
            "Press `f` on any Pod or Service (or click Port Forward) to start an auto-reconnecting local tunnel.",
            theme,
        );
    }

    let mut list = col().w_full().min_w(0.0).padding(10.0).gap(8.0);
    for status in gui.port_forwards.values() {
        let target_str = match &status.spec.target {
            PortForwardTarget::Pod { name, remote_port } => format!("pod/{name}:{remote_port}"),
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
        let stop_id = status.spec.id.clone();

        list = list.child(
            card_shell(theme).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!(
                            "http://{}:{}",
                            status.spec.local_host, status.bound_local_port
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent),
                    )
                    .child(
                        text(format!("-> {}/{}", status.spec.namespace, target_str))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(&state_label, colors, theme))
                    .child(spacer())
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
        .key("port-forward-dock-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list)
        .scroll_bar(k)
}

//! Embedded Terminal (Pod Exec / Local Context Shell) Dock view (Track F upgradeable module).

use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, empty_state, h_divider};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let term = &gui.terminal;

    let toolbar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(8.0)
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(if term.target_label.is_empty() {
                "Embedded Terminal".to_owned()
            } else {
                term.target_label.clone()
            })
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        )
        .child(spacer())
        .child(
            Button::new("New Local Context Shell")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenLocalShell);
                })
                .build(k),
        );

    let screen = if let Some(snap) = &term.snapshot {
        let mut rows_col = col()
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(1.0)
            .fill(k.c.bg_deep);
        for grid_row in &snap.rows {
            let line: String = grid_row.iter().map(|c| c.ch).collect();
            let trimmed = line.trim_end();
            if !trimmed.is_empty() {
                rows_col = rows_col.child(
                    text(trimmed.to_owned())
                        .font(theme.ty_mono_code)
                        .color(k.c.text_base)
                        .selectable(true),
                );
            }
        }
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec { stick_bottom: true })
            .child(rows_col)
            .scroll_bar(k)
    } else {
        empty_state(
            "No Active Terminal Session",
            "Click `New Local Context Shell` or press `s` on a Pod to launch an interactive exec shell.",
            theme,
        )
    };

    let cmd_input = TextInput::new(&gui.widgets.terminal_input_edit)
        .placeholder("Type shell command and press Enter…")
        .label("Terminal Command")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.terminal_input_edit)
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.terminal_input_edit.text.clone();
            dispatch(s, tx, GuiAction::SendTerminalCommand(val));
        })
        .build(k)
        .grow(1.0)
        .min_w(120.0);

    let input_bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(8.0)
        .center_y()
        .fill(k.c.layer_01)
        .child(text("$").font(theme.ty_mono_num).color(k.c.text_accent))
        .child(cmd_input);

    col()
        .key("terminal-dock-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(toolbar)
        .child(h_divider(k.c.border_weak))
        .child(screen)
        .child(h_divider(k.c.border_weak))
        .child(input_bar)
}

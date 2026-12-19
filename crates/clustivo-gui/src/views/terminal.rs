//! Embedded Terminal Cell-Grid Dock view with ANSI fg/bg colors, bold/underline,
//! visible block cursor, session tabs (Local `kubectl` Shell / Remote Pod `exec` / Node Debug Shell),
//! status header, command input bar, and Ctrl+C / Clear / Resize triggers.

use clustivo_types::{VtCell, VtColor, VtGridSnapshot};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::theme::ClustivoTheme;
use crate::views::{ViewRenderCtx, chip_pill, empty_state, h_divider, status_pill};

fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: rune::theme::srgb_decode(r as f32 / 255.0),
        g: rune::theme::srgb_decode(g as f32 / 255.0),
        b: rune::theme::srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

fn ansi_256(idx: u8) -> Color {
    const ANSI16: [[u8; 3]; 16] = [
        [24, 24, 37],
        [239, 68, 68],
        [34, 197, 94],
        [245, 158, 11],
        [96, 165, 250],
        [192, 132, 252],
        [56, 189, 248],
        [226, 232, 240],
        [100, 116, 139],
        [248, 113, 113],
        [74, 222, 128],
        [251, 191, 36],
        [147, 197, 253],
        [216, 180, 254],
        [125, 211, 252],
        [255, 255, 255],
    ];
    if idx < 16 {
        let [r, g, b] = ANSI16[idx as usize];
        return rgb(r, g, b);
    }
    if idx < 232 {
        let n = idx - 16;
        let r = n / 36;
        let g = (n % 36) / 6;
        let b = n % 6;
        let map = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
        return rgb(map(r), map(g), map(b));
    }
    let gray = 8 + (idx - 232) * 10;
    rgb(gray, gray, gray)
}

fn resolve_vt_color(color: VtColor, default: Color) -> Color {
    match color {
        VtColor::DefaultFg | VtColor::DefaultBg => default,
        VtColor::Indexed(idx) => ansi_256(idx),
        VtColor::Rgb([r, g, b]) => rgb(r, g, b),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;
    let term = &gui.terminal;

    let ctx_name = gui
        .active_cluster
        .as_ref()
        .map(|cid| gui.cluster_display_name(cid))
        .unwrap_or_else(|| "no-cluster".to_owned());
    let ns_name = gui
        .selected_single_namespace()
        .unwrap_or_else(|| "all".to_owned());

    // Session tab strip (Local kubectl Shell / Remote Pod exec / Node Debug Shell)
    let mut tab_strip = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(5.0)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01);

    if term.sessions.is_empty() {
        tab_strip = tab_strip.child(chip_pill("No open sessions", theme));
    } else {
        for sess in &term.sessions {
            let active = term.active_session_id.as_ref() == Some(&sess.session_id);
            let sid = sess.session_id.clone();
            tab_strip = tab_strip.child(
                Button::new(format!("[{}] {}", sess.kind_badge, sess.title))
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Ghost
                    })
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectTerminalTab(sid.clone()));
                    })
                    .build(k),
            );
        }
    }

    tab_strip = tab_strip
        .child(spacer())
        .child(
            Button::new("+ Local Shell")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenLocalShell);
                })
                .build(k),
        )
        .child(
            Button::new("+ Node Debug")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let node_name = s
                        .gui()
                        .active_cluster_state()
                        .and_then(|c| c.resources_by_kind.get("/v1/Node"))
                        .and_then(|nodes| nodes.first().map(|n| n.key.name.clone()))
                        .unwrap_or_else(|| "node-1".to_owned());
                    dispatch(s, tx, GuiAction::OpenNodeDebugShell { node_name });
                })
                .build(k),
        );

    // Status header + quick Ctrl+C / Clear / Resize triggers
    let size_badge = term
        .snapshot
        .as_ref()
        .map(|s| format!("{}x{}", s.size.cols, s.size.rows))
        .unwrap_or_else(|| "120x32".to_owned());

    let status_bar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(4.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
        .child(status_pill(
            if term.closed_reason.is_some() {
                "closed"
            } else if term.snapshot.is_some() {
                "live"
            } else {
                "idle"
            },
            if term.snapshot.is_some() && term.closed_reason.is_none() {
                theme.k8s.running
            } else {
                theme.k8s.neutral
            },
            theme,
        ))
        .child(chip_pill(&format!("ctx: {ctx_name}"), theme))
        .child(chip_pill(&format!("ns: {ns_name}"), theme))
        .child(chip_pill(&size_badge, theme))
        .child(spacer())
        .child(
            Button::new("Ctrl+C")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SendTerminalControl(0x03));
                })
                .build(k),
        )
        .child(
            Button::new("Clear")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearTerminalView);
                })
                .build(k),
        );

    let screen = if let Some(snap) = &term.snapshot {
        render_cell_grid(snap, theme)
    } else {
        empty_state(
            "No Active Terminal Session",
            "Click `+ Local Shell`, `+ Node Debug`, or press `s` on a Pod to launch an interactive exec session.",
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
        .py(5.0)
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
        .child(tab_strip)
        .child(h_divider(k.c.border_muted))
        .child(status_bar)
        .child(h_divider(k.c.border_weak))
        .child(screen)
        .child(h_divider(k.c.border_weak))
        .child(input_bar)
}

fn render_cell_grid(snap: &VtGridSnapshot, theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let default_fg = k.c.text_base;
    let default_bg = k.c.bg_deep;

    let mut rows_col = col()
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(1.0)
        .fill(default_bg);

    for (row_idx, grid_row) in snap.rows.iter().enumerate() {
        let is_cursor_row = snap.cursor.visible && row_idx == snap.cursor.row as usize;
        let last_non_space = grid_row
            .iter()
            .rposition(|c| c.ch != ' ' || c.bg != VtColor::DefaultBg || c.flags.inverse);
        let draw_end = match last_non_space {
            Some(pos) => (pos + 1).max(if is_cursor_row {
                snap.cursor.col as usize + 1
            } else {
                0
            }),
            None if is_cursor_row => snap.cursor.col as usize + 1,
            None => continue,
        }
        .min(grid_row.len());

        let mut line_row = row().w_full().min_w(0.0).center_y();
        // Batch contiguous identically-styled cells into runs for crisp 60 fps rendering
        let mut col_idx = 0usize;
        while col_idx < draw_end {
            let cell = &grid_row[col_idx];
            let is_cursor = is_cursor_row && col_idx == snap.cursor.col as usize;
            if is_cursor {
                line_row = line_row.child(
                    el().px(1.0).fill(k.c.text_accent).child(
                        text(cell.ch.to_string())
                            .font(theme.ty_mono_code)
                            .color(default_bg),
                    ),
                );
                col_idx += 1;
                continue;
            }

            let style_key = cell_style_key(cell);
            let mut run = String::new();
            run.push(cell.ch);
            col_idx += 1;
            while col_idx < draw_end {
                let next_is_cursor = is_cursor_row && col_idx == snap.cursor.col as usize;
                if next_is_cursor || cell_style_key(&grid_row[col_idx]) != style_key {
                    break;
                }
                run.push(grid_row[col_idx].ch);
                col_idx += 1;
            }

            let mut fg = resolve_vt_color(cell.fg, default_fg);
            let mut bg = resolve_vt_color(cell.bg, default_bg);
            if cell.flags.inverse {
                std::mem::swap(&mut fg, &mut bg);
            }
            let mut txt = text(run)
                .font(theme.ty_mono_code)
                .color(fg)
                .selectable(true);
            if cell.flags.dim {
                txt = txt.opacity(0.65);
            }
            if cell.flags.underline {
                line_row = line_row.child(
                    col()
                        .fill(if bg != default_bg {
                            bg
                        } else {
                            Color::TRANSPARENT
                        })
                        .child(txt)
                        .child(el().w_full().h(1.0).fill(fg).a11y_hidden()),
                );
            } else if bg != default_bg {
                line_row = line_row.child(el().fill(bg).child(txt));
            } else {
                line_row = line_row.child(txt);
            }
        }
        rows_col = rows_col.child(line_row);
    }

    col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec { stick_bottom: true })
        .child(rows_col)
        .scroll_bar(k)
}

fn cell_style_key(c: &VtCell) -> (VtColor, VtColor, bool, bool, bool, bool) {
    (
        c.fg,
        c.bg,
        c.flags.bold,
        c.flags.dim,
        c.flags.underline,
        c.flags.inverse,
    )
}

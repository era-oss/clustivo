//! Embedded Terminal Cell-Grid Dock view (`F-08.1` – `F-08.4`):
//! - Raw VT100/xterm `on_key_capture` TTY forwarding (arrows, Tab, Ctrl+C/Ctrl+D, bracketed paste)
//! - Dynamic terminal resize (`ResizeTerminal`)
//! - Real Pod Container Picker (zero hardcoded `"app"`), `bash`/`sh`/`ash` shell selector
//! - `AttachPod` & `AttachEphemeralContainer` (`kubectl debug`) triggers
//! - Session tabs (Local `kubectl` Shell / Remote Pod `exec` / Node Debug Shell)

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::{VtCell, VtColor, VtGridSnapshot};
use rune::{Color, El, Icon, ScrollSpec, TextStyle, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::components::icon_btn::{IconChromeButton, IconChromeVariant};
use crate::components::status::{StatusGlyph, status_pill as ds_status_pill};
use crate::components::workbench::empty_state_with_action;
use crate::host::GuiHost;
use crate::state::{GuiAction, RbacPerm, extract_pod_containers};
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::{ViewRenderCtx, chip_pill, h_divider};

static ICON_TERM_CLOSE: Icon = Icon {
    name: "clustivo-term-close",
    view: 16.0,
    body: r#"<path d="M4.2 4.2L11.8 11.8M11.8 4.2L4.2 11.8" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" fill="none"/>"#,
};
static ICON_TERM_RESIZE: Icon = Icon {
    name: "clustivo-term-resize",
    view: 16.0,
    body: r#"<rect x="2.4" y="2.4" width="11.2" height="11.2" rx="1.6" stroke="currentColor" stroke-width="1.35" fill="none"/><path d="M8 2.4V13.6M2.4 8H13.6" stroke="currentColor" stroke-width="1.2" fill="none"/>"#,
};
static ICON_TERM_CLEAR: Icon = Icon {
    name: "clustivo-term-clear",
    view: 16.0,
    body: r#"<path d="M3 4.5H13M6 4.5V3H10V4.5M5 4.5L5.6 12.6C5.6 13.1 6 13.5 6.5 13.5H9.5C10 13.5 10.4 13.1 10.4 12.6L11 4.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};
static ICON_TERM_PROMPT: Icon = Icon {
    name: "clustivo-term-prompt",
    view: 16.0,
    body: r#"<rect x="2" y="2.6" width="12" height="10.8" rx="1.8" stroke="currentColor" stroke-width="1.35" fill="none"/><path d="M4.8 6.2L7.2 8.2L4.8 10.2M8.4 10.2H11.2" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: rune::theme::srgb_decode(r as f32 / 255.0),
        g: rune::theme::srgb_decode(g as f32 / 255.0),
        b: rune::theme::srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

fn ansi_256(idx: u8, dark: bool) -> Color {
    const ANSI16_DARK: [[u8; 3]; 16] = [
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
    const ANSI16_LIGHT: [[u8; 3]; 16] = [
        [15, 20, 30],   // 0: black
        [168, 20, 20],  // 1: red
        [14, 96, 46],   // 2: green
        [124, 64, 2],   // 3: yellow/amber
        [24, 68, 196],  // 4: blue
        [112, 26, 188], // 5: magenta
        [10, 96, 122],  // 6: cyan
        [44, 56, 74],   // 7: white/light-gray -> dark slate on light canvas
        [58, 70, 88],   // 8: bright black
        [176, 18, 30],  // 9: bright red
        [16, 102, 48],  // 10: bright green
        [130, 68, 4],   // 11: bright yellow
        [29, 78, 208],  // 12: bright blue
        [122, 30, 198], // 13: bright magenta
        [8, 100, 130],  // 14: bright cyan
        [12, 18, 32],   // 15: bright white -> deep ink on light canvas
    ];
    if idx < 16 {
        let [r, g, b] = if dark {
            ANSI16_DARK[idx as usize]
        } else {
            ANSI16_LIGHT[idx as usize]
        };
        return rgb(r, g, b);
    }
    if idx < 232 {
        let n = idx - 16;
        let r = n / 36;
        let g = (n % 36) / 6;
        let b = n % 6;
        let map = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
        let (rr, gg, bb) = (map(r), map(g), map(b));
        return if dark {
            rgb(rr, gg, bb)
        } else {
            // Darken very bright xterm-256 tones slightly so they remain readable on StudioLight
            rgb(rr.min(185), gg.min(185), bb.min(185))
        };
    }
    let gray = 8 + (idx - 232) * 10;
    let adjusted = if dark {
        gray
    } else {
        255u8.saturating_sub(gray)
    };
    rgb(adjusted, adjusted, adjusted)
}

fn resolve_vt_color(color: VtColor, default_fg: Color, default_bg: Color, dark: bool) -> Color {
    match color {
        VtColor::DefaultFg => default_fg,
        VtColor::DefaultBg => default_bg,
        VtColor::Indexed(idx) => ansi_256(idx, dark),
        VtColor::Rgb([r, g, b]) => rgb(r, g, b),
    }
}

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let term = &gui.terminal;

    let active_tab = term
        .active_session_id
        .as_ref()
        .and_then(|sid| term.sessions.iter().find(|sess| &sess.session_id == sid));
    let ctx_name = active_tab
        .and_then(|t| t.cluster_id.as_ref())
        .or(gui.active_cluster.as_ref())
        .map(|cid| gui.cluster_display_name(cid))
        .unwrap_or_else(|| "no-cluster".to_owned());
    let ns_name = active_tab
        .and_then(|t| t.namespace.clone())
        .or_else(|| gui.selected_single_namespace())
        .unwrap_or_else(|| "all".to_owned());
    let active_closed_reason = active_tab
        .and_then(|t| t.closed_reason.as_deref())
        .or(term.closed_reason.as_deref());

    // Resolve active Pod key (for Container Picker, Shell selector, Attach, and Ephemeral Debug)
    let target_pod_key = term
        .active_pod_key
        .clone()
        .or_else(|| gui.selected_key.clone().filter(|k| k.kind.kind == "Pod"))
        .or_else(|| gui.inspector.key.clone().filter(|k| k.kind.kind == "Pod"));

    let containers: Vec<String> = if !term.pod_containers.is_empty() {
        term.pod_containers.clone()
    } else if let Some(ref pk) = target_pod_key {
        extract_pod_containers(gui.find_record(pk), gui.inspector.raw_json.as_ref())
    } else {
        Vec::new()
    };

    // Session tab strip (Local kubectl Shell / Remote Pod exec / Node Debug Shell)
    let mut tab_strip = row()
        .w_full()
        .min_w(0.0)
        .px(spacing::MD)
        .py(spacing::SM)
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.layer_01);

    if term.sessions.is_empty() {
        tab_strip = tab_strip.child(chip_pill(tr(lang, "terminal.no_open_sessions"), theme));
    } else {
        for sess in &term.sessions {
            let active = term.active_session_id.as_ref() == Some(&sess.session_id);
            let sid = sess.session_id.clone();
            let close_sid = sess.session_id.clone();
            let close_key = format!("terminal-close-tab-{}", sess.session_id.0);
            tab_strip = tab_strip.child(
                row()
                    .key(format!("terminal-tab-{}", sess.session_id.0))
                    .gap(spacing::XS)
                    .pr(2.0)
                    .center_y()
                    .radius(radius::MD)
                    .fill(if active { k.c.layer_02 } else { k.c.bg_deep })
                    .border(
                        if theme.high_contrast && active {
                            1.5
                        } else {
                            1.0
                        },
                        if active {
                            k.c.border_focus
                        } else {
                            k.c.border_weak
                        },
                    )
                    .child(
                        Button::new(format!("[{}] {}", sess.kind_badge, sess.title))
                            .variant(if active {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Ghost
                            })
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectTerminalTab(sid.clone()));
                            })
                            .build(k),
                    )
                    .child(
                        IconChromeButton::new(
                            close_key,
                            &ICON_TERM_CLOSE,
                            tr(lang, "a11y.close_tab"),
                            theme,
                        )
                        .box_size(24.0)
                        .icon_size(14.0)
                        .variant(IconChromeVariant::Ghost)
                        .build(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CloseTerminalTab(close_sid.clone()));
                        }),
                    ),
            );
        }
    }

    let target_node_name: Option<String> = gui
        .selected_key
        .as_ref()
        .filter(|k| k.kind.kind == "Node")
        .or_else(|| gui.inspector.key.as_ref().filter(|k| k.kind.kind == "Node"))
        .map(|k| k.name.clone())
        .or_else(|| {
            gui.active_cluster_state()
                .and_then(|c| c.resources_by_kind.get("/v1/Node"))
                .and_then(|nodes| nodes.first().map(|n| n.key.name.clone()))
        });
    let active_cid = gui.active_cluster.as_ref();
    let node_debug_gate = gui
        .action_gate_reason(active_cid, RbacPerm::MutateWorkloads, true)
        .or_else(|| gui.action_gate_reason(active_cid, RbacPerm::ExecPods, true));
    let node_debug_disabled = target_node_name.is_none() || node_debug_gate.is_some();
    let node_debug_help = node_debug_gate
        .map(str::to_owned)
        .or_else(|| {
            target_node_name
                .as_ref()
                .map(|n| tr_fmt(lang, "terminal.node_tooltip", &[("node", n)]))
        })
        .unwrap_or_else(|| tr(lang, "terminal.no_nodes_available").to_owned());
    let node_debug_target_click = target_node_name.clone();

    tab_strip = tab_strip
        .child(spacer())
        .child(
            Button::new(tr(lang, "ai.ask_in_terminal"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(gui.active_cluster.is_none())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::OpenAiTerminal {
                            agent_id: None,
                            initial_prompt: None,
                        },
                    );
                })
                .build(k)
                .key("terminal-ask-ai-btn"),
        )
        .child(
            Button::new(tr(lang, "terminal.local_shell_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenLocalShell);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "terminal.node_debug_btn"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(node_debug_disabled)
                .help(node_debug_help)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    if let Some(ref node_name) = node_debug_target_click {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenNodeDebugShell {
                                node_name: node_name.clone(),
                            },
                        );
                    }
                })
                .build(k)
                .key("terminal-node-debug-btn"),
        );

    // Container Picker + bash/sh/ash Shell Selector + Attach + Ephemeral Debug + Resize + Raw TTY
    let size_badge = term
        .snapshot
        .as_ref()
        .map(|s| format!("{}x{}", s.size.cols, s.size.rows))
        .unwrap_or_else(|| format!("{}x{}", term.cols, term.rows));

    let (state_label, state_glyph, state_colors) = if active_closed_reason.is_some() {
        (
            tr(lang, "terminal.state_closed"),
            StatusGlyph::Square,
            theme.k8s.neutral,
        )
    } else if term.snapshot.is_some() {
        (
            tr(lang, "terminal.state_live"),
            StatusGlyph::CircleFilled,
            theme.k8s.running,
        )
    } else {
        (
            tr(lang, "terminal.state_idle"),
            StatusGlyph::CircleDashed,
            theme.k8s.neutral,
        )
    };

    let mut status_bar = row()
        .w_full()
        .min_w(0.0)
        .px(spacing::MD)
        .py(spacing::SM)
        .gap(5.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .fill(k.c.bg_deep)
        .child(ds_status_pill(
            state_label,
            state_glyph,
            state_colors,
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(lang, "terminal.ctx_chip", &[("ctx", &ctx_name)]),
            theme,
        ))
        .child(chip_pill(
            &tr_fmt(lang, "terminal.ns_chip", &[("ns", &ns_name)]),
            theme,
        ))
        .child(
            Button::new(if term.raw_tty_mode {
                tr(lang, "terminal.raw_tty_on")
            } else {
                tr(lang, "terminal.raw_tty")
            })
            .variant(if term.raw_tty_mode {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Ghost
            })
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleTerminalRawTty);
            })
            .build(k)
            .key("terminal-raw-tty-btn"),
        );

    // Real Pod Container Picker (from Pod spec — zero hardcoded `"app"`)
    if !containers.is_empty() {
        status_bar = status_bar.child(
            text(tr(lang, "terminal.container_label"))
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
        for c_name in &containers {
            let active = term.selected_container.as_deref() == Some(c_name.as_str());
            let c_click = c_name.clone();
            status_bar = status_bar.child(
                Button::new(c_name.clone())
                    .variant(if active {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectTerminalContainer(c_click.clone()));
                    })
                    .build(k),
            );
        }
    }

    // Shell selector: bash / sh / ash
    for sh in ["bash", "sh", "ash"] {
        let active = term.selected_shell == sh;
        let sh_str = sh.to_owned();
        status_bar = status_bar.child(
            Button::new(sh)
                .variant(if active {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectTerminalShell(sh_str.clone()));
                })
                .build(k),
        );
    }

    if let Some(pk) = target_pod_key {
        let exec_gate = gui.action_gate_reason(Some(&pk.cluster_id), RbacPerm::ExecPods, true);
        let debug_gate = exec_gate.or_else(|| {
            gui.action_gate_reason(Some(&pk.cluster_id), RbacPerm::MutateWorkloads, true)
        });
        let pk_exec = pk.clone();
        let pk_attach = pk.clone();
        let pk_debug = pk;
        status_bar = status_bar
            .child(
                Button::new(tr(lang, "action.exec"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some())
                    .help(exec_gate.unwrap_or(tr(lang, "action.exec")))
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenTerminalForPod {
                                key: pk_exec.clone(),
                            },
                        );
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "action.attach_pod"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(exec_gate.is_some())
                    .help(exec_gate.unwrap_or(tr(lang, "action.attach_pod")))
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::AttachPodTerminal {
                                key: pk_attach.clone(),
                            },
                        );
                    })
                    .build(k),
            )
            .child(
                Button::new(tr(lang, "action.debug_ephemeral"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(debug_gate.is_some())
                    .help(debug_gate.unwrap_or(tr(lang, "action.debug_ephemeral")))
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::AttachDebugContainer {
                                key: pk_debug.clone(),
                            },
                        );
                    })
                    .build(k),
            );
    }

    // Dynamic Resize presets + Ctrl+C / Ctrl+D / Clear
    let next_size = match term.cols {
        0..=99 => (120u16, 32u16),
        100..=139 => (160u16, 42u16),
        _ => (80u16, 24u16),
    };
    status_bar = status_bar
        .child(spacer())
        .child(chip_pill(&size_badge, theme))
        .child(
            IconChromeButton::new(
                "terminal-resize-btn",
                &ICON_TERM_RESIZE,
                tr_fmt(lang, "terminal.resize_a11y", &[("size", &size_badge)]),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Outline)
            .tooltip(tr_fmt(
                lang,
                "terminal.resize_tooltip",
                &[
                    ("cols", &next_size.0.to_string()),
                    ("rows", &next_size.1.to_string()),
                ],
            ))
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::ResizeTerminal {
                        cols: next_size.0,
                        rows: next_size.1,
                    },
                );
            }),
        )
        .child(
            Button::new("Ctrl+C")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SendTerminalControl(0x03));
                })
                .build(k),
        )
        .child(
            Button::new("Ctrl+D")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SendTerminalControl(0x04));
                })
                .build(k),
        )
        .child(
            IconChromeButton::new(
                "terminal-clear-btn",
                &ICON_TERM_CLEAR,
                tr(lang, "logs.clear"),
                theme,
            )
            .box_size(24.0)
            .icon_size(14.0)
            .variant(IconChromeVariant::Ghost)
            .build(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ClearTerminalView);
            }),
        );

    let screen = if let Some(snap) = &term.snapshot {
        render_cell_grid(snap, theme)
    } else {
        empty_state_with_action(
            Some(&ICON_TERM_PROMPT),
            tr(lang, "terminal.empty_title"),
            tr(lang, "terminal.empty_detail"),
            Some(tr(lang, "terminal.local_shell_btn")),
            theme,
            Some(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::OpenLocalShell);
            }),
        )
    };

    let cmd_input = TextInput::new(&gui.widgets.terminal_input_edit)
        .placeholder(if term.raw_tty_mode {
            tr(lang, "terminal.input_placeholder_raw")
        } else {
            tr(lang, "terminal.input_placeholder_line")
        })
        .label(tr(lang, "terminal.command_label"))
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

    let mut rows_col = col().w_full().min_w(0.0).padding(8.0).fill(default_bg);

    let row_height = theme.ty_mono_code.line_height.max(14.0);
    for (row_idx, grid_row) in snap.rows().enumerate() {
        let is_cursor_row = snap.cursor.visible && row_idx == snap.cursor.row as usize;
        let last_non_space = grid_row
            .iter()
            .rposition(|c| c.ch != ' ' || c.bg != VtColor::DefaultBg || c.flags.inverse());
        let draw_end = match last_non_space {
            Some(pos) => (pos + 1).max(if is_cursor_row {
                snap.cursor.col as usize + 1
            } else {
                0
            }),
            None if is_cursor_row => snap.cursor.col as usize + 1,
            None => {
                // Preserve empty rows with fixed line height so full-screen TUIs never collapse (`T4-27`).
                rows_col = rows_col.child(el().w_full().h(row_height).shrink_by(0.0).a11y_hidden());
                continue;
            }
        }
        .min(grid_row.len());

        let mut line_row = row().w_full().min_w(0.0).min_h(row_height).center_y();
        let mut col_idx = 0usize;
        while col_idx < draw_end {
            let cell = &grid_row[col_idx];
            let is_cursor = is_cursor_row && col_idx == snap.cursor.col as usize;
            if cell.flags.wide_char_spacer() && !is_cursor {
                // Skip trailing placeholder cell of double-width CJK/emoji glyphs (`#62` #15).
                col_idx += 1;
                continue;
            }
            if is_cursor {
                let mut ch_buf = [0u8; 4];
                let ch_str = cell.ch.encode_utf8(&mut ch_buf);
                line_row = line_row.child(
                    el().fill(k.c.text_accent)
                        .child(text(ch_str).font(theme.ty_mono_code).color(default_bg)),
                );
                col_idx += 1;
                continue;
            }

            let style_key = cell_style_key(cell);
            let mut run = String::with_capacity(16);
            run.push(cell.ch);
            col_idx += 1;
            while col_idx < draw_end {
                let next_cell = &grid_row[col_idx];
                let next_is_cursor = is_cursor_row && col_idx == snap.cursor.col as usize;
                if next_is_cursor
                    || next_cell.flags.wide_char_spacer()
                    || cell_style_key(next_cell) != style_key
                {
                    break;
                }
                run.push(next_cell.ch);
                col_idx += 1;
            }

            let mut fg = resolve_vt_color(cell.fg, default_fg, default_bg, theme.dark);
            let mut bg = resolve_vt_color(cell.bg, default_fg, default_bg, theme.dark);
            if cell.flags.inverse() {
                std::mem::swap(&mut fg, &mut bg);
            }
            let span_font = if cell.flags.bold() || cell.flags.italic() {
                TextStyle {
                    weight: if cell.flags.bold() {
                        700.0
                    } else {
                        theme.ty_mono_code.weight
                    },
                    italic: cell.flags.italic(),
                    ..theme.ty_mono_code
                }
            } else {
                theme.ty_mono_code
            };
            let mut txt = text(run).font(span_font).color(fg).selectable(true);
            if cell.flags.dim() {
                txt = txt.opacity(0.65);
            }
            if cell.flags.underline() {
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

fn cell_style_key(c: &VtCell) -> (VtColor, VtColor, bool, bool, bool, bool, bool, bool) {
    (
        c.fg,
        c.bg,
        c.flags.bold(),
        c.flags.italic(),
        c.flags.dim(),
        c.flags.underline(),
        c.flags.inverse(),
        c.flags.wide_char(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::contrast_ratio;
    use clustivo_types::ThemeKind;

    #[test]
    fn studio_light_ansi_palette_is_readable_on_light_terminal_canvas() {
        let light = ClustivoTheme::resolve(ThemeKind::StudioLight, false);
        let bg = light.kit.c.bg_deep;
        for idx in 0..16u8 {
            let fg = ansi_256(idx, false);
            let ratio = contrast_ratio(fg, bg);
            assert!(
                ratio >= 4.5,
                "StudioLight ANSI color {idx} contrast {ratio:.2}:1 is too low on light canvas (need >= 4.5:1)"
            );
        }
    }
}

//! Multi-Pod Stern-Style Streaming Logs Dock view (Track F upgradeable module).

use clustivo_i18n::{tr, tr_fmt};
use clustivo_types::LogSeverity;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, chip_pill, empty_state, h_divider};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let logs = &gui.logs;

    let search = TextInput::new(&gui.widgets.log_search_edit)
        .placeholder("Filter log lines…")
        .label("Log Search")
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.log_search_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.log_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetLogSearch(val));
        })
        .build(k)
        .w(200.0);

    let mut toolbar = row()
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(6.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .fill(k.c.layer_01)
        .child(
            text(if logs.target_label.is_empty() {
                tr(lang, "nav.logs").to_owned()
            } else {
                format!("Logs: {}", logs.target_label)
            })
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate()
            .shrink()
            .min_w(0.0),
        );

    if logs.total_matching_pods > 0 {
        let cap = tr_fmt(
            lang,
            "logs.streams_capped",
            &[
                ("active", &logs.active_pod_count.to_string()),
                ("total", &logs.total_matching_pods.to_string()),
            ],
        );
        toolbar = toolbar.child(chip_pill(&cap, theme));
    }

    toolbar = toolbar
        .child(spacer())
        .child(search)
        .child(
            Button::new(tr(lang, "logs.follow"))
                .variant(if logs.follow {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogFollow);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "logs.timestamps"))
                .variant(if logs.timestamps {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogTimestamps);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "logs.wrap"))
                .variant(if logs.wrap {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleLogWrap);
                })
                .build(k),
        );

    let query = logs.search_query.trim().to_ascii_lowercase();
    let mut lines_col = col().w_full().min_w(0.0).padding(8.0).gap(2.0);
    let mut shown = 0usize;
    for line in logs.lines.iter().rev().take(250).rev() {
        if !query.is_empty()
            && !line.plain_text.to_ascii_lowercase().contains(&query)
            && !line.pod_name.to_ascii_lowercase().contains(&query)
        {
            continue;
        }
        shown += 1;
        let pod_color = theme.pod_colors[(line.pod_color_index as usize) % theme.pod_colors.len()];
        let msg_color = match line.severity {
            LogSeverity::Error | LogSeverity::Fatal => theme.k8s.failed.fg,
            LogSeverity::Warn => theme.k8s.pending.fg,
            LogSeverity::Debug | LogSeverity::Trace => k.c.text_muted,
            LogSeverity::Info => k.c.text_base,
        };
        let mut msg_el = text(line.plain_text.clone())
            .font(theme.ty_mono_code)
            .color(msg_color)
            .selectable(true);
        if logs.wrap {
            msg_el = msg_el.wrap().grow(1.0).min_w(0.0);
        } else {
            msg_el = msg_el.truncate().grow(1.0).min_w(0.0);
        }

        let mut r = row().w_full().min_w(0.0).gap(8.0).center_y();
        if logs.timestamps
            && let Some(ts) = &line.timestamp_rfc3339
        {
            r = r.child(
                text(ts.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_faint),
            );
        }
        r = r
            .child(
                text(format!("[{}/{}]", line.pod_name, line.container_name))
                    .font(theme.ty_mono_num)
                    .color(pod_color)
                    .shrink()
                    .min_w(0.0),
            )
            .child(msg_el);
        lines_col = lines_col.child(r);
    }

    let body = if shown == 0 {
        empty_state(
            "No Active Log Lines",
            "Press `l` on any Pod or Deployment (or click Stream Logs) to tail multi-pod logs here.",
            theme,
        )
    } else {
        col()
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: logs.follow,
            })
            .child(lines_col)
            .scroll_bar(k)
    };

    col()
        .key("logs-dock-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .child(toolbar)
        .child(h_divider(k.c.border_weak))
        .child(body)
}

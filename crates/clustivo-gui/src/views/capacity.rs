//! Unified Resource Capacity Matrix (`:cap` / `kube-capacity`, Track F upgradeable module).

use clustivo_i18n::{format_bytes, format_millicores, tr};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, chip_pill, empty_state, status_pill, view_header};

pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let refresh_btn = Button::new(tr(lang, "shell.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshCapacity);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(10.0)
        .child(view_header(
            tr(lang, "nav.capacity"),
            "Cluster -> Node Pool -> Node -> Pod -> Container requests, limits & live usage",
            Some(refresh_btn),
            theme,
        ));

    if gui.capacity_rows.is_empty() {
        return content.child(empty_state(
            "Capacity Matrix Not Computed",
            "Click Refresh or press `:cap` to compute cluster resource headroom.",
            theme,
        ));
    }

    for cap in &gui.capacity_rows {
        let indent = (cap.depth as f32 * 16.0).min(80.0);
        let cpu_req = format_millicores(lang, cap.cpu_request_m);
        let cpu_lim = format_millicores(lang, cap.cpu_limit_m);
        let mem_req = format_bytes(lang, cap.mem_request_bytes);
        let mem_lim = format_bytes(lang, cap.mem_limit_bytes);

        let mut r = row()
            .w_full()
            .min_w(0.0)
            .pl(indent + 8.0)
            .pr(8.0)
            .py(6.0)
            .gap(8.0)
            .center_y()
            .child(chip_pill(&format!("{:?}", cap.level), theme))
            .child(
                text(cap.name.clone())
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(spacer())
            .child(
                text(format!("CPU {cpu_req}/{cpu_lim}"))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted),
            )
            .child(
                text(format!("Mem {mem_req}/{mem_lim}"))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted),
            );
        if cap.oom_risk_warning {
            r = r.child(status_pill("OOM Risk", theme.k8s.failed, theme));
        } else if cap.overprovisioned_warning {
            r = r.child(status_pill("Overprovisioned", theme.k8s.pending, theme));
        }
        content = content.child(card_shell(theme).padding(4.0).child(r));
    }

    col()
        .key("capacity-view")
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

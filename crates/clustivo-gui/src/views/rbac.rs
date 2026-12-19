//! RBAC Subject Tree & Effective Permissions Explorer (`:rbac`, Track F upgradeable module).

use clustivo_i18n::tr;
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
            dispatch(s, tx, GuiAction::RefreshRbac);
        })
        .build(k);

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(view_header(
            tr(lang, "nav.rbac"),
            "Subjects (Users / Groups / ServiceAccounts) -> Bindings -> Roles -> Rules",
            Some(refresh_btn),
            theme,
        ));

    let Some(tree) = gui
        .active_cluster_state()
        .and_then(|c| c.rbac_tree.as_ref())
    else {
        return content.child(empty_state(
            "RBAC Subject Tree Not Loaded",
            "Click Refresh or press `:rbac` to evaluate effective permissions.",
            theme,
        ));
    };

    for subj in &tree.subjects {
        let mut card = card_shell(theme).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(chip_pill(&format!("{:?}", subj.kind), theme))
                .child(
                    text(match &subj.namespace {
                        Some(ns) => format!("{ns}/{}", subj.name),
                        None => subj.name.clone(),
                    })
                    .font(theme.ty_mono_num)
                    .color(k.c.text_base)
                    .truncate()
                    .grow(1.0)
                    .min_w(0.0),
                )
                .child(spacer())
                .child(if subj.has_cluster_admin {
                    status_pill("cluster-admin", theme.k8s.failed, theme)
                } else {
                    chip_pill(&format!("{} bindings", subj.bindings.len()), theme)
                }),
        );

        for binding in &subj.bindings {
            card = card.child(
                text(format!(
                    "↳ {} -> {} ({})",
                    binding.binding_name, binding.role_name, binding.role_kind
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        }
        content = content.child(card);
    }

    col()
        .key("rbac-view")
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

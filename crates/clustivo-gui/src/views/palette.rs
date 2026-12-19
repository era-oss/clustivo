//! Complete Track E Overlay Modals: Command Palette (`:` / `Ctrl+K`),
//! Production Typed-Name Confirmation Modal (`SafetyGuard`), Keyboard Shortcuts Cheat Sheet (`?`),
//! Toast Notifications Stack, and Linux in-window menu fallbacks.

use clustivo_i18n::tr;
use rune::{
    El, FieldMenuRequest, PopupEntry, PopupMenuRequest, ScrollSpec, Tx, col, el, row, spacer, text,
};
use rune_kit::{Button, ButtonVariant, ControlSize, Keybind, Menu, MenuItem, ScrollBar, TextInput};

use crate::host::GuiHost;
use crate::state::{GuiAction, GuiToastLevel, PaletteMode};
use crate::views::{ViewRenderCtx, chip_pill, h_divider, status_pill};

/// Linux in-window popup/field menu callback bundle.
pub struct OverlayMenuHooks<'a, S: 'static> {
    pub popup_menu: Option<&'a PopupMenuRequest>,
    pub field_menu: Option<&'a FieldMenuRequest>,
    pub on_close_popup: fn(&mut S, Option<&str>, &mut Tx),
    pub on_close_field: fn(&mut S, Option<&str>, &mut Tx),
}

/// Mounts all active global overlays into `layer` (passed to `rune_kit::root`).
pub fn mount_overlays<S: GuiHost>(
    ctx: &ViewRenderCtx<'_, S>,
    menus: OverlayMenuHooks<'_, S>,
    layer: &mut Vec<El>,
) {
    mount_command_palette(ctx, layer);
    mount_confirm_modal(ctx, layer);
    mount_shortcuts_modal(ctx, layer);
    mount_toasts(ctx, layer);

    if let Some(req) = menus.popup_menu {
        Menu::from_popup_menu("linux-popup-menu", req, menus.on_close_popup)
            .build(&ctx.theme.kit, layer);
    }
    if let Some(req) = menus.field_menu {
        build_field_menu(req, &ctx.theme.kit, menus.on_close_field, layer);
    }
}

fn build_field_menu<S: 'static>(
    req: &FieldMenuRequest,
    kit: &rune_kit::Kit,
    on_resolve: fn(&mut S, Option<&str>, &mut Tx),
    layer: &mut Vec<El>,
) {
    let p = req.point();
    let mut menu = Menu::new("linux-field-menu")
        .open(true)
        .at(p.x, p.y)
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            on_resolve(s, None, tx);
        });
    for entry in req.menu().entries() {
        match entry {
            PopupEntry::Separator => {
                menu = menu.separator();
            }
            PopupEntry::Item(item) => {
                let id = item.id().to_owned();
                let mut row_item = MenuItem::new(item.title())
                    .key(format!("linux-field-item-{id}"))
                    .disabled(!item.is_enabled())
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        on_resolve(s, Some(&id), tx);
                    });
                if item.is_checked() {
                    row_item = row_item.checked(true);
                }
                menu = menu.item(row_item);
            }
            _ => {}
        }
    }
    let _ = menu.build(kit, layer);
}

fn mount_command_palette<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    let Some(mode) = ctx.gui.palette_mode else {
        return;
    };
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let items = ctx.gui.palette_items();
    let selected_idx = ctx
        .gui
        .palette_selected_idx
        .min(items.len().saturating_sub(1));

    let placeholder = match mode {
        PaletteMode::K9sCommand => tr(lang, "shell.command_mode_placeholder"),
        PaletteMode::CommandPalette => tr(lang, "shell.command_palette_placeholder"),
    };
    let title = match mode {
        PaletteMode::K9sCommand => "k9s Command Mode (`:`)",
        PaletteMode::CommandPalette => tr(lang, "shell.command_palette"),
    };

    let input = TextInput::new(&ctx.gui.widgets.palette_edit)
        .placeholder(placeholder)
        .label(title)
        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.palette_edit)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.palette_edit.text.clone();
            dispatch(s, tx, GuiAction::SetPaletteQuery(val));
        })
        .on_submit(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ExecutePaletteSelected);
        })
        .build(k)
        .key("command-palette-input")
        .w_full();

    let mut list = col().w_full().min_w(0.0).gap(2.0).padding(6.0);
    for (idx, item) in items.iter().take(14).enumerate() {
        let is_sel = idx == selected_idx;
        let action = item.action.clone();
        let mut row_el = row()
            .key(format!("palette-item-{}", item.id))
            .role("button")
            .label(item.title.clone())
            .w_full()
            .min_w(0.0)
            .px(10.0)
            .py(7.0)
            .gap(8.0)
            .center_y()
            .radius(6.0)
            .fill(if is_sel { k.c.layer_02 } else { k.c.layer_01 })
            .border(
                1.0,
                if is_sel {
                    k.c.text_accent
                } else {
                    rune::Color::TRANSPARENT
                },
            )
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ClosePalette);
                dispatch(s, tx, action.clone());
            })
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(1.0)
                    .child(
                        text(item.title.clone())
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(item.subtitle.clone())
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            )
            .child(chip_pill(&item.badge, theme));

        if let Some(sc) = &item.shortcut {
            row_el = row_el.child(Keybind::new(&[sc.as_str()]).build(k));
        }
        list = list.child(row_el);
    }

    if items.is_empty() {
        list = list.child(
            text("No matching commands. Press Enter to run raw `:command`.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .padding(12.0),
        );
    }

    let card = col()
        .key("command-palette-modal")
        .role("dialog")
        .label(title)
        .w(580.0)
        .max_w(620.0)
        .h(440.0)
        .radius(10.0)
        .fill(theme.surface_glass)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_strong)
        .modal(true, |s: &mut S| {
            let gui = s.gui_mut();
            gui.palette_mode = None;
            gui.palette_query.clear();
        })
        .modal_click_outside(true)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .px(14.0)
                .py(10.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(title)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(spacer())
                .child(Keybind::new(&["Esc"]).build(k)),
        )
        .child(h_divider(k.c.border_weak))
        .child(col().w_full().px(12.0).py(8.0).child(input))
        .child(h_divider(k.c.border_muted))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec { stick_bottom: false })
                .child(list)
                .scroll_bar(k),
        )
        .child(h_divider(k.c.border_muted))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .px(12.0)
                .py(6.0)
                .gap(12.0)
                .center_y()
                .child(
                    text("Aliases: :po :deploy :svc :ing :cm :sec :no :ns :ev :helm :xray :map :pulse :san :cap :rbac :net :pf :ro")
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );

    let card = k.elevate(card, &k.elevation.overlay);
    layer.push(
        el().key("command-palette-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .a11y_hidden(),
    );
    layer.push(
        col()
            .key("command-palette-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .pt(68.0)
            .items_center()
            .child(card),
    );
}

fn mount_confirm_modal<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    let Some(modal) = &ctx.gui.confirm_modal else {
        return;
    };
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let can_confirm = modal.can_confirm();

    let mut card = col()
        .key("confirm-safety-modal")
        .role("dialog")
        .label(modal.title.clone())
        .w(480.0)
        .max_w(520.0)
        .padding(16.0)
        .gap(12.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(
            1.5,
            if modal.is_production {
                theme.k8s.prod_lock.fg
            } else {
                k.c.border_strong
            },
        )
        .modal(true, |s: &mut S| {
            s.gui_mut().confirm_modal = None;
        })
        .modal_click_outside(true)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(modal.title.clone())
                        .font(theme.ty_section)
                        .color(if modal.is_production {
                            theme.k8s.prod_lock.fg
                        } else {
                            k.c.text_base
                        })
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(if modal.is_production {
                    status_pill(tr(lang, "shell.prod_badge"), theme.k8s.prod_lock, theme)
                } else {
                    chip_pill("SafetyGuard", theme)
                }),
        )
        .child(
            text(modal.message.clone())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );

    if let Some(expected) = &modal.requires_typed_name {
        let confirm_input = TextInput::new(&ctx.gui.widgets.confirm_input_edit)
            .placeholder(format!("Type `{expected}`"))
            .label("Confirmation resource name")
            .on_edit(|s: &mut S| &mut s.gui_mut().widgets.confirm_input_edit)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let val = s.gui().widgets.confirm_input_edit.text.clone();
                dispatch(s, tx, GuiAction::SetConfirmInput(val));
            })
            .on_submit(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SubmitConfirmModal);
            })
            .build(k)
            .key("confirm-typed-name-input")
            .w_full();
        card = card.child(confirm_input);
    }

    card = card.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(spacer())
            .child(
                Button::new(tr(lang, "action.cancel"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissConfirmModal);
                    })
                    .build(k)
                    .key("confirm-cancel-btn"),
            )
            .child(
                Button::new(tr(lang, "action.confirm"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(!can_confirm)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SubmitConfirmModal);
                    })
                    .build(k)
                    .key("confirm-submit-btn"),
            ),
    );

    let card = k.elevate(card, &k.elevation.overlay);
    layer.push(
        el().key("confirm-modal-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .a11y_hidden(),
    );
    layer.push(
        col()
            .key("confirm-modal-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .center()
            .child(card),
    );
}

fn mount_shortcuts_modal<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    if !ctx.gui.shortcuts_help_open {
        return;
    }
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let pairs: &[(&str, &str)] = &[
        ("Ctrl/Cmd+K", "Global Fuzzy Command Palette"),
        (
            ":",
            "k9s Command Mode (:po, :deploy, :helm, :map, :san, :pf, :ro)",
        ),
        ("/ or Ctrl+F", "Focus Property Filter DSL bar"),
        ("Ctrl+Z", "Toggle Error Zoom (hide Healthy resources)"),
        ("Ctrl/Cmd+B", "Toggle Sidebar Navigation"),
        (
            "Ctrl/Cmd+J",
            "Toggle Bottom Dock (Logs / Terminal / PortForwards)",
        ),
        ("Ctrl/Cmd+1..9", "Switch Hotbar Cluster #1..#9"),
        ("j / k", "Move resource selection down / up"),
        (
            "Enter / d",
            "Open Right Inspector Drawer (Overview / Triage)",
        ),
        ("y", "Open Live YAML tab in Inspector"),
        ("l / p", "Stream Logs / Previous Terminated Container Logs"),
        ("s / f", "Exec Pod Shell / Start Port-Forward"),
        ("x", "Toggle Secret Decode / Mask"),
        ("Ctrl+D / Ctrl+K", "Delete / Force Delete (SafetyGuard)"),
        ("Esc", "Close overlay / Inspector / clear filter"),
    ];

    let mut rows = col().w_full().min_w(0.0).gap(6.0);
    for (keys, desc) in pairs {
        rows = rows.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .center_y()
                .child(Keybind::new(&[keys]).build(k))
                .child(
                    text(*desc)
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }

    let card = col()
        .key("shortcuts-help-modal")
        .role("dialog")
        .label(tr(lang, "shell.shortcuts_title"))
        .w(540.0)
        .max_w(580.0)
        .padding(16.0)
        .gap(12.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_strong)
        .modal(true, |s: &mut S| {
            s.gui_mut().shortcuts_help_open = false;
        })
        .modal_click_outside(true)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .child(
                    text(tr(lang, "shell.shortcuts_title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "action.close"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleShortcutsHelp);
                        })
                        .build(k),
                ),
        )
        .child(h_divider(k.c.border_weak))
        .child(rows);

    let card = k.elevate(card, &k.elevation.overlay);
    layer.push(
        el().key("shortcuts-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .a11y_hidden(),
    );
    layer.push(
        col()
            .key("shortcuts-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .center()
            .child(card),
    );
}

fn mount_toasts<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    if ctx.gui.toasts.is_empty() {
        return;
    }
    let theme = ctx.theme;
    let k = &theme.kit;
    let dispatch = ctx.dispatch;

    let mut stack = col().key("toast-stack").w(340.0).gap(8.0);

    for toast in ctx.gui.toasts.iter().rev().take(3) {
        let colors = match toast.level {
            GuiToastLevel::Success => theme.k8s.running,
            GuiToastLevel::Info => k.c.info,
            GuiToastLevel::Warn => theme.k8s.pending,
            GuiToastLevel::Error => theme.k8s.failed,
        };
        let tid = toast.id;
        let toast_card = row()
            .key(format!("toast-{tid}"))
            .role("status")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(9.0)
            .gap(8.0)
            .center_y()
            .radius(8.0)
            .fill(k.c.layer_01)
            .border(1.0, colors.border)
            .child(
                el().size(8.0, 8.0)
                    .radius(4.0)
                    .fill(colors.fg)
                    .a11y_hidden(),
            )
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(toast.source.clone())
                            .font(k.ty.small_medium)
                            .color(colors.fg)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        text(toast.message.clone())
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            )
            .child(
                Button::new("×")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissToast(tid));
                    })
                    .build(k),
            );
        stack = stack.child(k.elevate(toast_card, &k.elevation.overlay));
    }

    layer.push(stack.pin(None, None, Some(16.0), Some(38.0)));
}

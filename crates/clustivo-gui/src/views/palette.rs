//! Complete Track E Overlay Modals: Command Palette (`:` / `Ctrl+K`),
//! Production Typed-Name Confirmation Modal (`SafetyGuard`), Keyboard Shortcuts Cheat Sheet (`?`),
//! Toast Notifications Stack, and Linux in-window menu fallbacks.

use clustivo_i18n::{format_bytes, tr, tr_fmt};
use clustivo_types::{ClusterConnectionState, UpdateChannel, UpdateStage, UpdateState};
use rune::{
    El, FieldMenuRequest, PopupEntry, PopupMenuRequest, ScrollSpec, Tx, col, el, row, spacer, text,
};
use rune_kit::{
    Button, ButtonVariant, ControlSize, Keybind, Markdown, Menu, MenuItem, Progress, ScrollBar,
    TextInput,
};

use crate::host::GuiHost;
use crate::state::{GuiAction, GuiToastLevel, PaletteMode};
use crate::views::{ViewRenderCtx, chip_pill, h_divider, kv_row, status_pill};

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
    mount_update_modal(ctx, layer);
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

const PALETTE_VISIBLE_WINDOW: usize = 14;

/// Computes the sliding viewport window centered/scrolled around `selected_idx`
/// so navigating past item 14 keeps the active row visible & highlighted (`GUI-20`).
#[must_use]
pub fn palette_visible_range(
    total: usize,
    selected_idx: usize,
    window: usize,
) -> std::ops::Range<usize> {
    if total == 0 || window == 0 {
        return 0..0;
    }
    if total <= window {
        return 0..total;
    }
    let clamped_sel = selected_idx.min(total - 1);
    let half = window / 2;
    let start = clamped_sel.saturating_sub(half).min(total - window);
    start..(start + window)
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
        PaletteMode::K9sCommand => "k9s Command Mode (:)",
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

    let visible_range = palette_visible_range(items.len(), selected_idx, PALETTE_VISIBLE_WINDOW);
    let mut list = col().w_full().min_w(0.0).gap(2.0).padding(6.0);
    for idx in visible_range {
        let item = &items[idx];
        let is_sel = idx == selected_idx;
        let action = item.action.clone();
        let item_id = item.id.clone();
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
                s.gui_mut().palette_history.record_palette_id(&item_id);
                dispatch(s, tx, GuiAction::ClosePalette);
                dispatch(s, tx, action.clone());
            });

        // T4-59: Live connection status dot on cluster rows
        if let GuiAction::SelectCluster(cid) = &item.action {
            let dot_color =
                ctx.gui
                    .clusters
                    .get(cid)
                    .map(|cs| match &cs.entry.connection_state {
                        ClusterConnectionState::Connected => theme.k8s.running.fg,
                        ClusterConnectionState::Connecting => theme.k8s.pending.fg,
                        ClusterConnectionState::SignInNeeded(_)
                        | ClusterConnectionState::Error(_) => theme.k8s.failed.fg,
                        ClusterConnectionState::Disconnected => theme.k8s.neutral.fg,
                    })
                    .unwrap_or(theme.k8s.neutral.fg);
            row_el = row_el.child(
                el().size(8.0, 8.0)
                    .radius(4.0)
                    .fill(dot_color)
                    .a11y_hidden(),
            );
        }

        row_el = row_el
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

    let syntax_hint = crate::command_parser::syntax_hint_for_input(
        &ctx.gui.palette_query,
        mode == PaletteMode::K9sCommand,
    );
    let mut input_block = col()
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(8.0)
        .gap(4.0)
        .child(input);
    if let Some(hint) = syntax_hint {
        input_block = input_block.child(
            text(hint)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    let card = col()
        .key("command-palette-modal")
        .role("dialog")
        .label(title)
        .w(580.0)
        .max_w(620.0)
        .h(460.0)
        .max_h(520.0)
        .radius(10.0)
        .fill(theme.surface_glass)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_strong)
        .modal(true, |s: &mut S| {
            let gui = s.gui_mut();
            gui.palette_mode = None;
            gui.palette_query.clear();
            gui.palette_history.reset_cursor();
            gui.maybe_flush_pending_update_modal();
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
        .child(input_block)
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
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .child(
                    text("↑/↓ navigate & history · Enter run · Prefixes: > actions  @ clusters  # ns  ! plugins · :po -A /regex · :logs · :pf · :scale")
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full()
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
            let gui = s.gui_mut();
            gui.confirm_modal = None;
            gui.maybe_flush_pending_update_modal();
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

    let sections: &[(&str, &[(&str, &str)])] = &[
        (
            "Navigation & Command Palette",
            &[
                ("Ctrl/Cmd+K", "Global Fuzzy Command Palette"),
                (
                    "Ctrl/Cmd+Shift+F / :find",
                    "Cross-Cluster Global Search (F-20.8)",
                ),
                (
                    ":",
                    "k9s Command Mode (:po, :deploy, :helm, :map, :san, :pf, :errors, :ro)",
                ),
                ("/ or Ctrl+F", "Focus Property Filter DSL bar"),
                ("Ctrl/Cmd+B", "Toggle Sidebar Navigation"),
                (
                    "Ctrl/Cmd+J",
                    "Toggle Bottom Dock (Logs / Terminal / PortForwards)",
                ),
                ("Ctrl/Cmd+1..9", "Switch Hotbar Cluster #1..#9"),
                ("- / _", "Switch Previous Namespace / Previous Context"),
                ("?", "Toggle Keyboard Shortcuts Cheat Sheet"),
                ("Esc", "Close overlay / Inspector / clear filter"),
            ],
        ),
        (
            "Workloads, YAML & Inspector",
            &[
                ("j / k", "Move resource selection down / up"),
                (
                    "Enter / d",
                    "Open Right Inspector Drawer (Overview / Triage)",
                ),
                ("y / e", "Open Live YAML / Open YAML in Edit Mode"),
                ("l / p", "Stream Logs / Previous Terminated Container Logs"),
                ("s / f", "Exec Pod Shell / Start Port-Forward"),
                ("x", "Toggle Secret Decode / Mask"),
                (
                    "Ctrl+Shift+Z / Alt+Z",
                    "Toggle Error Zoom (hide Healthy resources)",
                ),
                (
                    "Ctrl+D / Ctrl+Shift+D",
                    "Delete / Force Delete (SafetyGuard)",
                ),
            ],
        ),
        (
            "Intelligence, Security & Expansion Commands",
            &[
                (
                    ":errors / :errlog",
                    "Application Error & Diagnostic Logs (F-18)",
                ),
                (
                    ":blame",
                    "YAML managedFields Ownership Blame Gutter (F-20.1)",
                ),
                (":kor / :orphans", "Orphan Resource Sweeper (F-20.2)"),
                (
                    ":policies / :policyreports",
                    "Policy Reports (Kyverno / Gatekeeper) (F-20.3)",
                ),
                (
                    ":attackpaths",
                    "Security Attack Paths & DevSec Overlay (F-20.4)",
                ),
                (":dfpv", "Volume Usage (df-pv) Disk Capacity (F-20.7)"),
                (
                    ":pipelines / :tekton / :workflows",
                    "CI/CD Pipelines & IDP Cards (F-23.7)",
                ),
                (
                    ":runtime-sec / :falco / :tetragon",
                    "Live Runtime Security Alerts (F-23.8)",
                ),
                (
                    ":federation / :karmada / :ocm",
                    "Multi-Cluster Federation Hub (F-23.9)",
                ),
                (
                    ":gitops-pr / :optimize",
                    "Autonomous Optimization & GitOps PR (F-23.4)",
                ),
                (
                    ":templates-preview / :kustomize",
                    "Local Helm / Kustomize Template Preview (F-23.10)",
                ),
                (
                    ":sync / :spaces",
                    "Encrypted Team Sync & Shared Spaces (F-23.1)",
                ),
                (
                    ":local-clusters / :capi",
                    "Local K8s Lifecycle & Cluster API (F-23.5)",
                ),
                (":hubble / :flows", "Hubble L7 Flow Inspector (F-23.3)"),
                (":intercept", "Staging Traffic Intercept Launcher (F-23.6)"),
                (":wasm / :extensions", "WASM Extension Registry (F-23.10)"),
            ],
        ),
    ];

    let mut rows = col().w_full().min_w(0.0).gap(6.0);
    for (sec_idx, (heading, pairs)) in sections.iter().enumerate() {
        if sec_idx > 0 {
            rows = rows.child(h_divider(k.c.border_muted));
        }
        rows = rows.child(
            text(heading.to_uppercase())
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
        for (keys, desc) in *pairs {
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
    }

    if !ctx.gui.keymaps.is_empty() {
        rows = rows.child(h_divider(k.c.border_muted)).child(
            text("Custom Keymaps (keymaps.toml)")
                .font(theme.ty_overline)
                .color(k.c.text_muted),
        );
        for binding in &ctx.gui.keymaps {
            let rm_act = binding.action.clone();
            rows = rows.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(Keybind::new(&[binding.chord.as_str()]).build(k))
                    .child(
                        text(binding.action.clone())
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RemoveKeymapEntry(rm_act.clone()));
                            })
                            .build(k)
                            .label(tr(lang, "action.delete")),
                    ),
            );
        }
    }

    // Explicit height (`h(520.0)`) prevents Taffy flexbox from collapsing `.grow(1.0).min_h(0.0).scroll(...)`
    // to 0 px height inside an auto-height centered overlay container.
    let card = col()
        .key("shortcuts-help-modal")
        .role("dialog")
        .label(tr(lang, "shell.shortcuts_title"))
        .w(560.0)
        .max_w(600.0)
        .h(520.0)
        .max_h(540.0)
        .padding(16.0)
        .gap(12.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_strong)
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
        .child(
            col()
                .key("shortcuts-help-scroll-body")
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(rows)
                .scroll_bar(k),
        );

    let card = k
        .elevate(card, &k.elevation.overlay)
        .modal(true, |s: &mut S| {
            let gui = s.gui_mut();
            gui.shortcuts_help_open = false;
            gui.maybe_flush_pending_update_modal();
        })
        .modal_click_outside(true);
    layer.push(
        el().key("shortcuts-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleShortcutsHelp);
            })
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
                    .build(k)
                    .label(tr(ctx.lang, "a11y.dismiss_toast")),
            );
        stack = stack.child(k.elevate(toast_card, &k.elevation.overlay));
    }

    layer.push(stack.pin(None, None, Some(16.0), Some(38.0)));
}

/// F-17 Cross-Platform Fail-Closed Auto-Updater Modal (Changelog, Channel, Progress,
/// External Package Manager Copyable Command, K8s Active-Session Warning & Install/Restart).
fn mount_update_modal<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, layer: &mut Vec<El>) {
    if !ctx.gui.update_modal_open {
        return;
    }
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;
    let channel = gui.config.update_settings.channel;
    let auto_check = gui.config.update_settings.auto_check;

    let header_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            text(tr(lang, "update.title"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0),
        )
        .child(chip_pill(&format!("v{}", env!("CARGO_PKG_VERSION")), theme))
        .child(
            Button::new(tr(lang, "update.channel.stable"))
                .variant(if channel == UpdateChannel::Stable {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetUpdateChannel(UpdateChannel::Stable));
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "update.channel.beta"))
                .variant(if channel == UpdateChannel::Beta {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetUpdateChannel(UpdateChannel::Beta));
                })
                .build(k),
        )
        .child(
            Button::new("×")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseUpdateModal);
                })
                .build(k)
                .key("update-modal-close-btn")
                .label(tr(lang, "a11y.close_dialog")),
        );

    let mut body_col = col().w_full().min_w(0.0).gap(12.0);
    let snap = &gui.update_status;

    // Version comparison tiles (current vs latest) — always shown so the user sees which
    // version is installed even before a check completes.
    let current_ver = env!("CARGO_PKG_VERSION");
    let (latest_title, latest_value, latest_detail): (&str, String, String) =
        match &gui.update_state {
            UpdateState::Available(info) => (
                tr(lang, "update.available"),
                format!("v{}", info.latest_version),
                info.asset_name
                    .clone()
                    .unwrap_or_else(|| tr(lang, "update.not_published").to_owned()),
            ),
            UpdateState::StagedReady { target_version, .. } => (
                tr(lang, "update.stage.completed"),
                format!("v{target_version}"),
                tr_fmt(lang, "update.staged_title", &[("ver", target_version)]),
            ),
            UpdateState::UpToDate {
                current_version, ..
            } => (
                tr(lang, "update.up_to_date"),
                format!("v{current_version}"),
                tr(lang, "update.up_to_date").to_owned(),
            ),
            UpdateState::ExternallyManaged { origin, release } => (
                tr(lang, "update.latest_version"),
                release
                    .as_ref()
                    .map(|r| format!("v{}", r.latest_version))
                    .unwrap_or_else(|| origin.manager_name().unwrap_or("—").to_owned()),
                origin
                    .manager_name()
                    .map(|mgr| tr_fmt(lang, "update.external_title", &[("manager", mgr)]))
                    .unwrap_or_else(|| tr(lang, "update.external_hint").to_owned()),
            ),
            UpdateState::Error { .. } | UpdateState::Unavailable { .. } => (
                tr(lang, "update.latest_version"),
                "—".to_owned(),
                tr(lang, "update.not_checked").to_owned(),
            ),
            UpdateState::Checking => (
                tr(lang, "update.latest_version"),
                "…".to_owned(),
                tr(lang, "update.checking").to_owned(),
            ),
            _ => (
                tr(lang, "update.latest_version"),
                "—".to_owned(),
                tr(lang, "update.not_checked").to_owned(),
            ),
        };
    let tile = |label: &str, value: &str, detail: &str, accent: Option<rune::Color>| {
        col()
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .padding(10.0)
            .gap(2.0)
            .radius(7.0)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                text(label)
                    .font(theme.ty_overline)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                text(value)
                    .font(theme.ty_section)
                    .color(accent.unwrap_or(k.c.text_base))
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                text(detail)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
    };

    let version_row = row()
        .key("update-version-tiles")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .child(tile(
            tr(lang, "update.current_version"),
            &format!("v{current_ver}"),
            snap.install_origin.method_label(),
            None,
        ))
        .child(tile(
            latest_title,
            &latest_value,
            &latest_detail,
            Some(if matches!(gui.update_state, UpdateState::Available(_)) {
                k.c.info.fg
            } else {
                k.c.text_base
            }),
        ));
    body_col = body_col.child(version_row);

    // Install Origin + Check Schedule Snapshot Metadata (F-17.1, F-17.2)
    let mut meta_strip = row()
        .key("update-status-snapshot-strip")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(chip_pill(
            &format!(
                "{}: {}",
                tr(lang, "update.install_origin_label"),
                snap.install_origin.method_label()
            ),
            theme,
        ));
    if let Some(last_ms) = snap.last_checked_epoch_ms {
        let age = clustivo_i18n::format_age(lang, last_ms, ctx.now_ms.max(last_ms));
        let ago = tr_fmt(lang, "enum.time.ago", &[("age", &age)]);
        meta_strip = meta_strip.child(chip_pill(
            &format!("{}: {ago}", tr(lang, "update.last_checked_label")),
            theme,
        ));
    }
    if let Some(next_ms) = snap.next_check_epoch_ms
        && next_ms > ctx.now_ms
    {
        let wait = clustivo_i18n::format_age(lang, ctx.now_ms, next_ms);
        meta_strip = meta_strip.child(chip_pill(
            &format!("{}: {wait}", tr(lang, "update.next_check_label")),
            theme,
        ));
    }
    body_col = body_col.child(meta_strip);
    // macOS Code-Signing Anti-Downgrade Notice (F-17.5)
    if let Some(sign_warn) = &snap.signing_warning {
        body_col = body_col.child(
            row()
                .key("update-signing-warning-banner")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(theme.k8s.pending.bg)
                .border(1.0, theme.k8s.pending.border)
                .child(status_pill(
                    tr(lang, "update.signing_warning_title"),
                    theme.k8s.pending,
                    theme,
                ))
                .child(
                    text(sign_warn.clone())
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(160.0),
                ),
        );
    }

    // Active Kubernetes Session Warning (F-17 Clustivo Guardrail)
    if let Some(session_warn) = gui.active_k8s_sessions_warning() {
        body_col = body_col.child(
            row()
                .key("update-active-sessions-warning")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
                .center_y()
                .radius(6.0)
                .fill(theme.k8s.pending.bg)
                .border(1.0, theme.k8s.pending.border)
                .child(status_pill(
                    tr(lang, "update.active_sessions_title"),
                    theme.k8s.pending,
                    theme,
                ))
                .child(
                    text(tr_fmt(
                        lang,
                        "update.active_sessions_body",
                        &[("warning", &session_warn)],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_base)
                    .wrap()
                    .grow(1.0)
                    .min_w(160.0),
                ),
        );
    }

    // Body based on UpdateState
    match &gui.update_state {
        UpdateState::Idle => {
            body_col = body_col.child(
                text(tr(lang, "update.auto_check_desc"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        UpdateState::Checking => {
            body_col = body_col
                .child(status_pill(tr(lang, "update.checking"), k.c.info, theme))
                .child(Progress::new(None).build(k));
        }
        UpdateState::UpToDate {
            current_version,
            from_cache,
            ..
        } => {
            body_col = body_col.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(status_pill(
                        tr(lang, "update.up_to_date"),
                        theme.k8s.running,
                        theme,
                    ))
                    .child(chip_pill(&format!("v{current_version}"), theme))
                    .child(chip_pill(
                        if *from_cache {
                            "12h ETag Cache"
                        } else {
                            "Fresh"
                        },
                        theme,
                    )),
            );
        }
        UpdateState::Available(info) => {
            let size_str = info
                .asset_size
                .map(|b| format_bytes(lang, b))
                .unwrap_or_else(|| "Verified archive".to_owned());
            let notes = info
                .notes_excerpt
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(tr(lang, "update.no_release_notes"));
            let skip_ver = info.latest_version.clone();
            let release_url = info.release_url.clone();

            body_col = body_col
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            &tr_fmt(lang, "update.available", &[("ver", &info.latest_version)]),
                            k.c.info,
                            theme,
                        ))
                        .child(chip_pill(
                            &format!("v{} → v{}", info.current_version, info.latest_version),
                            theme,
                        ))
                        .child(chip_pill(&size_str, theme))
                        .child(chip_pill(tr(lang, "update.verified_badge"), theme)),
                )
                .child(kv_row(
                    tr(lang, "update.asset_label"),
                    &format!(
                        "{} ({})",
                        info.asset_name.as_deref().unwrap_or("—"),
                        size_str
                    ),
                    theme,
                ))
                .child(kv_row(
                    tr(lang, "update.checksum_label"),
                    info.sha256_url
                        .as_deref()
                        .unwrap_or(tr(lang, "update.not_published")),
                    theme,
                ))
                .child(
                    text(tr(lang, "update.release_notes"))
                        .font(theme.ty_overline)
                        .color(k.c.text_muted),
                )
                .child(
                    col()
                        .w_full()
                        .max_h(200.0)
                        .min_w(0.0)
                        .padding(10.0)
                        .radius(6.0)
                        .fill(k.c.bg_deep)
                        .border(1.0, k.c.border_weak)
                        .scroll(ScrollSpec {
                            stick_bottom: false,
                        })
                        .child(Markdown::new(notes).build(k))
                        .scroll_bar(k),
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
                            Button::new(tr(lang, "update.download_btn"))
                                .help(tr(lang, "update.download_and_restart_btn"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DownloadAndStageUpdate);
                                })
                                .build(k)
                                .key("update-modal-download-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "update.open_release_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::OpenExternalUrl(release_url.clone()),
                                    );
                                })
                                .build(k),
                        )
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "update.skip_version_btn"))
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::SkipUpdateVersion(skip_ver.clone()));
                                })
                                .build(k),
                        ),
                );
        }
        UpdateState::Downloading(prog) => {
            let p = gui.update_progress.as_ref().unwrap_or(prog);
            let stage_label = match p.stage {
                UpdateStage::Checking => tr(lang, "update.stage.checking"),
                UpdateStage::Downloading => tr(lang, "update.stage.downloading"),
                UpdateStage::Verifying => tr(lang, "update.stage.verifying"),
                UpdateStage::Installing => tr(lang, "update.stage.installing"),
                UpdateStage::Finalizing => tr(lang, "update.stage.finalizing"),
                UpdateStage::Completed => tr(lang, "update.stage.completed"),
            };
            let bytes_info = match p.total_bytes {
                Some(total) => format!(
                    "{} / {}",
                    format_bytes(lang, p.downloaded_bytes),
                    format_bytes(lang, total)
                ),
                None => format_bytes(lang, p.downloaded_bytes),
            };
            let cancel_disabled = matches!(
                p.stage,
                UpdateStage::Installing | UpdateStage::Finalizing | UpdateStage::Completed
            );
            body_col = body_col
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(status_pill(stage_label, k.c.info, theme))
                        .child(chip_pill(&bytes_info, theme)),
                )
                .child(
                    Progress::new(Some(p.overall_fraction()))
                        .show_value()
                        .build(k),
                )
                .child(
                    text(p.detail.clone())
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
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .child(
                            Button::new(tr(lang, "update.cancel_download_btn"))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Small)
                                .disabled(cancel_disabled)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::CancelUpdate);
                                })
                                .build(k)
                                .key("update-modal-cancel-btn"),
                        ),
                );
        }
        UpdateState::Verifying { detail } => {
            let cancel_disabled = gui.update_progress.as_ref().is_some_and(|p| {
                matches!(
                    p.stage,
                    UpdateStage::Installing | UpdateStage::Finalizing | UpdateStage::Completed
                )
            });
            body_col = body_col
                .child(status_pill(
                    tr(lang, "update.stage.verifying"),
                    k.c.info,
                    theme,
                ))
                .child(Progress::new(Some(0.88)).show_value().build(k))
                .child(
                    text(detail.clone())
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
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .child(
                            Button::new(tr(lang, "update.cancel_download_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .disabled(cancel_disabled)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::CancelUpdate);
                                })
                                .build(k)
                                .key("update-modal-cancel-verify-btn"),
                        ),
                );
        }
        UpdateState::StagedReady {
            target_version,
            sha256_verified,
            ..
        } => {
            let mut staged_actions = row().w_full().min_w(0.0).gap(8.0).flex_wrap().shrink();
            if gui.update_restart_confirm_armed {
                staged_actions = staged_actions
                    .child(
                        Button::new(tr(lang, "update.confirm_restart_anyway"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ApplyStagedUpdate);
                            })
                            .build(k)
                            .key("update-modal-confirm-restart-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "update.cancel_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CancelUpdateRestartConfirm);
                            })
                            .build(k)
                            .key("update-modal-cancel-restart-btn"),
                    );
            } else {
                staged_actions = staged_actions
                    .child(
                        Button::new(tr(lang, "update.restart_now_btn"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ApplyStagedUpdate);
                            })
                            .build(k)
                            .key("update-modal-restart-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "update.remind_later_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CloseUpdateModal);
                            })
                            .build(k),
                    );
            }
            body_col = body_col
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            tr(lang, "update.stage.completed"),
                            theme.k8s.running,
                            theme,
                        ))
                        .child(chip_pill(&format!("v{target_version}"), theme))
                        .child(chip_pill(tr(lang, "update.smoke_probe_passed"), theme)),
                )
                .child(
                    text(format!("Verified SHA-256: {sha256_verified}"))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            if gui.update_restart_confirm_armed {
                body_col = body_col.child(
                    text("Active Kubernetes terminals, port-forwards, or unsaved YAML edits will be interrupted. Click 'Confirm Restart Anyway' to proceed.")
                        .font(k.ty.small_medium)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            body_col = body_col.child(staged_actions);
        }
        UpdateState::ExternallyManaged { origin, release } => {
            let mgr = origin
                .manager_name()
                .unwrap_or_else(|| tr(lang, "update.package_manager_fallback"));
            let cmd_text = origin
                .guided_upgrade_command()
                .unwrap_or_else(|| "Upgrade via your package manager".to_owned());
            let release_url = release
                .as_ref()
                .map(|r| r.release_url.clone())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "https://github.com/era-oss/clustivo/releases".to_owned());

            body_col = body_col
                .child(status_pill(
                    &tr_fmt(lang, "update.external_title", &[("manager", mgr)]),
                    theme.k8s.pending,
                    theme,
                ))
                .child(
                    text(tr(lang, "update.external_hint"))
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
                        .padding(10.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .radius(6.0)
                        .fill(k.c.bg_deep)
                        .border(1.0, k.c.border_weak)
                        .child(
                            text(cmd_text)
                                .font(theme.ty_mono_code)
                                .color(k.c.text_accent)
                                .selectable(true)
                                .wrap()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "update.copy_command_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::CopyExternalUpgradeCommand);
                                })
                                .build(k),
                        ),
                );
            if let Some(notes) = release
                .as_ref()
                .and_then(|r| r.notes_excerpt.as_deref())
                .filter(|s| !s.trim().is_empty())
            {
                body_col = body_col
                    .child(
                        text(tr(lang, "update.release_notes"))
                            .font(theme.ty_overline)
                            .color(k.c.text_muted),
                    )
                    .child(
                        col()
                            .key("update-external-release-notes")
                            .w_full()
                            .max_h(160.0)
                            .min_w(0.0)
                            .padding(10.0)
                            .radius(6.0)
                            .fill(k.c.bg_deep)
                            .border(1.0, k.c.border_weak)
                            .scroll(ScrollSpec {
                                stick_bottom: false,
                            })
                            .child(Markdown::new(notes).build(k))
                            .scroll_bar(k),
                    );
            }
            body_col = body_col.child(
                Button::new(tr(lang, "update.open_release_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenExternalUrl(release_url.clone()));
                    })
                    .build(k),
            );
        }
        UpdateState::Unavailable { reason } => {
            body_col = body_col
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            tr(lang, "update.unavailable"),
                            theme.k8s.pending,
                            theme,
                        ))
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "update.retry_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
                                })
                                .build(k)
                                .key("update-modal-retry-btn"),
                        ),
                )
                .child(
                    text(reason.clone())
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
        }
        UpdateState::Error { message } => {
            body_col = body_col
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(status_pill(
                            tr(lang, "update.error_title"),
                            theme.k8s.failed,
                            theme,
                        ))
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "update.retry_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
                                })
                                .build(k)
                                .key("update-modal-retry-btn"),
                        ),
                )
                .child(
                    text(message.clone())
                        .font(k.ty.small)
                        .color(theme.k8s.failed.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
        }
    }

    let footer_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(
            Button::new(if auto_check {
                format!("✓ {}", tr(lang, "update.auto_check"))
            } else {
                tr(lang, "update.auto_check").to_owned()
            })
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleAutoCheckUpdates);
            })
            .build(k),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "update.check_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CheckForUpdates { force: true });
                })
                .build(k)
                .key("update-modal-check-btn"),
        );

    let card = col()
        .key("auto-update-modal")
        .role("dialog")
        .label(tr(lang, "update.title"))
        .w(580.0)
        .max_w(640.0)
        .h(520.0)
        .max_h(540.0)
        .padding(16.0)
        .gap(12.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.5, k.c.border_strong)
        .child(header_bar)
        .child(h_divider(k.c.border_weak))
        .child(
            col()
                .key("auto-update-scroll-body")
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(body_col)
                .scroll_bar(k),
        )
        .child(h_divider(k.c.border_weak))
        .child(footer_bar);

    let card = k
        .elevate(card, &k.elevation.overlay)
        .modal(true, |s: &mut S| {
            let gui = s.gui_mut();
            gui.update_modal_open = false;
            gui.update_restart_confirm_armed = false;
        })
        .modal_click_outside(true);
    layer.push(
        el().key("update-modal-scrim")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .fill(k.c.scrim)
            .a11y_hidden(),
    );
    layer.push(
        col()
            .key("update-modal-layer")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .center()
            .child(card),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_visible_range_scrolls_smoothly_past_item_14() {
        assert_eq!(palette_visible_range(0, 0, 14), 0..0);
        assert_eq!(palette_visible_range(8, 5, 14), 0..8);
        assert_eq!(palette_visible_range(30, 0, 14), 0..14);
        let r = palette_visible_range(30, 18, 14);
        assert_eq!(r.len(), 14);
        assert!(r.contains(&18));
        let r_end = palette_visible_range(30, 29, 14);
        assert_eq!(r_end, 16..30);
        assert!(r_end.contains(&29));
    }
}

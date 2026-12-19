//! Complete Track E Settings View: 4-Theme selector, EN/VI language switcher,
//! font scale controls, SafetyGuard Global & Per-Cluster Read-Only locks, and Reduced Motion.

use clustivo_i18n::tr;
use clustivo_types::{Language, ThemeKind};
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, Switch};

use crate::host::GuiHost;
use crate::state::GuiAction;
use crate::views::{ViewRenderCtx, card_shell, status_pill, view_header};

/// Renders the Settings view.
pub fn render<S: GuiHost>(ctx: &ViewRenderCtx<'_, S>, _layer: &mut Vec<El>) -> El {
    let gui = ctx.gui;
    let theme = ctx.theme;
    let k = &theme.kit;
    let lang = ctx.lang;
    let dispatch = ctx.dispatch;

    let save_btn = Button::new(tr(lang, "settings.save"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SaveSettings);
        })
        .build(k)
        .key("settings-save-btn");

    // Theme Selector Card
    let mut theme_buttons = row().w_full().min_w(0.0).gap(8.0).flex_wrap();
    for tk in ThemeKind::ALL {
        let label = match tk {
            ThemeKind::Adaptive => tr(lang, "theme.adaptive"),
            ThemeKind::StudioLight => tr(lang, "theme.studio_light"),
            ThemeKind::HighContrast => tr(lang, "theme.high_contrast"),
            ThemeKind::K9sDense => tr(lang, "theme.k9s_dense"),
        };
        let selected = gui.config.theme == tk;
        theme_buttons = theme_buttons.child(
            Button::new(label)
                .variant(if selected {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetTheme(tk));
                })
                .build(k)
                .key(format!("settings-theme-{tk:?}")),
        );
    }

    // Language Switcher
    let mut lang_buttons = row().w_full().min_w(0.0).gap(8.0).flex_wrap();
    for l in Language::ALL {
        let selected = gui.config.language == l;
        lang_buttons = lang_buttons.child(
            Button::new(l.native_name())
                .variant(if selected {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetLanguage(l));
                })
                .build(k)
                .key(format!("settings-lang-{}", l.code())),
        );
    }

    // Font Scale Controls
    let scale_pct = (gui.config.clamped_font_scale() * 100.0).round() as u32;
    let font_row = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .child(
            text(format!("{}: {scale_pct}%", tr(lang, "settings.font_scale")))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(spacer())
        .child(
            Button::new("90%")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetFontScale(0.9));
                })
                .build(k),
        )
        .child(
            Button::new("100%")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetFontScale(1.0));
                })
                .build(k),
        )
        .child(
            Button::new("115%")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetFontScale(1.15));
                })
                .build(k),
        )
        .child(
            Button::new("130%")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetFontScale(1.3));
                })
                .build(k),
        );

    let appearance_card = card_shell(theme)
        .child(
            text(tr(lang, "settings.theme"))
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(theme_buttons)
        .child(
            text(tr(lang, "settings.language"))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .pt(6.0),
        )
        .child(lang_buttons)
        .child(font_row)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .gap(8.0)
                .child(
                    text(tr(lang, "settings.reduced_motion"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(spacer())
                .child(
                    Switch::new(gui.config.reduced_motion)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleReducedMotion);
                        })
                        .build(k)
                        .label(tr(lang, "settings.reduced_motion")),
                ),
        );

    // SafetyGuard Card
    let mut safety_card = card_shell(theme)
        .child(
            text("SafetyGuard & Read-Only Posture")
                .font(theme.ty_section)
                .color(k.c.text_base),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .center_y()
                .gap(8.0)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(
                            text(tr(lang, "settings.global_read_only"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_base),
                        )
                        .child(
                            text("Blocks all cluster mutations globally; inspection, logs, and dry-run diffs remain enabled.")
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        ),
                )
                .child(
                    Switch::new(gui.config.global_read_only)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleGlobalReadOnly);
                        })
                        .build(k)
                        .label(tr(lang, "settings.global_read_only"))
                        .key("settings-global-ro-switch"),
                ),
        );

    for cid in &gui.cluster_order {
        let name = gui.cluster_display_name(cid);
        let ro = gui.is_read_only(Some(cid));
        let prod = gui.is_production(Some(cid));
        let toggle_cid = cid.clone();
        let mut r = row().w_full().min_w(0.0).gap(8.0).center_y().py(4.0).child(
            text(name)
                .font(theme.ty_mono_num)
                .color(k.c.text_base)
                .truncate()
                .shrink()
                .min_w(0.0),
        );
        if prod {
            r = r.child(status_pill(
                tr(lang, "shell.prod_badge"),
                theme.k8s.prod_lock,
                theme,
            ));
        }
        r = r.child(spacer()).child(
            Button::new(if ro { "Read-Only" } else { "Writable" })
                .variant(if ro {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleClusterReadOnly(toggle_cid.clone()));
                })
                .build(k),
        );
        safety_card = safety_card.child(r);
    }

    col()
        .key("settings-view")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(16.0)
                .gap(14.0)
                .child(view_header(
                    tr(lang, "nav.settings"),
                    "Local-first zero-telemetry configuration persisted atomically to config.toml",
                    Some(save_btn),
                    theme,
                ))
                .child(appearance_card)
                .child(safety_card),
        )
        .scroll_bar(k)
}

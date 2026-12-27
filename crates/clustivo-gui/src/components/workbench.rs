//! Standardized Workbench templates (`clustivo_ui_redesign.md` §5.8, §5.10, §7.2):
//! - [`workbench_header`]
//! - [`kpi_strip`] + [`KpiItem`]
//! - [`ActionOverflowMenu`] (backed by `rune_kit::Menu` / `MenuItem`)
//! - [`empty_state_with_action`]
//! - [`persistent_error_banner`]

use rune::{Color, El, Icon, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Menu, MenuItem, Placement};

use crate::theme::{ClustivoTheme, radius, spacing};

static ICON_MORE_HORIZONTAL: Icon = Icon {
    name: "clustivo-more-horizontal",
    view: 16.0,
    body: r#"<circle cx="3.5" cy="8" r="1.25" fill="currentColor"/><circle cx="8" cy="8" r="1.25" fill="currentColor"/><circle cx="12.5" cy="8" r="1.25" fill="currentColor"/>"#,
};

/// Single-row standardized Workbench header with optional CNCF logo and right-aligned actions.
#[must_use]
pub fn workbench_header(
    title: &str,
    subtitle: &str,
    logo: Option<&'static Icon>,
    trailing: Option<El>,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let mut heading = row().grow(1.0).min_w(0.0).gap(spacing::MD).center_y();
    if let Some(svg) = logo {
        heading = heading.child(icon(svg, 20.0).shrink_by(0.0).a11y_hidden());
    }
    heading = heading.child(
        col()
            .grow(1.0)
            .min_w(0.0)
            .gap(spacing::XS)
            .child(
                text(title)
                    .font(theme.ty_page_title)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(
                text(subtitle)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            ),
    );

    let mut bar = row()
        .w_full()
        .min_w(0.0)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .child(heading)
        .child(spacer());
    if let Some(t) = trailing {
        bar = bar.child(t);
    }
    bar
}

/// Data item for a single clickable or passive KPI tile in [`kpi_strip`].
pub struct KpiItem<'a> {
    pub key: &'a str,
    pub label: &'a str,
    pub value: &'a str,
    pub value_color: Option<Color>,
    pub active: bool,
}

/// Wrapping horizontal KPI summary strip using tabular numerals and `border_focus` active state.
#[must_use]
pub fn kpi_strip(items: &[KpiItem<'_>], theme: &ClustivoTheme) -> El {
    let k = &theme.kit;
    let mut strip = row()
        .w_full()
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .min_w(0.0);
    for item in items {
        let border = if item.active {
            k.c.border_focus
        } else {
            k.c.border_weak
        };
        let border_w = if item.active || theme.high_contrast {
            1.5
        } else {
            1.0
        };
        strip = strip.child(
            col()
                .key(item.key)
                .grow(1.0)
                .min_w(112.0)
                .px(spacing::LG)
                .py(spacing::MD)
                .gap(spacing::XS)
                .radius(radius::LG)
                .fill(if item.active {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(border_w, border)
                .child(
                    text(item.label)
                        .font(theme.ty_overline)
                        .color(k.c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(item.value)
                        .font(theme.ty_kpi)
                        .color(item.value_color.unwrap_or(k.c.text_base))
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                ),
        );
    }
    strip
}

/// Callback type invoked when an [`OverflowMenuItem`] is activated.
pub type MenuSelectHandler<S> = Box<dyn Fn(&mut S, &mut Tx) + 'static>;

/// Item descriptor for [`ActionOverflowMenu`].
pub struct OverflowMenuItem<S: 'static> {
    pub key: String,
    pub label: String,
    pub checked: Option<bool>,
    pub danger: bool,
    pub disabled: bool,
    pub on_select: MenuSelectHandler<S>,
}

/// Secondary action overflow dropdown backed by `rune_kit::Menu` and `MenuItem`.
pub struct ActionOverflowMenu<'a, S: 'static> {
    key: String,
    label: String,
    trigger_text: Option<String>,
    open: bool,
    items: Vec<OverflowMenuItem<S>>,
    theme: &'a ClustivoTheme,
}

impl<'a, S: 'static> ActionOverflowMenu<'a, S> {
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        a11y_label: impl Into<String>,
        open: bool,
        theme: &'a ClustivoTheme,
    ) -> Self {
        Self {
            key: key.into(),
            label: a11y_label.into(),
            trigger_text: None,
            open,
            items: Vec::new(),
            theme,
        }
    }

    #[must_use]
    pub fn trigger_text(mut self, text: impl Into<String>) -> Self {
        self.trigger_text = Some(text.into());
        self
    }

    #[must_use]
    pub fn item(mut self, item: OverflowMenuItem<S>) -> Self {
        self.items.push(item);
        self
    }

    /// Builds the trigger element and mounts the menu overlay into `layer` when `open`.
    pub fn build(
        self,
        layer: &mut Vec<El>,
        on_toggle: impl Fn(&mut S, &mut Tx) + 'static,
        on_close: impl Fn(&mut S, &mut Tx) + 'static,
    ) -> El {
        let k = &self.theme.kit;
        let trigger = if let Some(lbl) = self.trigger_text {
            Button::new(lbl)
                .variant(if self.open {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press(on_toggle)
                .build(k)
                .key(format!("{}-trigger", self.key))
                .label(self.label.clone())
        } else {
            row()
                .key(format!("{}-trigger", self.key))
                .role("button")
                .label(self.label.clone())
                .help(self.label.clone())
                .size(28.0, 28.0)
                .shrink_by(0.0)
                .center()
                .radius(radius::MD)
                .fill(if self.open {
                    k.c.layer_02
                } else {
                    Color::TRANSPARENT
                })
                .border(
                    1.0,
                    if self.open {
                        k.c.border_focus
                    } else {
                        k.c.border_weak
                    },
                )
                .focus_ring(2.0, 1.0, k.c.border_focus)
                .on_press(on_toggle)
                .child(
                    icon(&ICON_MORE_HORIZONTAL, 15.0)
                        .color(k.c.text_muted)
                        .a11y_hidden(),
                )
        };

        let mut menu = Menu::new(self.key)
            .label(self.label)
            .trigger(trigger)
            .open(self.open)
            .placement(Placement::BottomEnd)
            .on_close_tx(on_close);
        for item in self.items {
            let cb = item.on_select;
            let mut mi = MenuItem::new(item.label)
                .key(item.key)
                .danger(item.danger)
                .disabled(item.disabled)
                .on_select_tx(move |s: &mut S, tx: &mut Tx| cb(s, tx));
            if let Some(checked) = item.checked {
                mi = mi.checked(checked);
            }
            menu = menu.item(mi);
        }
        menu.build(k, layer)
    }
}

/// Centered empty state with optional SVG glyph and direct primary recovery action.
#[must_use]
pub fn empty_state_with_action<S: 'static>(
    svg: Option<&'static Icon>,
    title: &str,
    detail: &str,
    action_label: Option<&str>,
    theme: &ClustivoTheme,
    on_action: Option<impl Fn(&mut S, &mut Tx) + 'static>,
) -> El {
    let k = &theme.kit;
    let mut box_el = col()
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .center()
        .padding(spacing::XXL)
        .gap(spacing::MD);
    if let Some(glyph) = svg {
        box_el = box_el.child(
            el().pb(spacing::SM)
                .child(icon(glyph, 32.0).color(k.c.text_faint).a11y_hidden()),
        );
    }
    box_el = box_el
        .child(
            text(title)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            text(detail)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    if let (Some(lbl), Some(cb)) = (action_label, on_action) {
        box_el = box_el.child(
            Button::new(lbl)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(cb)
                .build(k),
        );
    }
    box_el
}

/// Persistent inline error banner that never auto-dismisses, pairing message text with explicit
/// recovery (e.g. Retry / Re-auth) and dismiss controls (`persistent-errors`).
#[must_use]
pub fn persistent_error_banner<S: 'static>(
    key: impl Into<String>,
    title: &str,
    detail: &str,
    retry_label: Option<&str>,
    dismiss_label: &str,
    theme: &ClustivoTheme,
    on_retry: Option<impl Fn(&mut S, &mut Tx) + 'static>,
    on_dismiss: impl Fn(&mut S, &mut Tx) + 'static,
) -> El {
    let k = &theme.kit;
    let err = theme.k8s.failed;
    let mut actions = row()
        .gap(spacing::SM)
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .center_y();
    if let (Some(lbl), Some(cb)) = (retry_label, on_retry) {
        actions = actions.child(
            Button::new(lbl)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(cb)
                .build(k),
        );
    }
    actions = actions.child(
        Button::new(dismiss_label)
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(on_dismiss)
            .build(k),
    );

    row()
        .key(key.into())
        .role("alert")
        .w_full()
        .min_w(0.0)
        .px(spacing::LG)
        .py(spacing::MD)
        .gap(spacing::MD)
        .flex_wrap()
        .shrink()
        .center_y()
        .radius(radius::MD)
        .fill(err.bg)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, err.border)
        .child(
            col()
                .grow(1.0)
                .min_w(160.0)
                .gap(spacing::XS)
                .child(
                    text(title)
                        .font(k.ty.small_medium)
                        .color(err.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(detail)
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
        .child(spacer())
        .child(actions)
}

//! SVG-only accessible icon chrome button (`clustivo_ui_redesign.md` §3.5, §7.2).
//!
//! Enforces mandatory `a11y_label`, `14–16px` crisp vector glyphs (never emoji or Unicode tofu),
//! explicit `active` / `danger` / `disabled` visual states, and a `2px` focus ring.

use rune::{Color, El, Icon, Tx, icon, row};

use crate::theme::{ClustivoTheme, radius};

/// Visual tone for [`IconChromeButton`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IconChromeVariant {
    #[default]
    Ghost,
    Outline,
    Danger,
}

/// Builder for a compact square chrome button rendering a single `14–16px` SVG icon with a
/// mandatory accessible label and visible `2px` keyboard focus ring.
pub struct IconChromeButton<'a> {
    key: String,
    svg: &'static Icon,
    a11y_label: String,
    tooltip: Option<String>,
    size: f32,
    icon_size: f32,
    variant: IconChromeVariant,
    active: bool,
    disabled: bool,
    theme: &'a ClustivoTheme,
}

impl<'a> IconChromeButton<'a> {
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        svg: &'static Icon,
        a11y_label: impl Into<String>,
        theme: &'a ClustivoTheme,
    ) -> Self {
        Self {
            key: key.into(),
            svg,
            a11y_label: a11y_label.into(),
            tooltip: None,
            size: 28.0,
            icon_size: 15.0,
            variant: IconChromeVariant::Ghost,
            active: false,
            disabled: false,
            theme,
        }
    }

    #[must_use]
    pub fn tooltip(mut self, tip: impl Into<String>) -> Self {
        self.tooltip = Some(tip.into());
        self
    }

    /// Sets button square extent and clamps the inner glyph within `14..=16px`.
    #[must_use]
    pub fn icon_size(mut self, px: f32) -> Self {
        self.icon_size = px.clamp(14.0, 16.0);
        self
    }

    #[must_use]
    pub fn box_size(mut self, px: f32) -> Self {
        self.size = px.max(24.0);
        self
    }

    #[must_use]
    pub fn variant(mut self, variant: IconChromeVariant) -> Self {
        self.variant = variant;
        self
    }

    #[must_use]
    pub fn active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    #[must_use]
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Builds the accessible icon button element with a `2px` focus ring.
    pub fn build<S: 'static>(self, on_press: impl Fn(&mut S, &mut Tx) + 'static) -> El {
        let k = &self.theme.kit;
        let (fill, border, fg) = if self.disabled {
            (k.c.layer_02, Color::TRANSPARENT, k.c.text_faint)
        } else if self.variant == IconChromeVariant::Danger {
            (
                if self.active {
                    self.theme.k8s.failed.bg
                } else {
                    Color::TRANSPARENT
                },
                if self.active || self.theme.high_contrast {
                    self.theme.k8s.failed.border
                } else {
                    Color::TRANSPARENT
                },
                self.theme.k8s.failed.fg,
            )
        } else if self.active {
            (
                k.c.layer_02,
                if self.theme.high_contrast {
                    k.c.border_strong
                } else {
                    k.c.border_focus.alpha(0.65)
                },
                k.c.text_accent,
            )
        } else {
            match self.variant {
                IconChromeVariant::Outline => (k.c.layer_01, k.c.border_weak, k.c.text_muted),
                IconChromeVariant::Ghost | IconChromeVariant::Danger => {
                    (Color::TRANSPARENT, Color::TRANSPARENT, k.c.text_muted)
                }
            }
        };

        let border_w = if self.theme.high_contrast && (self.active || border != Color::TRANSPARENT)
        {
            1.5
        } else {
            1.0
        };

        let tip = self.tooltip.unwrap_or_else(|| self.a11y_label.clone());
        let mut el_btn = row()
            .key(self.key)
            .role("button")
            .label(self.a11y_label)
            .help(tip)
            .size(self.size, self.size)
            .shrink_by(0.0)
            .center()
            .radius(radius::MD)
            .fill(fill)
            .border(border_w, border)
            .disabled(self.disabled)
            .focus_ring(2.0, 1.0, k.c.border_focus)
            .child(icon(self.svg, self.icon_size).color(fg).a11y_hidden());

        if !self.disabled {
            el_btn = el_btn.on_press(on_press);
        }
        el_btn
    }
}

//! Unified accessible modal frame (`clustivo_ui_redesign.md` §5.10, §7.2–7.3).
//!
//! Enforces three invariants across every modal dialog in Clustivo:
//! 1. Uses `k.c.scrim` (never `bg_deep`) so Light mode dims rather than washing out (`BUG-UI-02`).
//! 2. Computes explicit `.h(...)` from `root_size[1]` so Taffy never collapses scrollable bodies
//!    inside centered containers at `960×620`.
//! 3. Applies `.modal(true, on_close)` **after** `k.elevate(..., &k.elevation.overlay)` (`BUG-UI-01`).

use rune::{El, Icon, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::ScrollBar;

use crate::components::icon_btn::{IconChromeButton, IconChromeVariant};
use crate::host::GuiHost;
use crate::theme::{ClustivoTheme, radius, spacing};
use crate::views::h_divider;

/// Crisp `16×16` SVG close glyph (`×`) avoiding Unicode/emoji tofu across OSes.
pub static ICON_MODAL_CLOSE: Icon = Icon {
    name: "clustivo-modal-close",
    view: 16.0,
    body: r#"<path d="M4 4L12 12M12 4L4 12" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none"/>"#,
};

/// Builder for a standardized, WCAG-compliant modal overlay with backdrop scrim, explicit height,
/// SVG close button, Escape focus trap, and optional scrollable body & footer.
pub struct ModalFrame<'a> {
    key: String,
    title: String,
    close_label: String,
    width: f32,
    height: f32,
    max_height: f32,
    scrollable: bool,
    header_tint: Option<rune::Color>,
    theme: &'a ClustivoTheme,
    body: El,
    footer: Option<El>,
}

impl<'a> ModalFrame<'a> {
    /// Creates a new modal sized safely against `root_size` so `960×620` panes never collapse.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        title: impl Into<String>,
        close_label: impl Into<String>,
        preferred_w: f32,
        preferred_h: f32,
        root_size: [f32; 2],
        theme: &'a ClustivoTheme,
        body: El,
    ) -> Self {
        let max_w = (root_size[0] - 32.0).max(280.0);
        let max_h = (root_size[1] - 64.0).clamp(240.0, preferred_h.max(240.0));
        let width = preferred_w.min(max_w);
        let height = preferred_h.min(max_h);
        Self {
            key: key.into(),
            title: title.into(),
            close_label: close_label.into(),
            width,
            height,
            max_height: max_h,
            scrollable: true,
            header_tint: None,
            theme,
            body,
            footer: None,
        }
    }

    #[must_use]
    pub fn scrollable(mut self, scrollable: bool) -> Self {
        self.scrollable = scrollable;
        self
    }

    #[must_use]
    pub fn header_tint(mut self, tint: rune::Color) -> Self {
        self.header_tint = Some(tint);
        self
    }

    #[must_use]
    pub fn footer(mut self, footer: El) -> Self {
        self.footer = Some(footer);
        self
    }

    /// Mounts the backdrop scrim and centered elevated modal card into `layer`.
    pub fn mount<S: GuiHost>(
        self,
        layer: &mut Vec<El>,
        on_close_esc: impl Fn(&mut S) + 'static,
        on_close_btn: impl Fn(&mut S, &mut Tx) + 'static,
    ) {
        let k = &self.theme.kit;
        let close_btn = IconChromeButton::new(
            format!("{}-close-btn", self.key),
            &ICON_MODAL_CLOSE,
            self.close_label,
            self.theme,
        )
        .variant(IconChromeVariant::Ghost)
        .build(on_close_btn);

        let mut header = row()
            .w_full()
            .min_w(0.0)
            .px(spacing::XL)
            .py(spacing::LG)
            .gap(spacing::MD)
            .center_y()
            .child(
                text(self.title.clone())
                    .font(self.theme.ty_section)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(spacer())
            .child(close_btn);
        if let Some(tint) = self.header_tint {
            header = header.fill(tint);
        }

        let body_slot = if self.scrollable {
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(self.body)
                .scroll_bar(k)
        } else {
            col()
                .w_full()
                .grow(1.0)
                .min_w(0.0)
                .min_h(0.0)
                .child(self.body)
        };

        let mut card = col()
            .key(self.key.clone())
            .role("dialog")
            .label(self.title)
            .w(self.width)
            .h(self.height)
            .max_h(self.max_height)
            .radius(radius::XL)
            .fill(k.c.layer_01)
            .border(
                if self.theme.high_contrast { 1.5 } else { 1.0 },
                k.c.border_strong,
            )
            .child(header)
            .child(h_divider(k.c.border_weak))
            .child(body_slot);

        if let Some(footer) = self.footer {
            card = card.child(h_divider(k.c.border_muted)).child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .px(spacing::XL)
                    .py(spacing::MD)
                    .gap(spacing::MD)
                    .flex_wrap()
                    .shrink()
                    .center_y()
                    .child(footer),
            );
        }

        // Invariant: `.modal(true, ...)` MUST be called after `k.elevate(...)`.
        let dialog = k
            .elevate(card, &k.elevation.overlay)
            .modal(true, on_close_esc)
            .modal_click_outside(true);

        layer.push(
            el().key(format!("{}-scrim", self.key))
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .fill(k.c.scrim)
                .a11y_hidden(),
        );
        layer.push(
            col()
                .key(format!("{}-layer", self.key))
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .center()
                .padding(spacing::XL)
                .child(dialog),
        );
    }
}

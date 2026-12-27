//! Layout-stable loading skeleton placeholders (`clustivo_ui_redesign.md` §5.10, §7.2).
//!
//! Uses subtle `layer_02` fills (preserving reserved table/card heights to avoid CLS) and honors
//! `reduced_motion` without running continuous animation timers.

use rune::{El, col, el, row};

use crate::theme::{ClustivoTheme, radius, spacing};

/// Single rounded skeleton placeholder bar sized to match real content height.
#[must_use]
pub fn skeleton_bar(
    width_frac: f32,
    height: f32,
    reduced_motion: bool,
    theme: &ClustivoTheme,
) -> El {
    let k = &theme.kit;
    let fill = if theme.high_contrast {
        k.c.layer_02
    } else if reduced_motion {
        k.c.layer_02.alpha(0.85)
    } else {
        k.c.layer_02
    };
    let bar = el()
        .h(height)
        .radius(radius::SM)
        .fill(fill)
        .border(
            if theme.high_contrast { 1.0 } else { 0.0 },
            k.c.border_muted,
        )
        .a11y_hidden();
    if width_frac >= 0.99 {
        bar.w_full().min_w(0.0)
    } else {
        bar.grow(width_frac.clamp(0.1, 1.0)).min_w(24.0)
    }
}

/// Multi-row skeleton matching Clustivo's virtualized table row height.
#[must_use]
pub fn skeleton_table_rows(
    row_count: usize,
    reduced_motion: bool,
    theme: &ClustivoTheme,
    loading_label: &str,
) -> El {
    let mut list = col()
        .role("status")
        .label(loading_label.to_owned())
        .w_full()
        .min_w(0.0)
        .gap(spacing::SM);
    let widths: [(f32, f32, f32); 3] = [(0.42, 0.24, 0.16), (0.36, 0.28, 0.18), (0.48, 0.20, 0.14)];
    for idx in 0..row_count {
        let (a, b, c) = widths[idx % widths.len()];
        list = list.child(
            row()
                .w_full()
                .min_w(0.0)
                .h(theme.row_height)
                .px(spacing::MD)
                .gap(spacing::LG)
                .center_y()
                .radius(radius::SM)
                .fill(theme.kit.c.layer_01)
                .child(skeleton_bar(a, 12.0, reduced_motion, theme))
                .child(skeleton_bar(b, 12.0, reduced_motion, theme))
                .child(skeleton_bar(c, 12.0, reduced_motion, theme))
                .a11y_hidden(),
        );
    }
    list
}

/// Skeleton card matching the `card_shell` container geometry.
#[must_use]
pub fn skeleton_card(reduced_motion: bool, theme: &ClustivoTheme, loading_label: &str) -> El {
    let k = &theme.kit;
    col()
        .role("status")
        .label(loading_label.to_owned())
        .w_full()
        .min_w(0.0)
        .padding(spacing::LG)
        .gap(spacing::MD)
        .radius(radius::LG)
        .fill(k.c.layer_01)
        .border(if theme.high_contrast { 1.5 } else { 1.0 }, k.c.border_weak)
        .child(skeleton_bar(0.45, 14.0, reduced_motion, theme))
        .child(skeleton_bar(1.0, 22.0, reduced_motion, theme))
        .child(skeleton_bar(0.7, 11.0, reduced_motion, theme))
}

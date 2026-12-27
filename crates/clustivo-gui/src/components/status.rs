//! Dual-coded semantic status, safety, RBAC, and impersonation indicators
//! (`clustivo_ui_redesign.md` §3.2, §4.4, §7.2).
//!
//! Pure classification enums ([`StatusGlyph`], [`SafetyPillKind`]) compile cleanly under
//! `--no-default-features`. Every rendered status badge pairs **shape + text + semantic tint**
//! so state is never conveyed by color alone (`color-not-only`).

use clustivo_types::HealthLevel;

/// Distinct geometric shape paired with every Kubernetes status category (`color-not-only`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatusGlyph {
    /// Filled circle (`●`): Running / Ready / Active / Bound / Healthy.
    CircleFilled,
    /// Partial arc (`◔`): ContainerCreating / PodInitializing / Init:.
    CirclePartial,
    /// Warning triangle (`▲`): Pending / Warning / Degraded / Progressing.
    Triangle,
    /// Diamond (`◆`): CrashLoopBackOff / OOMKilled / ImagePullBackOff / Failed / Error.
    Diamond,
    /// Rounded square (`■`): Terminating / Evicted / Completed.
    Square,
    /// Dashed hollow circle (`○`): Unknown / NotVisible (RBAC).
    CircleDashed,
}

/// Visual state for the unified toolbar Safety Pill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SafetyPillKind {
    ReadWrite,
    ClusterReadOnly,
    GlobalReadOnly,
    ProdLocked,
    BreakGlassUnlocked,
}

/// Maps a Kubernetes phase string and [`HealthLevel`] to its dual-coded [`StatusGlyph`].
#[must_use]
pub fn classify_status_glyph(phase: &str, health: HealthLevel) -> StatusGlyph {
    let lower = phase.to_ascii_lowercase();
    if lower.contains("terminating") || lower.contains("evicted") {
        return StatusGlyph::Square;
    }
    if lower.contains("crashloop")
        || lower.contains("oomkilled")
        || lower.contains("imagepull")
        || lower.contains("failed")
        || lower.contains("error")
        || lower.contains("notready")
        || lower.contains("backoff")
        || health == HealthLevel::Error
    {
        return StatusGlyph::Diamond;
    }
    if lower.contains("creating") || lower.contains("podinitializing") || lower.contains("init:") {
        return StatusGlyph::CirclePartial;
    }
    if lower.contains("pending")
        || lower.contains("warning")
        || lower.contains("degraded")
        || lower.contains("progressing")
        || health == HealthLevel::Pending
        || health == HealthLevel::Warning
    {
        return StatusGlyph::Triangle;
    }
    if lower.contains("running")
        || lower.contains("ready")
        || lower.contains("active")
        || lower.contains("bound")
        || lower.contains("succeeded")
        || lower.contains("deployed")
        || lower.contains("healthy")
        || health == HealthLevel::Healthy
    {
        return StatusGlyph::CircleFilled;
    }
    StatusGlyph::CircleDashed
}

#[cfg(feature = "rune-ui")]
mod render {
    use rune::{El, Icon, Tx, icon, row, spacer, text};
    use rune_kit::{Button, ButtonVariant, ControlSize, StateColors};

    use super::{SafetyPillKind, StatusGlyph};
    use crate::theme::{ClustivoTheme, radius, spacing};

    static GLYPH_CIRCLE_FILLED: Icon = Icon {
        name: "clustivo-glyph-circle-filled",
        view: 10.0,
        body: r#"<circle cx="5" cy="5" r="3.5" fill="currentColor"/>"#,
    };
    static GLYPH_CIRCLE_PARTIAL: Icon = Icon {
        name: "clustivo-glyph-circle-partial",
        view: 10.0,
        body: r#"<circle cx="5" cy="5" r="3.5" stroke="currentColor" stroke-width="1.3" fill="none"/><path d="M5 1.5A3.5 3.5 0 0 1 8.5 5H5Z" fill="currentColor"/>"#,
    };
    static GLYPH_TRIANGLE: Icon = Icon {
        name: "clustivo-glyph-triangle",
        view: 10.0,
        body: r#"<path d="M5 1.4L8.8 8.3H1.2L5 1.4Z" fill="currentColor"/>"#,
    };
    static GLYPH_DIAMOND: Icon = Icon {
        name: "clustivo-glyph-diamond",
        view: 10.0,
        body: r#"<path d="M5 1.1L8.9 5L5 8.9L1.1 5L5 1.1Z" fill="currentColor"/>"#,
    };
    static GLYPH_SQUARE: Icon = Icon {
        name: "clustivo-glyph-square",
        view: 10.0,
        body: r#"<rect x="2" y="2" width="6" height="6" rx="1.2" fill="currentColor"/>"#,
    };
    static GLYPH_CIRCLE_DASHED: Icon = Icon {
        name: "clustivo-glyph-circle-dashed",
        view: 10.0,
        body: r#"<circle cx="5" cy="5" r="3.5" stroke="currentColor" stroke-width="1.2" stroke-dasharray="2 1.8" fill="none"/>"#,
    };
    static ICON_PADLOCK: Icon = Icon {
        name: "clustivo-status-padlock",
        view: 16.0,
        body: r#"<rect x="3.2" y="7" width="9.6" height="6.6" rx="1.4" stroke="currentColor" stroke-width="1.4" fill="none"/><path d="M5.4 7V5A2.6 2.6 0 0 1 10.6 5V7" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" fill="none"/>"#,
    };
    static ICON_SHIELD_ALERT: Icon = Icon {
        name: "clustivo-status-shield-alert",
        view: 16.0,
        body: r#"<path d="M8 1.9L13 3.9V7.8C13 10.9 10.9 13.1 8 14.2C5.1 13.1 3 10.9 3 7.8V3.9L8 1.9Z" stroke="currentColor" stroke-width="1.4" fill="none"/><path d="M8 5.2V8.6M8 10.8H8.01" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" fill="none"/>"#,
    };

    const fn glyph_icon(glyph: StatusGlyph) -> &'static Icon {
        match glyph {
            StatusGlyph::CircleFilled => &GLYPH_CIRCLE_FILLED,
            StatusGlyph::CirclePartial => &GLYPH_CIRCLE_PARTIAL,
            StatusGlyph::Triangle => &GLYPH_TRIANGLE,
            StatusGlyph::Diamond => &GLYPH_DIAMOND,
            StatusGlyph::Square => &GLYPH_SQUARE,
            StatusGlyph::CircleDashed => &GLYPH_CIRCLE_DASHED,
        }
    }

    /// Dual-coded status pill: SVG shape glyph + single-line label + semantic tint.
    #[must_use]
    pub fn status_pill(
        label: &str,
        glyph: StatusGlyph,
        colors: StateColors,
        theme: &ClustivoTheme,
    ) -> El {
        row()
            .shrink_by(0.0)
            .min_w(0.0)
            .center_y()
            .gap(5.0)
            .px(7.0)
            .py(spacing::XS)
            .radius(radius::PILL)
            .fill(colors.bg)
            .border(if theme.high_contrast { 1.5 } else { 1.0 }, colors.border)
            .child(icon(glyph_icon(glyph), 9.0).color(colors.fg).a11y_hidden())
            .child(
                text(label)
                    .font(theme.kit.ty.small_medium)
                    .color(colors.fg)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
    }

    /// Unified toolbar Safety Pill representing Read-Write, Cluster RO, Global RO, PROD, or
    /// Break-Glass unlocked countdown states.
    #[must_use]
    pub fn safety_pill(kind: SafetyPillKind, label: &str, theme: &ClustivoTheme) -> El {
        let (colors, svg, strong_border) = match kind {
            SafetyPillKind::ReadWrite => (theme.k8s.neutral, &ICON_PADLOCK, false),
            SafetyPillKind::ClusterReadOnly => (theme.k8s.read_only, &ICON_PADLOCK, false),
            SafetyPillKind::GlobalReadOnly => (theme.k8s.read_only, &ICON_PADLOCK, true),
            SafetyPillKind::ProdLocked => (theme.k8s.prod_lock, &ICON_SHIELD_ALERT, true),
            SafetyPillKind::BreakGlassUnlocked => (theme.k8s.failed, &ICON_SHIELD_ALERT, true),
        };
        let fill = if kind == SafetyPillKind::ReadWrite {
            rune::Color::TRANSPARENT
        } else {
            colors.bg
        };
        row()
            .shrink_by(0.0)
            .min_w(0.0)
            .center_y()
            .gap(5.0)
            .px(spacing::MD)
            .py(3.0)
            .radius(radius::PILL)
            .fill(fill)
            .border(
                if theme.high_contrast || strong_border {
                    1.5
                } else {
                    1.0
                },
                colors.border,
            )
            .child(icon(svg, 12.0).color(colors.fg).a11y_hidden())
            .child(
                text(label)
                    .font(theme.kit.ty.small_medium)
                    .color(colors.fg)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
    }

    /// Neutral RBAC `NotVisible` badge communicating missing permission without false red errors.
    #[must_use]
    pub fn rbac_not_visible_badge(
        label: &str,
        missing_perm_hint: &str,
        theme: &ClustivoTheme,
    ) -> El {
        row()
            .role("status")
            .label(format!("{label}: {missing_perm_hint}"))
            .help(missing_perm_hint.to_owned())
            .shrink_by(0.0)
            .min_w(0.0)
            .center_y()
            .gap(5.0)
            .px(7.0)
            .py(spacing::XS)
            .radius(radius::PILL)
            .fill(theme.k8s.neutral.bg)
            .border(1.0, theme.k8s.neutral.border)
            .child(
                icon(&GLYPH_CIRCLE_DASHED, 9.0)
                    .color(theme.k8s.neutral.fg)
                    .a11y_hidden(),
            )
            .child(
                text(label)
                    .font(theme.kit.ty.small_medium)
                    .color(theme.k8s.neutral.fg)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
    }

    /// Persistent `SystemContextBannerSlot` building block for RBAC impersonation (`View As`),
    /// tinted in `terminating` purple with read-only enforcement notice and fast exit action.
    #[must_use]
    pub fn impersonation_banner<S: 'static>(
        key: impl Into<String>,
        identity_summary: &str,
        switch_label: &str,
        exit_label: &str,
        theme: &ClustivoTheme,
        on_switch: impl Fn(&mut S, &mut Tx) + 'static,
        on_exit: impl Fn(&mut S, &mut Tx) + 'static,
    ) -> El {
        let k = &theme.kit;
        let colors = theme.k8s.terminating;
        row()
            .key(key.into())
            .role("status")
            .w_full()
            .min_w(0.0)
            .px(spacing::LG)
            .py(6.0)
            .gap(spacing::MD)
            .flex_wrap()
            .shrink()
            .center_y()
            .fill(colors.bg)
            .border(1.0, colors.border)
            .child(
                icon(&ICON_SHIELD_ALERT, 14.0)
                    .color(colors.fg)
                    .a11y_hidden(),
            )
            .child(
                text(identity_summary)
                    .font(k.ty.small_medium)
                    .color(colors.fg)
                    .wrap()
                    .grow(1.0)
                    .min_w(140.0),
            )
            .child(spacer())
            .child(
                Button::new(switch_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(on_switch)
                    .build(k),
            )
            .child(
                Button::new(exit_label)
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(on_exit)
                    .build(k),
            )
    }
}

#[cfg(feature = "rune-ui")]
pub use render::{impersonation_banner, rbac_not_visible_badge, safety_pill, status_pill};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_status_glyph_maps_distinct_shapes_for_color_independence() {
        assert_eq!(
            classify_status_glyph("Running", HealthLevel::Healthy),
            StatusGlyph::CircleFilled
        );
        assert_eq!(
            classify_status_glyph("ContainerCreating", HealthLevel::Pending),
            StatusGlyph::CirclePartial
        );
        assert_eq!(
            classify_status_glyph("Init:1/2", HealthLevel::Pending),
            StatusGlyph::CirclePartial
        );
        assert_eq!(
            classify_status_glyph("Pending", HealthLevel::Pending),
            StatusGlyph::Triangle
        );
        assert_eq!(
            classify_status_glyph("CrashLoopBackOff", HealthLevel::Error),
            StatusGlyph::Diamond
        );
        assert_eq!(
            classify_status_glyph("OOMKilled", HealthLevel::Error),
            StatusGlyph::Diamond
        );
        assert_eq!(
            classify_status_glyph("Terminating", HealthLevel::Warning),
            StatusGlyph::Square
        );
        assert_eq!(
            classify_status_glyph("Unknown", HealthLevel::Unknown),
            StatusGlyph::CircleDashed
        );
    }
}

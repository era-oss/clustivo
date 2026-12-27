//! 4-theme token system built on `rune_kit::Kit` (`Adaptive` Dark, `StudioLight` Light,
//! `HighContrast` WCAG AAA, and `K9sDense` high-density compact mode) with semantic
//! Kubernetes status colors and tabular-numeral typography.

use std::sync::Arc;

use clustivo_types::{CustomThemeSpec, HealthLevel, ThemeKind};
use rune::{Color, ColorScheme, Family, Shadow, TextStyle};
use rune_kit::{Kit, PaletteFocus, PaletteSeed, StateColors};

use crate::state::{FONT_SCALE_DEFAULT, clamp_font_scale};

/// Density = 8 spacing scale tokens (`clustivo_ui_redesign.md` §3.4).
pub mod spacing {
    pub const XS: f32 = 2.0;
    pub const SM: f32 = 4.0;
    pub const MD: f32 = 8.0;
    pub const LG: f32 = 12.0;
    pub const XL: f32 = 16.0;
    pub const XXL: f32 = 24.0;
    pub const XXXL: f32 = 32.0;

    /// Compact `K9sDense` spacing overrides.
    pub const DENSE_XS: f32 = 2.0;
    pub const DENSE_SM: f32 = 3.0;
    pub const DENSE_MD: f32 = 6.0;
    pub const DENSE_LG: f32 = 8.0;
    pub const DENSE_XL: f32 = 12.0;
    pub const DENSE_XXL: f32 = 16.0;
}

/// Corner radius scale tokens (`clustivo_ui_redesign.md` §3.4).
pub mod radius {
    pub const SM: f32 = 4.0;
    pub const MD: f32 = 6.0;
    pub const LG: f32 = 8.0;
    pub const XL: f32 = 10.0;
    pub const PILL: f32 = 999.0;

    pub const DENSE_SM: f32 = 3.0;
    pub const DENSE_MD: f32 = 4.0;
    pub const DENSE_LG: f32 = 6.0;
}

/// Standardized shell chrome heights and widths (`clustivo_ui_redesign.md` §3.4).
pub mod chrome {
    pub const HOTBAR_W: f32 = 52.0;
    pub const ICON_RAIL_W: f32 = 52.0;
    pub const TOOLBAR_H: f32 = 40.0;
    pub const TOOLBAR_H_DENSE: f32 = 36.0;
    pub const TABSTRIP_H: f32 = 30.0;
    pub const TABSTRIP_H_DENSE: f32 = 26.0;
    pub const STATUSBAR_H: f32 = 26.0;
    pub const STATUSBAR_H_DENSE: f32 = 24.0;
    pub const TABLE_ROW_H: f32 = 32.0;
    pub const TABLE_ROW_H_DENSE: f32 = 24.0;
    pub const TABLE_HEADER_H: f32 = 30.0;
    pub const TABLE_HEADER_H_DENSE: f32 = 25.0;
    pub const INSPECTOR_OVERLAY_BREAKPOINT_W: f32 = 1080.0;
}

/// Deterministic layer z-order contract for `rune_kit::root(body, layer)`.
pub mod z_index {
    pub const BASE_SHELL: u8 = 0;
    pub const STICKY_HEADERS: u8 = 10;
    pub const POPOVERS: u8 = 20;
    pub const FLOATING_MODALS: u8 = 30;
    pub const SAFETY_DIALOGS: u8 = 40;
    pub const TOASTS_TOOLTIPS: u8 = 50;
}

/// Semantic Kubernetes status colors tuned per theme.
#[derive(Clone, Copy, Debug)]
pub struct K8sStatusPalette {
    /// `Running` / `Ready` / `Active` / `Bound` / `Succeeded` (green).
    pub running: StateColors,
    /// `Pending` / `Progressing` / `Rebinding` (amber).
    pub pending: StateColors,
    /// `ContainerCreating` / `PodInitializing` / `Init:` (distinct sky-cyan).
    pub creating: StateColors,
    /// `CrashLoopBackOff` / `OOMKilled` / `ImagePullBackOff` / `Failed` / `Error` (red).
    pub failed: StateColors,
    /// `Terminating` / `Evicted` / `Completed` (purple).
    pub terminating: StateColors,
    /// Production cluster safety lock / top accent bar (crimson).
    pub prod_lock: StateColors,
    /// Global or per-cluster Read-Only badge (amber).
    pub read_only: StateColors,
    /// Neutral / `NotVisible` / unknown states.
    pub neutral: StateColors,
}

/// Complete Clustivo design tokens wrapping [`rune_kit::Kit`].
#[derive(Clone, Debug)]
pub struct ClustivoTheme {
    pub kind: ThemeKind,
    pub dark: bool,
    pub dense: bool,
    pub high_contrast: bool,
    pub kit: Kit,
    pub k8s: K8sStatusPalette,
    pub surface_glass: Color,
    pub card_shadow: Vec<Shadow>,
    pub row_height: f32,
    pub header_height: f32,
    pub cell_pad: f32,
    pub ty_page_title: TextStyle,
    pub ty_section: TextStyle,
    pub ty_overline: TextStyle,
    pub ty_kpi: TextStyle,
    pub ty_mono_num: TextStyle,
    pub ty_mono_code: TextStyle,
    pub pod_colors: [Color; 8],
}

fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: rune::theme::srgb_decode(r as f32 / 255.0),
        g: rune::theme::srgb_decode(g as f32 / 255.0),
        b: rune::theme::srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

/// Parses a `#RRGGBB` or `RRGGBB` hex string safely into a linear-space Rune [`Color`].
#[must_use]
pub fn parse_hex_rgb(hex: &str) -> Option<Color> {
    let raw = hex.trim().strip_prefix('#').unwrap_or(hex.trim());
    if raw.len() != 6 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
    let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
    let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
    Some(rgb(r, g, b))
}

fn ensure_contrast(fg: Color, bg: Color, min_ratio: f32) -> Color {
    if contrast_ratio(fg, bg) >= min_ratio {
        return fg;
    }
    let target = if relative_luminance(bg) < 0.35 {
        rgb(255, 255, 255)
    } else {
        rgb(15, 20, 30)
    };
    for step in 1..=10 {
        let t = (step as f32) * 0.1;
        let candidate = fg.mix(target, t);
        if contrast_ratio(candidate, bg) >= min_ratio {
            return candidate;
        }
    }
    target
}

fn state_role(bg: Color, fg: Color, high_contrast: bool, dark: bool) -> StateColors {
    if high_contrast {
        StateColors {
            bg: bg.mix(fg, 0.03),
            fg,
            border: fg,
            icon: fg,
        }
    } else if dark {
        StateColors {
            bg: bg.mix(fg, 0.07),
            fg,
            border: bg.mix(fg, 0.34),
            icon: fg,
        }
    } else {
        StateColors {
            bg: bg.mix(fg, 0.09),
            fg,
            border: bg.mix(fg, 0.36),
            icon: fg,
        }
    }
}

/// Computes WCAG 2.1 relative luminance for a linear-space Rune [`Color`].
#[must_use]
pub fn relative_luminance(c: Color) -> f32 {
    0.2126 * c.r.clamp(0.0, 1.0) + 0.7152 * c.g.clamp(0.0, 1.0) + 0.0722 * c.b.clamp(0.0, 1.0)
}

/// Computes WCAG 2.1 contrast ratio (`1.0..=21.0`) between two linear-space Rune [`Color`]s.
#[must_use]
pub fn contrast_ratio(a: Color, b: Color) -> f32 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Picks either near-black (`#0B1018`) or pure white (`#FFFFFF`) text ink, whichever achieves
/// the higher WCAG 2.1 contrast ratio against `bg`.
#[must_use]
pub fn contrasting_ink(bg: Color) -> Color {
    let dark = rgb(11, 16, 24);
    let light = rgb(255, 255, 255);
    if contrast_ratio(dark, bg) >= contrast_ratio(light, bg) {
        dark
    } else {
        light
    }
}

/// Applies a subtle cluster accent tint to chrome surfaces (`3%` non-prod, `4%` prod)
/// so operators maintain instant cluster awareness while keeping foreground contrast safe.
#[must_use]
pub fn tint_surface_for_cluster(base: Color, accent: Color, is_prod: bool) -> Color {
    let factor = if is_prod { 0.04 } else { 0.03 };
    base.mix(accent, factor)
}

fn scale_text_style(mut ts: TextStyle, scale: f32) -> TextStyle {
    if (scale - 1.0).abs() <= 0.001 {
        return ts;
    }
    ts.size = (ts.size * scale * 10.0).round() / 10.0;
    ts.line_height = (ts.line_height * scale * 10.0).round() / 10.0;
    ts
}

struct ElevationStops {
    bg_deep: Color,
    bg_base: Color,
    layer_01: Color,
    layer_02: Color,
    layer_03: Color,
    layer_04: Color,
}

/// Returns the window [`ColorScheme`] for `kind`.
#[must_use]
pub const fn theme_color_scheme(kind: ThemeKind) -> ColorScheme {
    match kind {
        ThemeKind::Adaptive => ColorScheme::System,
        ThemeKind::StudioLight => ColorScheme::Light,
        ThemeKind::HighContrast | ThemeKind::K9sDense => ColorScheme::Dark,
    }
}

impl ClustivoTheme {
    #[must_use]
    pub fn resolve(kind: ThemeKind, system_dark: bool) -> Self {
        Self::resolve_with_font_scale(kind, system_dark, FONT_SCALE_DEFAULT)
    }

    #[must_use]
    pub fn resolve_with_font_scale(kind: ThemeKind, system_dark: bool, font_scale: f32) -> Self {
        Self::resolve_with_overrides(kind, system_dark, font_scale, None, None)
    }

    /// Resolves a theme with optional `F-21.8` custom accent hex and community theme pack.
    /// Contrast guardrails preserve WCAG AA (`>= 4.5:1`) or AAA (`>= 7.0:1` for `HighContrast`).
    #[must_use]
    pub fn resolve_with_overrides(
        kind: ThemeKind,
        system_dark: bool,
        font_scale: f32,
        custom_accent_hex: Option<&str>,
        custom_theme: Option<&CustomThemeSpec>,
    ) -> Self {
        let mut theme = Self::resolve_base(kind, system_dark, font_scale);
        if kind == ThemeKind::HighContrast {
            return theme;
        }
        let min_ratio = 4.5;
        if let Some(pack) = custom_theme {
            if let Some(bg) = parse_hex_rgb(&pack.bg_canvas) {
                theme.kit.c.page = bg;
                theme.kit.c.bg_base = bg;
                theme.kit.c.bg_deep = bg.mix(Color::BLACK, if pack.is_dark { 0.3 } else { 0.05 });
            }
            if let Some(surf) = parse_hex_rgb(&pack.bg_surface) {
                theme.kit.c.layer_01 = surf;
                theme.kit.c.surface_weak = surf;
                theme.kit.c.surface_raised = surf;
                theme.kit.c.surface_raised_base = surf;
                theme.surface_glass = surf.alpha(if pack.is_dark { 0.92 } else { 0.95 });
            }
            if let Some(elev) = parse_hex_rgb(&pack.bg_elevated) {
                theme.kit.c.layer_02 = elev;
                theme.kit.c.surface_base = elev;
                theme.kit.c.bg_button_neutral = elev;
                theme.kit.c.layer_03 = elev.mix(
                    if pack.is_dark {
                        Color::WHITE
                    } else {
                        Color::BLACK
                    },
                    0.06,
                );
                theme.kit.c.layer_04 = elev.mix(
                    if pack.is_dark {
                        Color::WHITE
                    } else {
                        Color::BLACK
                    },
                    0.12,
                );
            }
            if let Some(border) = parse_hex_rgb(&pack.border_base) {
                theme.kit.c.border_base = border;
                theme.kit.c.std_border = border;
                theme.kit.c.border_weak = border.mix(theme.kit.c.bg_base, 0.35);
            }
            if let Some(fg) = parse_hex_rgb(&pack.text_primary) {
                let safe_fg = ensure_contrast(fg, theme.kit.c.bg_base, min_ratio);
                theme.kit.c.text_base = safe_fg;
                theme.kit.c.text_strong = safe_fg;
            }
            if let Some(muted) = parse_hex_rgb(&pack.text_muted) {
                let safe_muted = ensure_contrast(muted, theme.kit.c.bg_base, min_ratio);
                theme.kit.c.text_muted = safe_muted;
                theme.kit.c.text_weak = safe_muted;
            }
            if let Some(ok) = pack.ok_hex.as_deref().and_then(parse_hex_rgb) {
                let safe = ensure_contrast(ok, theme.kit.c.bg_base, min_ratio);
                theme.k8s.running = state_role(theme.kit.c.bg_base, safe, false, pack.is_dark);
                theme.kit.c.success = theme.k8s.running;
            }
            if let Some(warn) = pack.warn_hex.as_deref().and_then(parse_hex_rgb) {
                let safe = ensure_contrast(warn, theme.kit.c.bg_base, min_ratio);
                theme.k8s.pending = state_role(theme.kit.c.bg_base, safe, false, pack.is_dark);
                theme.k8s.read_only = theme.k8s.pending;
                theme.kit.c.warning = theme.k8s.pending;
            }
            if let Some(err) = pack.err_hex.as_deref().and_then(parse_hex_rgb) {
                let safe = ensure_contrast(err, theme.kit.c.bg_base, min_ratio);
                theme.k8s.failed = state_role(theme.kit.c.bg_base, safe, false, pack.is_dark);
                theme.kit.c.danger = theme.k8s.failed;
            }
            if let Some(acc) = parse_hex_rgb(&pack.accent_hex) {
                let safe_acc = ensure_contrast(acc, theme.kit.c.bg_base, min_ratio);
                theme.kit.c.text_accent = safe_acc;
                theme.kit.c.border_focus = safe_acc;
                theme.kit.c.info = state_role(theme.kit.c.bg_base, safe_acc, false, pack.is_dark);
            }
            theme.dark = pack.is_dark;
        }
        if let Some(accent) = custom_accent_hex.and_then(parse_hex_rgb) {
            let safe_acc = ensure_contrast(accent, theme.kit.c.bg_base, min_ratio);
            theme.kit.c.text_accent = safe_acc;
            theme.kit.c.border_focus = safe_acc;
            theme.kit.c.info = state_role(theme.kit.c.bg_base, safe_acc, false, theme.dark);
        }
        theme
    }

    fn resolve_base(kind: ThemeKind, system_dark: bool, font_scale: f32) -> Self {
        let font_scale = clamp_font_scale(font_scale);
        let is_light =
            kind == ThemeKind::StudioLight || (kind == ThemeKind::Adaptive && !system_dark);
        let high_contrast = kind == ThemeKind::HighContrast;
        let dense = kind == ThemeKind::K9sDense;

        let (
            seed,
            dark,
            stops,
            running_fg,
            pending_fg,
            failed_fg,
            terminating_fg,
            prod_fg,
            info_fg,
            focus,
        ) = match kind {
            ThemeKind::StudioLight => (
                PaletteSeed {
                    bg: rgb(246, 248, 251),
                    fg: rgb(15, 23, 42),
                    accent: rgb(3, 105, 161),
                },
                false,
                ElevationStops {
                    bg_deep: rgb(234, 238, 244),
                    bg_base: rgb(246, 248, 251),
                    layer_01: rgb(255, 255, 255),
                    layer_02: rgb(237, 241, 247),
                    layer_03: rgb(226, 232, 240),
                    layer_04: rgb(209, 218, 230),
                },
                rgb(20, 83, 45),
                rgb(133, 77, 14),
                rgb(153, 27, 27),
                rgb(109, 40, 217),
                rgb(159, 18, 57),
                rgb(3, 105, 161),
                PaletteFocus::Accent,
            ),
            ThemeKind::Adaptive if !system_dark => (
                PaletteSeed {
                    bg: rgb(246, 248, 251),
                    fg: rgb(15, 23, 42),
                    accent: rgb(3, 105, 161),
                },
                false,
                ElevationStops {
                    bg_deep: rgb(234, 238, 244),
                    bg_base: rgb(246, 248, 251),
                    layer_01: rgb(255, 255, 255),
                    layer_02: rgb(237, 241, 247),
                    layer_03: rgb(226, 232, 240),
                    layer_04: rgb(209, 218, 230),
                },
                rgb(20, 83, 45),
                rgb(133, 77, 14),
                rgb(153, 27, 27),
                rgb(109, 40, 217),
                rgb(159, 18, 57),
                rgb(3, 105, 161),
                PaletteFocus::Accent,
            ),
            ThemeKind::Adaptive => (
                // Obsidian Slate Dark (`#0C1018` canvas / `#131926` surface)
                PaletteSeed {
                    bg: rgb(12, 16, 24),
                    fg: rgb(241, 245, 249),
                    accent: rgb(56, 189, 248),
                },
                true,
                ElevationStops {
                    bg_deep: rgb(8, 11, 17),
                    bg_base: rgb(12, 16, 24),
                    layer_01: rgb(19, 25, 38),
                    layer_02: rgb(27, 35, 53),
                    layer_03: rgb(36, 47, 70),
                    layer_04: rgb(46, 60, 88),
                },
                rgb(74, 222, 128),
                rgb(251, 191, 36),
                rgb(252, 165, 165),
                rgb(216, 180, 254),
                rgb(253, 164, 175),
                rgb(125, 211, 252),
                PaletteFocus::Accent,
            ),
            ThemeKind::HighContrast => (
                PaletteSeed {
                    bg: rgb(5, 5, 5),
                    fg: rgb(255, 255, 255),
                    accent: rgb(56, 242, 255),
                },
                true,
                ElevationStops {
                    bg_deep: rgb(0, 0, 0),
                    bg_base: rgb(5, 5, 5),
                    layer_01: rgb(17, 17, 17),
                    layer_02: rgb(31, 31, 31),
                    layer_03: rgb(46, 46, 46),
                    layer_04: rgb(62, 62, 62),
                },
                rgb(52, 255, 158),
                rgb(255, 232, 56),
                rgb(255, 148, 148),
                rgb(232, 168, 255),
                rgb(255, 143, 177),
                rgb(84, 236, 255),
                PaletteFocus::Ink,
            ),
            ThemeKind::K9sDense => (
                PaletteSeed {
                    bg: rgb(13, 17, 23),
                    fg: rgb(230, 237, 243),
                    accent: rgb(0, 215, 255),
                },
                true,
                ElevationStops {
                    bg_deep: rgb(9, 12, 16),
                    bg_base: rgb(13, 17, 23),
                    layer_01: rgb(19, 25, 34),
                    layer_02: rgb(27, 35, 48),
                    layer_03: rgb(36, 46, 62),
                    layer_04: rgb(47, 59, 78),
                },
                rgb(74, 222, 128),
                rgb(255, 191, 36),
                rgb(255, 134, 134),
                rgb(216, 156, 255),
                rgb(255, 128, 154),
                rgb(64, 224, 255),
                PaletteFocus::Accent,
            ),
        };

        let mut kit = Kit::from_palette_focus(seed, focus);
        kit.c.page = stops.bg_base;
        kit.c.bg_deep = stops.bg_deep;
        kit.c.bg_base = stops.bg_base;
        kit.c.layer_01 = stops.layer_01;
        kit.c.layer_02 = stops.layer_02;
        kit.c.layer_03 = stops.layer_03;
        kit.c.layer_04 = stops.layer_04;
        kit.c.bg_button_neutral = stops.layer_02;
        kit.c.surface_weak = stops.layer_01;
        kit.c.surface_raised = stops.layer_01;
        kit.c.surface_raised_base = stops.layer_01;
        kit.c.surface_base = stops.layer_02;
        kit.c.surface_disabled = stops.layer_02;
        kit.c.surface_raised_hover = stops.layer_03;

        if is_light {
            kit.c.text_base = rgb(15, 23, 42);
            kit.c.text_strong = rgb(15, 23, 42);
            kit.c.text_muted = rgb(71, 85, 105);
            kit.c.text_weak = rgb(71, 85, 105);
            kit.c.text_faint = rgb(100, 116, 139);
            kit.c.text_accent = rgb(3, 105, 161);
            kit.c.border_focus = rgb(3, 105, 161);
            kit.c.border_muted = rgb(230, 236, 244);
            kit.c.border_weak = rgb(214, 223, 236);
            kit.c.border_base = rgb(196, 208, 224);
            kit.c.border_strong = rgb(154, 169, 190);
            kit.c.std_border = rgb(196, 208, 224);
        } else if high_contrast {
            kit.c.text_base = rgb(255, 255, 255);
            kit.c.text_strong = rgb(255, 255, 255);
            kit.c.text_muted = rgb(226, 232, 240);
            kit.c.text_weak = rgb(226, 232, 240);
            kit.c.text_faint = rgb(196, 202, 212);
            kit.c.text_accent = rgb(56, 242, 255);
            kit.c.border_focus = rgb(56, 242, 255);
            kit.c.border_muted = rgb(140, 144, 156);
            kit.c.border_weak = rgb(180, 184, 196);
            kit.c.border_base = rgb(224, 228, 236);
            kit.c.border_strong = rgb(255, 255, 255);
            kit.c.std_border = rgb(224, 228, 236);
        } else if kind == ThemeKind::Adaptive {
            kit.c.text_base = rgb(241, 245, 249);
            kit.c.text_strong = rgb(241, 245, 249);
            kit.c.text_muted = rgb(168, 181, 200);
            kit.c.text_weak = rgb(168, 181, 200);
            kit.c.text_faint = rgb(125, 141, 166);
            kit.c.text_accent = rgb(56, 189, 248);
            kit.c.border_focus = rgb(56, 189, 248);
            kit.c.border_muted = rgb(30, 39, 59);
            kit.c.border_weak = rgb(40, 52, 77);
            kit.c.border_base = rgb(54, 69, 100);
            kit.c.border_strong = rgb(78, 98, 138);
            kit.c.std_border = rgb(54, 69, 100);
        } else {
            kit.c.border_muted = stops.layer_02;
            kit.c.border_weak = stops.layer_03;
            kit.c.border_base = stops.layer_04;
            kit.c.border_strong = stops.layer_04.mix(kit.c.text_muted, 0.35);
            kit.c.std_border = stops.layer_04;
        }

        let min_text_ratio = if high_contrast { 7.0 } else { 4.5 };
        kit.c.text_faint = ensure_contrast(kit.c.text_faint, stops.bg_base, min_text_ratio);
        kit.c.text_faint = ensure_contrast(kit.c.text_faint, stops.layer_01, min_text_ratio);
        kit.c.text_faint = ensure_contrast(kit.c.text_faint, stops.layer_02, min_text_ratio);

        let role_base_bg = if high_contrast {
            stops.bg_deep
        } else {
            stops.bg_base
        };
        let creating_fg = if high_contrast {
            rgb(102, 224, 255)
        } else if is_light {
            rgb(14, 116, 144)
        } else {
            rgb(103, 232, 249)
        };
        let k8s = K8sStatusPalette {
            running: state_role(role_base_bg, running_fg, high_contrast, dark),
            pending: state_role(role_base_bg, pending_fg, high_contrast, dark),
            creating: state_role(role_base_bg, creating_fg, high_contrast, dark),
            failed: state_role(role_base_bg, failed_fg, high_contrast, dark),
            terminating: state_role(role_base_bg, terminating_fg, high_contrast, dark),
            prod_lock: state_role(role_base_bg, prod_fg, high_contrast, dark),
            read_only: state_role(role_base_bg, pending_fg, high_contrast, dark),
            neutral: StateColors {
                bg: if high_contrast {
                    stops.bg_deep
                } else {
                    stops.layer_02
                },
                fg: kit.c.text_muted,
                border: kit.c.border_weak,
                icon: kit.c.text_muted,
            },
        };

        kit.c.success = k8s.running;
        kit.c.warning = k8s.pending;
        kit.c.danger = k8s.failed;
        kit.c.info = state_role(role_base_bg, info_fg, high_contrast, dark);
        kit.c.scrim = if high_contrast {
            Color::BLACK.alpha(0.82)
        } else if is_light {
            rgb(15, 23, 42).alpha(0.46)
        } else {
            Color::BLACK.alpha(0.68)
        };

        let surface_glass = if high_contrast {
            stops.layer_01
        } else if is_light {
            stops.layer_01.alpha(0.95)
        } else {
            stops.layer_01.alpha(0.92)
        };

        let card_shadow = if high_contrast {
            Vec::new()
        } else if is_light {
            vec![
                Shadow {
                    x: 0.0,
                    y: 1.0,
                    blur: 3.0,
                    spread: 0.0,
                    color: Color::BLACK.alpha(0.06),
                    inset: false,
                },
                Shadow {
                    x: 0.0,
                    y: 4.0,
                    blur: 12.0,
                    spread: 0.0,
                    color: Color::BLACK.alpha(0.04),
                    inset: false,
                },
            ]
        } else {
            vec![Shadow {
                x: 0.0,
                y: 2.0,
                blur: 8.0,
                spread: 0.0,
                color: Color::BLACK.alpha(0.26),
                inset: false,
            }]
        };

        // Scale kit typography if needed.
        if (font_scale - 1.0).abs() > 0.001 {
            kit.ty.body = scale_text_style(kit.ty.body, font_scale);
            kit.ty.body_medium = scale_text_style(kit.ty.body_medium, font_scale);
            kit.ty.small = scale_text_style(kit.ty.small, font_scale);
            kit.ty.small_medium = scale_text_style(kit.ty.small_medium, font_scale);
            kit.ty.mono = scale_text_style(kit.ty.mono, font_scale);
            kit.ty.text_small = scale_text_style(kit.ty.text_small, font_scale);
            kit.ty.text_small_medium = scale_text_style(kit.ty.text_small_medium, font_scale);
        }

        let ty_page_title = scale_text_style(
            TextStyle {
                size: 15.0,
                weight: 650.0,
                line_height: 20.0,
                family: Family::Sans,
                ..kit.ty.body
            },
            font_scale,
        );
        let ty_section = scale_text_style(
            TextStyle {
                size: 13.0,
                weight: 600.0,
                line_height: 18.0,
                family: Family::Sans,
                ..kit.ty.body
            },
            font_scale,
        );
        let ty_overline = scale_text_style(
            TextStyle {
                size: 10.5,
                weight: 650.0,
                line_height: 14.0,
                family: Family::Sans,
                ..kit.ty.small
            },
            font_scale,
        );
        let ty_kpi = scale_text_style(
            TextStyle {
                size: 21.0,
                weight: 700.0,
                line_height: 26.0,
                family: Family::Sans,
                features: "'tnum' 1, 'zero' 1",
                ..kit.ty.body
            },
            font_scale,
        );
        let ty_mono_num = scale_text_style(
            TextStyle {
                size: if dense { 11.5 } else { 12.0 },
                weight: 500.0,
                line_height: if dense { 15.0 } else { 17.0 },
                family: Family::Mono,
                features: "'tnum' 1, 'zero' 1",
                ..kit.ty.mono
            },
            font_scale,
        );
        let ty_mono_code = scale_text_style(
            TextStyle {
                size: if dense { 11.5 } else { 12.0 },
                weight: 400.0,
                line_height: if dense { 16.0 } else { 18.0 },
                family: Family::Mono,
                ..kit.ty.mono
            },
            font_scale,
        );

        let (row_height, header_height, cell_pad) = if dense {
            (
                chrome::TABLE_ROW_H_DENSE * font_scale,
                chrome::TABLE_HEADER_H_DENSE * font_scale,
                spacing::DENSE_MD,
            )
        } else {
            (
                chrome::TABLE_ROW_H * font_scale,
                chrome::TABLE_HEADER_H * font_scale,
                10.0,
            )
        };

        let pod_colors = if dark {
            [
                rgb(56, 189, 248),
                rgb(74, 222, 128),
                rgb(250, 204, 21),
                rgb(192, 132, 252),
                rgb(251, 146, 60),
                rgb(45, 212, 191),
                rgb(244, 114, 182),
                rgb(147, 162, 255),
            ]
        } else {
            [
                rgb(3, 105, 161),
                rgb(21, 128, 61),
                rgb(180, 83, 9),
                rgb(126, 34, 206),
                rgb(194, 65, 12),
                rgb(15, 118, 110),
                rgb(190, 24, 93),
                rgb(67, 56, 202),
            ]
        };

        Self {
            kind,
            dark,
            dense,
            high_contrast,
            kit,
            k8s,
            surface_glass,
            card_shadow,
            row_height,
            header_height,
            cell_pad,
            ty_page_title,
            ty_section,
            ty_overline,
            ty_kpi,
            ty_mono_num,
            ty_mono_code,
            pod_colors,
        }
    }

    /// Maps a Kubernetes status phrase or [`HealthLevel`] to its semantic [`StateColors`].
    #[must_use]
    pub fn status_colors(&self, phase: &str, health: HealthLevel) -> StateColors {
        let lower = phase.to_ascii_lowercase();
        if lower.contains("terminating") || lower.contains("evicted") {
            return self.k8s.terminating;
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
            return self.k8s.failed;
        }
        if lower.contains("creating")
            || lower.contains("podinitializing")
            || lower.contains("init:")
        {
            return self.k8s.creating;
        }
        if lower.contains("pending")
            || lower.contains("warning")
            || lower.contains("degraded")
            || lower.contains("progressing")
            || health == HealthLevel::Pending
            || health == HealthLevel::Warning
        {
            return self.k8s.pending;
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
            return self.k8s.running;
        }
        self.k8s.neutral
    }
}

type ThemeCacheEntry = (
    (ThemeKind, bool, u16, Option<String>, Option<String>),
    Arc<ClustivoTheme>,
);

/// Thread-local cached theme resolver keyed by `(ThemeKind, system_dark, font_scale_pct)`.
#[must_use]
pub fn resolve_cached_theme(
    kind: ThemeKind,
    system_dark: bool,
    font_scale: f32,
) -> Arc<ClustivoTheme> {
    resolve_cached_theme_with_overrides(kind, system_dark, font_scale, None, None)
}

/// Thread-local cached theme resolver supporting `F-21.8` custom accent hex & community theme pack.
#[must_use]
pub fn resolve_cached_theme_with_overrides(
    kind: ThemeKind,
    system_dark: bool,
    font_scale: f32,
    custom_accent_hex: Option<&str>,
    custom_theme: Option<&CustomThemeSpec>,
) -> Arc<ClustivoTheme> {
    let clamped = clamp_font_scale(font_scale);
    let scale_key = (clamped * 100.0).round() as u16;
    let accent_key = custom_accent_hex.map(str::to_owned);
    let theme_id_key = custom_theme.map(|t| t.id.clone());
    let cache_key = (kind, system_dark, scale_key, accent_key, theme_id_key);
    thread_local! {
        static CACHE: std::cell::RefCell<Vec<ThemeCacheEntry>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some((_, theme)) = cache.iter().find(|(key, _)| *key == cache_key) {
            return Arc::clone(theme);
        }
        let theme = Arc::new(ClustivoTheme::resolve_with_overrides(
            kind,
            system_dark,
            clamped,
            custom_accent_hex,
            custom_theme,
        ));
        if cache.len() >= 16 {
            cache.clear();
        }
        cache.push((cache_key, Arc::clone(&theme)));
        theme
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_status_badges_meet_wcag_aa_and_high_contrast_aaa() {
        let cases = [
            (ThemeKind::Adaptive, true, 4.5, "AdaptiveDark"),
            (ThemeKind::Adaptive, false, 4.5, "AdaptiveLight"),
            (ThemeKind::StudioLight, false, 4.5, "StudioLight"),
            (ThemeKind::K9sDense, true, 4.5, "K9sDense"),
            (ThemeKind::HighContrast, true, 7.0, "HighContrast"),
        ];

        for (kind, dark, min_ratio, name) in cases {
            let theme = ClustivoTheme::resolve(kind, dark);
            let roles = [
                ("running", theme.k8s.running),
                ("pending", theme.k8s.pending),
                ("creating", theme.k8s.creating),
                ("failed", theme.k8s.failed),
                ("terminating", theme.k8s.terminating),
                ("prod_lock", theme.k8s.prod_lock),
                ("read_only", theme.k8s.read_only),
                ("info", theme.kit.c.info),
                ("neutral", theme.k8s.neutral),
            ];
            for (role_name, colors) in roles {
                let ratio = contrast_ratio(colors.fg, colors.bg);
                assert!(
                    ratio >= min_ratio,
                    "{name} badge `{role_name}` contrast {ratio:.2}:1 < required {min_ratio:.1}:1"
                );
            }
        }
    }

    #[test]
    fn text_roles_and_pod_colors_meet_wcag_aa_and_high_contrast_aaa() {
        let cases = [
            (ThemeKind::Adaptive, true, 4.5, "AdaptiveDark"),
            (ThemeKind::Adaptive, false, 4.5, "AdaptiveLight"),
            (ThemeKind::StudioLight, false, 4.5, "StudioLight"),
            (ThemeKind::K9sDense, true, 4.5, "K9sDense"),
            (ThemeKind::HighContrast, true, 7.0, "HighContrast"),
        ];

        for (kind, dark, min_ratio, name) in cases {
            let theme = ClustivoTheme::resolve(kind, dark);
            let text_roles = [
                ("text_base", theme.kit.c.text_base),
                ("text_muted", theme.kit.c.text_muted),
                ("text_accent", theme.kit.c.text_accent),
            ];
            let surfaces = [
                ("layer_00", theme.kit.c.bg_base),
                ("layer_01", theme.kit.c.layer_01),
                ("layer_02", theme.kit.c.layer_02),
            ];
            for (text_name, fg) in text_roles {
                for (surface_name, bg) in surfaces {
                    let ratio = contrast_ratio(fg, bg);
                    assert!(
                        ratio >= min_ratio,
                        "{name} `{text_name}` on `{surface_name}` contrast {ratio:.2}:1 < required {min_ratio:.1}:1"
                    );
                }
            }
            for (surface_name, bg) in surfaces {
                let ratio = contrast_ratio(theme.kit.c.text_faint, bg);
                assert!(
                    ratio >= min_ratio,
                    "{name} `text_faint` on `{surface_name}` contrast {ratio:.2}:1 < required {min_ratio:.1}:1"
                );
            }

            let status_roles = [
                ("running", theme.k8s.running.fg),
                ("pending", theme.k8s.pending.fg),
                ("creating", theme.k8s.creating.fg),
                ("failed", theme.k8s.failed.fg),
                ("terminating", theme.k8s.terminating.fg),
                ("prod_lock", theme.k8s.prod_lock.fg),
                ("read_only", theme.k8s.read_only.fg),
                ("info", theme.kit.c.info.fg),
            ];
            for (role_name, fg) in status_roles {
                for (surface_name, bg) in surfaces {
                    let ratio = contrast_ratio(fg, bg);
                    assert!(
                        ratio >= min_ratio,
                        "{name} status `{role_name}` on `{surface_name}` contrast {ratio:.2}:1 < required {min_ratio:.1}:1"
                    );
                }
            }

            let pod_surfaces = [
                ("layer_00", theme.kit.c.bg_base),
                ("layer_01", theme.kit.c.layer_01),
            ];
            for (idx, pod_fg) in theme.pod_colors.iter().copied().enumerate() {
                for (surface_name, bg) in pod_surfaces {
                    let ratio = contrast_ratio(pod_fg, bg);
                    assert!(
                        ratio >= min_ratio,
                        "{name} `pod_colors[{idx}]` on `{surface_name}` contrast {ratio:.2}:1 < required {min_ratio:.1}:1"
                    );
                }
            }
        }
    }

    #[test]
    fn contrasting_ink_picks_higher_wcag_ratio() {
        let samples = [
            rgb(11, 16, 24),
            rgb(255, 255, 255),
            rgb(250, 204, 21), // bright yellow
            rgb(163, 230, 53), // lime
            rgb(56, 189, 248), // sky cyan
            rgb(3, 105, 161),  // deep sky
            rgb(153, 27, 27),  // dark red
            rgb(220, 38, 38),  // mid red
            rgb(148, 163, 184),
        ];
        for bg in samples {
            let fg = contrasting_ink(bg);
            let ratio = contrast_ratio(fg, bg);
            assert!(
                ratio >= 4.5,
                "contrasting_ink ratio {ratio:.2}:1 < 4.5:1 for bg {bg:?}"
            );
            let alt = if fg == rgb(255, 255, 255) {
                rgb(11, 16, 24)
            } else {
                rgb(255, 255, 255)
            };
            assert!(ratio >= contrast_ratio(alt, bg));
        }
    }

    #[test]
    fn obsidian_slate_and_precision_paper_tokens_and_cluster_tint_stay_accessible() {
        let dark = ClustivoTheme::resolve(ThemeKind::Adaptive, true);
        assert_eq!(dark.kit.c.bg_base, rgb(12, 16, 24));
        assert_eq!(dark.kit.c.layer_01, rgb(19, 25, 38));
        assert_eq!(dark.kit.c.bg_deep, rgb(8, 11, 17));
        assert!(dark.kit.c.scrim.a >= 0.65);

        let light = ClustivoTheme::resolve(ThemeKind::StudioLight, false);
        assert_eq!(light.kit.c.bg_base, rgb(246, 248, 251));
        assert_eq!(light.kit.c.layer_01, rgb(255, 255, 255));
        assert!(light.kit.c.scrim.a >= 0.45);
        assert!(relative_luminance(light.kit.c.scrim) < 0.05);

        let hc = ClustivoTheme::resolve(ThemeKind::HighContrast, true);
        assert_eq!(hc.kit.c.bg_base, rgb(5, 5, 5));
        assert!(hc.kit.c.scrim.a >= 0.80);

        let accents = [
            rgb(239, 68, 68),
            rgb(250, 204, 21),
            rgb(34, 197, 94),
            rgb(56, 189, 248),
            rgb(168, 85, 247),
            rgb(255, 255, 255),
            rgb(0, 0, 0),
        ];
        for (kind, sys_dark, min_ratio, name) in [
            (ThemeKind::Adaptive, true, 4.5, "ObsidianSlate"),
            (ThemeKind::StudioLight, false, 4.5, "PrecisionPaper"),
            (ThemeKind::K9sDense, true, 4.5, "K9sDense"),
            (ThemeKind::HighContrast, true, 7.0, "HighContrast"),
        ] {
            let theme = ClustivoTheme::resolve(kind, sys_dark);
            for accent in accents {
                for is_prod in [false, true] {
                    let tinted = tint_surface_for_cluster(theme.kit.c.bg_deep, accent, is_prod);
                    let base_ratio = contrast_ratio(theme.kit.c.text_base, tinted);
                    let muted_ratio = contrast_ratio(theme.kit.c.text_muted, tinted);
                    assert!(
                        base_ratio >= min_ratio,
                        "{name} tinted text_base contrast {base_ratio:.2}:1 < {min_ratio:.1}:1 (prod={is_prod})"
                    );
                    assert!(
                        muted_ratio >= min_ratio,
                        "{name} tinted text_muted contrast {muted_ratio:.2}:1 < {min_ratio:.1}:1 (prod={is_prod})"
                    );
                }
            }
        }
    }
}

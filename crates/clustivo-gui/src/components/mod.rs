//! Shared Phase 1 UI design system components and pure navigation/extension metadata.
//!
//! Pure data structures ([`nav_registry`], [`status::StatusGlyph`], [`status::SafetyPillKind`])
//! always compile even under `--no-default-features`, while `rune` / `rune-kit` renderers are
//! gated behind `#[cfg(feature = "rune-ui")]`.

#[cfg(feature = "rune-ui")]
pub mod icon_btn;
#[cfg(feature = "rune-ui")]
pub mod modal;
pub mod nav_registry;
#[cfg(feature = "rune-ui")]
pub mod skeleton;
pub mod status;
#[cfg(feature = "rune-ui")]
pub mod workbench;

#[cfg(feature = "rune-ui")]
pub use icon_btn::{IconChromeButton, IconChromeVariant};
#[cfg(feature = "rune-ui")]
pub use modal::ModalFrame;
pub use nav_registry::{
    AddonPredicate, BottomDockSlot, EXTENSION_SLOTS, ExtensionSlotKind, ExtensionSlotSpec,
    GlobalNavSection, InspectorTabSlot, NAV_ITEMS, NavContribution, NavGroup, NavRegistry,
    PaletteProvider, PulseWidgetSlot, SystemContextBannerSlot, TableToolSlot,
};
#[cfg(feature = "rune-ui")]
pub use skeleton::{skeleton_bar, skeleton_card, skeleton_table_rows};
pub use status::{SafetyPillKind, StatusGlyph, classify_status_glyph};
#[cfg(feature = "rune-ui")]
pub use status::{impersonation_banner, rbac_not_visible_badge, safety_pill, status_pill};
#[cfg(feature = "rune-ui")]
pub use workbench::{
    ActionOverflowMenu, KpiItem, MenuSelectHandler, OverflowMenuItem, empty_state_with_action,
    kpi_strip, persistent_error_banner, workbench_header,
};

/// Single source of truth: Inspector collapsible sections default to expanded across all
/// Kubernetes resource kinds (`Node`, `Pod`, `Deployment`, `Service`, CRDs, etc.) so sparse
/// kinds show all available fields consistently.
pub const DEFAULT_INSPECTOR_SECTIONS_EXPANDED: bool = true;

/// Builds a content-bearing [`rune_kit::TableColumn`] that auto-expands proportionally across
/// available table width while respecting `min_w` on narrow panes (`960x620`).
#[cfg(feature = "rune-ui")]
#[must_use]
pub fn auto_flex_col(
    id: impl Into<String>,
    title: impl Into<String>,
    weight: f32,
    min_w: f32,
) -> rune_kit::TableColumn {
    rune_kit::TableColumn::new(id, title)
        .flex(weight)
        .min(min_w)
}

/// Builds a compact fixed-width [`rune_kit::TableColumn`] reserved strictly for atomic
/// checkboxes, right-aligned numeric counters, durations, and compact action strips.
#[cfg(feature = "rune-ui")]
#[must_use]
pub fn compact_fixed_col(
    id: impl Into<String>,
    title: impl Into<String>,
    width: f32,
    min_w: f32,
) -> rune_kit::TableColumn {
    rune_kit::TableColumn::new(id, title)
        .width(width)
        .min(min_w)
}

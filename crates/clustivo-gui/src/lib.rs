//! Layer 3 native GPU Kubernetes Desktop IDE built on `anomalyco/rune` and `rune-kit`.
//!
//! Compiles cleanly both with the default `rune-ui` feature and with `--no-default-features`
//! for fast headless state/logic verification.

pub mod cli;
pub mod host;
#[cfg(feature = "rune-ui")]
pub mod preview;
#[cfg(feature = "rune-ui")]
pub mod shell;
pub mod state;
pub mod state_models;
#[cfg(feature = "rune-ui")]
pub mod task_manager;
#[cfg(feature = "rune-ui")]
pub mod theme;
#[cfg(feature = "rune-ui")]
pub mod views;
#[cfg(feature = "rune-ui")]
pub mod widgets;

pub use state::{
    ActiveView, BottomDockTab, ConfirmActionKind, ConfirmModalState, GuiAction, GuiState, GuiToast,
    GuiToastLevel, InspectorTab, PaletteMode, TaskSlot,
};

#[cfg(feature = "rune-ui")]
pub use host::{GuiHost, RuneAppState, run_gui_headless_preview, run_gui_with_handle, view_gui};

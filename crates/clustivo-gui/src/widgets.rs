//! Stateful `rune` and `rune-kit` widget models hosted inside [`crate::state::GuiState`]
//! when the `rune-ui` feature is enabled.

use std::collections::HashMap;

use rune::TextEdit;
use rune_kit::diff::DiffState;
use rune_kit::shell::PaneState;
use rune_kit::zoom_pan::ZoomPan;
use rune_kit::{TableState, ToastStack};
use zeroize::Zeroize;

/// Persistent `rune` / `rune-kit` widget states separated cleanly from headless core state.
pub struct GuiWidgets {
    pub sidebar_pane: PaneState,
    pub inspector_pane: PaneState,
    pub resources_table: TableState,
    pub capacity_table: TableState,
    pub helm_table: TableState,
    pub sanitizer_table: TableState,
    pub filter_edit: TextEdit,
    pub palette_edit: TextEdit,
    pub yaml_editor_edit: TextEdit,
    pub yaml_diff: DiffState,
    pub helm_diff_state: DiffState,
    pub topology_zoom: ZoomPan,
    pub confirm_input_edit: TextEdit,
    pub log_search_edit: TextEdit,
    pub terminal_input_edit: TextEdit,
    pub rbac_query_edit: TextEdit,
    pub pf_target_edit: TextEdit,
    pub pf_remote_port_edit: TextEdit,
    pub pf_local_port_edit: TextEdit,
    /// Secret scratch buffer zeroized on drop.
    pub secret_edit_scratch: String,
    pub toast_stack: ToastStack<u64>,
    pub toast_heights: HashMap<u64, f32>,
}

impl Default for GuiWidgets {
    fn default() -> Self {
        Self {
            sidebar_pane: PaneState::new(212.0).range(176.0, 300.0),
            inspector_pane: PaneState::new(372.0).range(300.0, 560.0).collapsed(),
            resources_table: TableState::new().key("resources-table"),
            capacity_table: TableState::new().key("capacity-table"),
            helm_table: TableState::new().key("helm-table"),
            sanitizer_table: TableState::new().key("sanitizer-table"),
            filter_edit: TextEdit::new(""),
            palette_edit: TextEdit::new(""),
            yaml_editor_edit: TextEdit::new(""),
            yaml_diff: DiffState::default(),
            helm_diff_state: DiffState::default(),
            topology_zoom: ZoomPan::new(),
            confirm_input_edit: TextEdit::new(""),
            log_search_edit: TextEdit::new(""),
            terminal_input_edit: TextEdit::new(""),
            rbac_query_edit: TextEdit::new(""),
            pf_target_edit: TextEdit::new(""),
            pf_remote_port_edit: TextEdit::new("8080"),
            pf_local_port_edit: TextEdit::new("0"),
            secret_edit_scratch: String::new(),
            toast_stack: ToastStack::default(),
            toast_heights: HashMap::new(),
        }
    }
}

impl Drop for GuiWidgets {
    fn drop(&mut self) {
        self.secret_edit_scratch.zeroize();
    }
}

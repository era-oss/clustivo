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
    pub ns_picker_edit: TextEdit,
    pub jsonpath_edit: TextEdit,
    pub custom_label_col_edit: TextEdit,
    pub palette_edit: TextEdit,
    pub yaml_editor_edit: TextEdit,
    pub yaml_find_edit: TextEdit,
    pub openapi_search_edit: TextEdit,
    pub yaml_diff: DiffState,
    pub helm_diff_state: DiffState,
    pub topology_zoom: ZoomPan,
    pub confirm_input_edit: TextEdit,
    pub log_search_edit: TextEdit,
    pub log_exclude_edit: TextEdit,
    pub terminal_input_edit: TextEdit,
    pub debug_image_edit: TextEdit,
    pub rbac_query_edit: TextEdit,
    pub pf_target_edit: TextEdit,
    pub pf_remote_port_edit: TextEdit,
    pub pf_local_port_edit: TextEdit,
    pub bench_path_edit: TextEdit,
    pub bench_requests_edit: TextEdit,
    pub bench_concurrency_edit: TextEdit,
    pub pvc_resize_edit: TextEdit,
    pub drain_grace_edit: TextEdit,
    pub secret_new_key_edit: TextEdit,
    pub secret_new_val_edit: TextEdit,
    pub file_browser_path_edit: TextEdit,
    pub catalog_search_edit: TextEdit,
    pub project_name_edit: TextEdit,
    pub project_desc_edit: TextEdit,
    pub promql_query_edit: TextEdit,
    pub ai_prompt_edit: TextEdit,
    /// Secret scratch buffer zeroized on drop.
    pub secret_edit_scratch: String,
    pub toast_stack: ToastStack<u64>,
    pub toast_heights: HashMap<u64, f32>,
}

impl Default for GuiWidgets {
    fn default() -> Self {
        Self {
            sidebar_pane: PaneState::new(220.0).range(176.0, 320.0),
            inspector_pane: PaneState::new(396.0).range(300.0, 620.0).collapsed(),
            resources_table: TableState::new().key("resources-table"),
            capacity_table: TableState::new().key("capacity-table"),
            helm_table: TableState::new().key("helm-table"),
            sanitizer_table: TableState::new().key("sanitizer-table"),
            filter_edit: TextEdit::new(""),
            ns_picker_edit: TextEdit::new(""),
            jsonpath_edit: TextEdit::new("$.metadata.name"),
            custom_label_col_edit: TextEdit::new(""),
            palette_edit: TextEdit::new(""),
            yaml_editor_edit: TextEdit::new(""),
            yaml_find_edit: TextEdit::new(""),
            openapi_search_edit: TextEdit::new(""),
            yaml_diff: DiffState::default(),
            helm_diff_state: DiffState::default(),
            topology_zoom: ZoomPan::new(),
            confirm_input_edit: TextEdit::new(""),
            log_search_edit: TextEdit::new(""),
            log_exclude_edit: TextEdit::new(""),
            terminal_input_edit: TextEdit::new(""),
            debug_image_edit: TextEdit::new("nicolaka/netshoot:latest"),
            rbac_query_edit: TextEdit::new(""),
            pf_target_edit: TextEdit::new(""),
            pf_remote_port_edit: TextEdit::new("8080"),
            pf_local_port_edit: TextEdit::new("0"),
            bench_path_edit: TextEdit::new("/healthz"),
            bench_requests_edit: TextEdit::new("100"),
            bench_concurrency_edit: TextEdit::new("10"),
            pvc_resize_edit: TextEdit::new("20Gi"),
            drain_grace_edit: TextEdit::new("30"),
            secret_new_key_edit: TextEdit::new(""),
            secret_new_val_edit: TextEdit::new(""),
            file_browser_path_edit: TextEdit::new("/"),
            catalog_search_edit: TextEdit::new(""),
            project_name_edit: TextEdit::new(""),
            project_desc_edit: TextEdit::new(""),
            promql_query_edit: TextEdit::new(
                "sum(rate(container_cpu_usage_seconds_total[5m])) by (namespace)",
            ),
            ai_prompt_edit: TextEdit::new(""),
            secret_edit_scratch: String::new(),
            toast_stack: ToastStack::default(),
            toast_heights: HashMap::new(),
        }
    }
}

impl Drop for GuiWidgets {
    fn drop(&mut self) {
        self.secret_edit_scratch.zeroize();
        self.secret_new_val_edit.text.zeroize();
    }
}

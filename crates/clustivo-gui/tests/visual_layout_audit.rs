//! Sharded parallel-safe 11-scene visual layout audit for `clustivo-gui`.
//!
//! Each test runs on an 8 MiB stack thread and completes well under 30s, checking
//! both `1280x800` and narrow `960x620` viewports across themes with zero panics,
//! zero leaked debug strings, and crisp `CpuPainter` PNG captures.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::path::PathBuf;

use clustivo_gui::preview::{apply_scene_preset, build_mock_preview_state, render_runtime_png_cpu};
use clustivo_gui::state::{
    ActiveView, BottomDockTab, ConfirmActionKind, ConfirmModalState, HelmSubTab, InspectorTab,
};
use clustivo_gui::view_gui;
use clustivo_types::{Language, ThemeKind};
use rune::{Env, Runtime};

/// Verifies that critical keyed surfaces stay contained inside `[0..=w, 0..=h]` with small
/// rounding tolerance (`2.0px`), ensuring no clipping/overflow at narrow `960x620` viewports.
fn assert_keys_within_viewport(
    rt: &Runtime<clustivo_gui::state::GuiState>,
    viewport: (f32, f32),
    keys: &[&str],
    label: &str,
) {
    let elements = rt.elements();
    let (vw, vh) = viewport;
    let tol = 2.0_f32;
    for key in keys {
        let el = elements
            .iter()
            .find(|e| e.key.as_deref() == Some(*key))
            .unwrap_or_else(|| panic!("[{label}] expected key `{key}` to be mounted"));
        let [x, y, w, h] = el.rect;
        assert!(
            w > 0.0 && h > 0.0,
            "[{label}] key `{key}` has degenerate rect {:?}",
            el.rect
        );
        assert!(
            x >= -tol && y >= -tol && (x + w) <= vw + tol && (y + h) <= vh + tol,
            "[{label}] key `{key}` overflows viewport {viewport:?}: rect={:?}",
            el.rect
        );
    }
}

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
}

fn assert_scene_clean(
    scene_id: &str,
    expected_key: &str,
    viewport: (f32, f32),
    theme: ThemeKind,
    dark: bool,
    save_png_name: Option<&str>,
) {
    let mut state = build_mock_preview_state(scene_id);
    state.config.theme = theme;
    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(dark, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    let elements = rt.elements();
    assert!(
        elements.len() >= 30,
        "scene `{scene_id}` ({viewport:?}, {theme:?}) produced too few elements: {}",
        elements.len()
    );
    assert!(
        elements
            .iter()
            .any(|e| e.key.as_deref() == Some(expected_key)),
        "scene `{scene_id}` missing expected key `{expected_key}`"
    );

    for el in &elements {
        if let Some(txt) = &el.text {
            assert!(
                !txt.contains("ActiveView::")
                    && !txt.contains("Some(")
                    && !txt.contains("(`:`")
                    && !txt.contains("`CLV-"),
                "leaked debug/raw markdown text in scene `{scene_id}`: {txt}"
            );
        }
    }

    if let Some(file_name) = save_png_name {
        let out_dir = std::env::var_os("CLUSTIVO_SCREENSHOT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("clustivo-audit-pngs"));
        let out_path = out_dir.join(file_name);
        let (w, h) = render_runtime_png_cpu(&mut rt, &out_path).expect("render png");
        assert_eq!((w, h), (viewport.0 as u32, viewport.1 as u32));
        let meta = std::fs::metadata(&out_path).expect("png metadata");
        assert!(
            meta.len() > 2_000,
            "PNG `{file_name}` unexpectedly small: {} bytes",
            meta.len()
        );
    }
}

#[test]
fn audit_shard_1_pulse_and_control_plane() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "pulse",
            "control-plane-health-strip",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_pulse.png"),
        );
        assert_scene_clean(
            "pulse",
            "pulse-view",
            (960.0, 620.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "pulse",
            "pulse-view",
            (1280.0, 800.0),
            ThemeKind::StudioLight,
            false,
            None,
        );
    });
}

#[test]
fn audit_shard_2_topology_and_node_topology() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "topology",
            "topology-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_topology.png"),
        );
        assert_scene_clean(
            "topology",
            "topology-canvas-frame",
            (960.0, 620.0),
            ThemeKind::HighContrast,
            true,
            None,
        );
        assert_scene_clean(
            "node_topology",
            "node-topology-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "node_topology",
            "node-topology-view",
            (960.0, 620.0),
            ThemeKind::K9sDense,
            true,
            None,
        );
    });
}

#[test]
fn audit_shard_3_helm_diff_and_dock_views() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "helm_diff",
            "helm-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_helm_diff.png"),
        );
        assert_scene_clean(
            "helm_diff",
            "logs-dock-view",
            (960.0, 620.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "terminal_dock",
            "terminal-dock-view",
            (1280.0, 800.0),
            ThemeKind::K9sDense,
            true,
            None,
        );
        assert_scene_clean(
            "port_forward_dock",
            "port-forward-dock-view",
            (960.0, 620.0),
            ThemeKind::StudioLight,
            false,
            None,
        );
    });
}

#[test]
fn audit_shard_4_sanitizer_and_capacity() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "sanitizer",
            "sanitizer-score-card",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_sanitizer_capacity.png"),
        );
        assert_scene_clean(
            "sanitizer",
            "sanitizer-view",
            (960.0, 620.0),
            ThemeKind::HighContrast,
            true,
            None,
        );
        assert_scene_clean(
            "capacity",
            "capacity-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "capacity",
            "capacity-view",
            (960.0, 620.0),
            ThemeKind::StudioLight,
            false,
            None,
        );
    });
}

#[test]
fn audit_shard_5_xray_rbac_reachability_timeline() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "xray",
            "xray-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "rbac",
            "rbac-view",
            (960.0, 620.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "reachability_rbac_timeline",
            "reachability-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "timeline",
            "timeline-view",
            (960.0, 620.0),
            ThemeKind::K9sDense,
            true,
            None,
        );
    });
}

#[test]
fn audit_shard_6_workloads_inspector_diff_and_palette() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "workloads",
            "inspector-drawer",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "inspector_diff",
            "inspector-diff-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "palette",
            "command-palette-modal",
            (960.0, 620.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        let mut st = build_mock_preview_state("pulse");
        apply_scene_preset(&mut st, "logs_dock");
        assert!(st.bottom_dock_open);
    });
}

#[test]
fn audit_shard_7_promql_and_heatmap() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "promql",
            "promql-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_promql_alerts.png"),
        );
        assert_scene_clean(
            "promql",
            "promql-view",
            (960.0, 620.0),
            ThemeKind::StudioLight,
            false,
            None,
        );
        assert_scene_clean(
            "heatmap",
            "heatmap-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_heatmap_upgrade.png"),
        );
        assert_scene_clean(
            "heatmap",
            "heatmap-view",
            (960.0, 620.0),
            ThemeKind::K9sDense,
            true,
            None,
        );
    });
}

#[test]
fn audit_shard_8_upgrade_and_security() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "upgrade",
            "upgrade-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "upgrade",
            "upgrade-view",
            (960.0, 620.0),
            ThemeKind::HighContrast,
            true,
            None,
        );
        assert_scene_clean(
            "security",
            "security-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_security_trivy.png"),
        );
        assert_scene_clean(
            "security",
            "security-view",
            (960.0, 620.0),
            ThemeKind::StudioLight,
            false,
            None,
        );
    });
}

#[test]
fn audit_shard_9_ai_panel_and_settings() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "ai_panel",
            "ai-panel-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_ai_settings.png"),
        );
        assert_scene_clean(
            "ai_panel",
            "ai-panel-view",
            (960.0, 620.0),
            ThemeKind::HighContrast,
            true,
            None,
        );
        assert_scene_clean(
            "settings_full",
            "settings-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "settings_full",
            "settings-view",
            (960.0, 620.0),
            ThemeKind::K9sDense,
            true,
            None,
        );
    });
}

#[test]
fn audit_shard_10_helm_catalog_and_gitops_fleet() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "helm_catalog",
            "helm-repo-browser",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "helm_catalog",
            "helm-repo-browser",
            (960.0, 620.0),
            ThemeKind::StudioLight,
            false,
            None,
        );
        assert_scene_clean(
            "gitops_fleet",
            "gitops-fleet-matrix",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "gitops_fleet",
            "gitops-fleet-matrix",
            (960.0, 620.0),
            ThemeKind::HighContrast,
            true,
            None,
        );
    });
}

#[test]
fn audit_shard_11_r2_topology_traffic_and_settings_updates() {
    run_on_large_stack(|| {
        assert_scene_clean(
            "topology_traffic",
            "topology-view",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_r2_topology_traffic.png"),
        );
        assert_scene_clean(
            "topology_traffic",
            "topology-canvas-frame",
            (960.0, 620.0),
            ThemeKind::StudioLight,
            false,
            None,
        );
        assert_scene_clean(
            "settings_updates",
            "settings-updates-card",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            Some("clustivo_r2_settings_updates.png"),
        );
        assert_scene_clean(
            "settings_updates",
            "settings-updates-card",
            (960.0, 620.0),
            ThemeKind::K9sDense,
            true,
            None,
        );
        assert_scene_clean(
            "settings_ecosystem",
            "settings-refresh-wasm-btn",
            (1280.0, 800.0),
            ThemeKind::Adaptive,
            true,
            None,
        );
        assert_scene_clean(
            "settings_ecosystem",
            "settings-import-preset-btn",
            (960.0, 620.0),
            ThemeKind::HighContrast,
            true,
            None,
        );
    });
}

#[test]
fn audit_shard_12_narrow_960x620_vi_font_scale_and_four_themes_containment() {
    run_on_large_stack(|| {
        let viewport = (960.0, 620.0);
        let themes = [
            (ThemeKind::Adaptive, true, Language::En, 1.0),
            (ThemeKind::StudioLight, false, Language::Vi, 1.25),
            (ThemeKind::HighContrast, true, Language::Vi, 1.25),
            (ThemeKind::K9sDense, true, Language::En, 1.25),
        ];

        for (theme, dark, lang, scale) in themes {
            let mut state = build_mock_preview_state("workloads");
            state.config.theme = theme;
            state.config.language = lang;
            state.config.ui_font_scale = scale;
            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(dark, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            assert_keys_within_viewport(
                &rt,
                viewport,
                &[
                    "clustivo-root",
                    "clustivo-hotbar",
                    "clustivo-status-bar",
                    "header-namespace-btn",
                ],
                &format!("narrow-{theme:?}-{lang:?}-{scale}"),
            );
        }
    });
}

#[test]
fn audit_shard_13_modals_and_popovers_contained_in_960x620_vi_scaled() {
    run_on_large_stack(|| {
        let viewport = (960.0, 620.0);

        // 1. Confirm modal
        let mut st = build_mock_preview_state("workloads");
        st.config.language = Language::Vi;
        st.config.ui_font_scale = 1.25;
        let cid = st.active_cluster.clone().expect("active cluster");
        let sample_key = st
            .clusters
            .get(&cid)
            .and_then(|c| c.resources_by_kind.get("/v1/Pod"))
            .and_then(|p| p.first())
            .map(|r| r.key.clone())
            .expect("sample pod key");
        st.confirm_modal = Some(ConfirmModalState {
            title: "Delete Production Pod".to_owned(),
            message: "Confirm deleting production pod".to_owned(),
            requires_typed_name: Some(sample_key.name.clone()),
            typed_input: String::new(),
            is_production: true,
            action: ConfirmActionKind::DeleteResource {
                key: sample_key.clone(),
                force: false,
            },
        });
        let mut rt = Runtime::new(st, view_gui, viewport, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_keys_within_viewport(&rt, viewport, &["confirm-safety-modal"], "confirm-modal");

        // 2. Shortcuts Help Modal
        let mut st2 = build_mock_preview_state("workloads");
        st2.config.language = Language::Vi;
        st2.config.ui_font_scale = 1.25;
        st2.shortcuts_help_open = true;
        let mut rt2 = Runtime::new(st2, view_gui, viewport, Env::new(true, 1.0));
        rt2.frame(0.0);
        rt2.settle_all();
        rt2.frame(0.0);
        assert_keys_within_viewport(
            &rt2,
            viewport,
            &["shortcuts-help-modal", "shortcuts-help-scroll-body"],
            "shortcuts-modal",
        );
        let shortcuts_scroll_h = rt2
            .elements()
            .iter()
            .find(|e| e.key.as_deref() == Some("shortcuts-help-scroll-body"))
            .expect("shortcuts-help-scroll-body mounted")
            .rect[3];
        assert!(
            shortcuts_scroll_h >= 300.0,
            "shortcuts-help-scroll-body must not collapse to 0px height (got {shortcuts_scroll_h})"
        );
        assert!(
            rt2.elements()
                .iter()
                .filter_map(|e| e.text.as_deref())
                .any(|t| t.contains("Ctrl+Shift+D")),
            "shortcuts modal should advertise Ctrl+Shift+D for Force Delete"
        );

        // 3. Auto-Update Modal
        let mut st3 = build_mock_preview_state("updater_inspector");
        st3.config.language = Language::Vi;
        st3.config.ui_font_scale = 1.25;
        st3.update_modal_open = true;
        let mut rt3 = Runtime::new(st3, view_gui, viewport, Env::new(true, 1.0));
        rt3.frame(0.0);
        rt3.settle_all();
        rt3.frame(0.0);
        assert_keys_within_viewport(
            &rt3,
            viewport,
            &[
                "auto-update-modal",
                "auto-update-scroll-body",
                "update-modal-check-btn",
            ],
            "auto-update-modal",
        );
        let update_scroll_h = rt3
            .elements()
            .iter()
            .find(|e| e.key.as_deref() == Some("auto-update-scroll-body"))
            .expect("auto-update-scroll-body mounted")
            .rect[3];
        assert!(
            update_scroll_h >= 250.0,
            "auto-update-scroll-body must not collapse to 0px height (got {update_scroll_h})"
        );
        // Download button must stay pinned inside the visible modal bounds without scrolling.
        if let (Some(modal_el), Some(dl_el)) = (
            rt3.elements()
                .iter()
                .find(|e| e.key.as_deref() == Some("auto-update-modal")),
            rt3.elements()
                .iter()
                .find(|e| e.key.as_deref() == Some("update-modal-download-btn")),
        ) {
            let modal_bottom = modal_el.rect[1] + modal_el.rect[3];
            let dl_bottom = dl_el.rect[1] + dl_el.rect[3];
            assert!(
                dl_el.rect[1] >= modal_el.rect[1] && dl_bottom <= modal_bottom + 1.0,
                "Download button must be immediately visible inside auto-update-modal without scrolling (modal={:?}, download={:?})",
                modal_el.rect,
                dl_el.rect
            );
        }

        // 4. Argo Sync Dialog
        let mut st4 = build_mock_preview_state("helm_diff");
        st4.config.language = Language::Vi;
        st4.helm_sub_tab = HelmSubTab::GitOps;
        st4.argo_sync_dialog_open = true;
        st4.argo_sync_target = Some(sample_key);
        let mut rt4 = Runtime::new(st4, view_gui, viewport, Env::new(true, 1.0));
        rt4.frame(0.0);
        rt4.settle_all();
        rt4.frame(0.0);
        assert_keys_within_viewport(&rt4, viewport, &["argo-sync-dialog"], "argo-sync-dialog");

        // 5. Floating popovers (ns-picker, hotbar-quick-menu, sidebar-flyout) with backdrops
        let mut st5 = build_mock_preview_state("workloads");
        st5.config.language = Language::Vi;
        st5.ns_picker_open = true;
        st5.hotbar_menu_cluster = Some(cid);
        st5.sidebar_icon_rail = true;
        st5.sidebar_flyout_group = Some("kinds".to_owned());
        let mut rt5 = Runtime::new(st5, view_gui, viewport, Env::new(true, 1.0));
        rt5.frame(0.0);
        rt5.settle_all();
        rt5.frame(0.0);
        assert_keys_within_viewport(
            &rt5,
            viewport,
            &[
                "ns-picker-popover",
                "ns-picker-backdrop",
                "hotbar-quick-menu",
                "hotbar-quick-menu-backdrop",
                "icon-rail-flyout-card",
                "sidebar-flyout-backdrop",
            ],
            "floating-popovers",
        );
    });
}

#[test]
fn audit_shard_14_inspector_tabs_and_audit_dock_contained_in_960x620() {
    run_on_large_stack(|| {
        let viewport = (960.0, 620.0);
        let tabs = [
            InspectorTab::Yaml,
            InspectorTab::Secrets,
            InspectorTab::Files,
            InspectorTab::Actions,
            InspectorTab::EgoMap,
        ];
        for tab in tabs {
            let mut st = build_mock_preview_state("workloads-inspector");
            st.config.language = Language::Vi;
            st.config.ui_font_scale = 1.25;
            st.inspector.open = true;
            st.inspector.tab = tab;
            if tab == InspectorTab::Yaml {
                st.inspector.openapi_open = true;
            }
            let mut rt = Runtime::new(st, view_gui, viewport, Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            assert_keys_within_viewport(
                &rt,
                viewport,
                &["clustivo-root", "inspector-drawer", "clustivo-status-bar"],
                &format!("inspector-{tab:?}"),
            );
        }

        // Audit dock view + Reachability matrix scroll container at 960x620
        let mut st_dock = build_mock_preview_state("reachability_rbac_timeline");
        st_dock.config.language = Language::Vi;
        st_dock.active_view = ActiveView::Reachability;
        st_dock.bottom_dock_open = true;
        st_dock.bottom_dock_tab = BottomDockTab::Audit;
        let mut rt_dock = Runtime::new(st_dock, view_gui, viewport, Env::new(true, 1.0));
        rt_dock.frame(0.0);
        rt_dock.settle_all();
        rt_dock.frame(0.0);
        assert_keys_within_viewport(
            &rt_dock,
            viewport,
            &[
                "clustivo-root",
                "reachability-view",
                "reachability-matrix-scroll",
                "audit-dock-view",
                "clustivo-status-bar",
            ],
            "audit-dock-and-reachability",
        );
    });
}

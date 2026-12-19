//! Sharded parallel-safe 11-scene visual layout audit for `clustivo-gui`.
//!
//! Each test runs on an 8 MiB stack thread and completes well under 30s, checking
//! both `1280x800` and narrow `960x620` viewports across themes with zero panics,
//! zero leaked debug strings, and crisp `CpuPainter` PNG captures.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::path::PathBuf;

use clustivo_gui::preview::{apply_scene_preset, build_mock_preview_state, render_runtime_png_cpu};
use clustivo_gui::view_gui;
use clustivo_types::ThemeKind;
use rune::{Env, Runtime};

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

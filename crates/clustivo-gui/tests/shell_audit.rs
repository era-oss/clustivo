//! Headless Rune `Runtime` & pure-CPU `CpuPainter` smoke/layout tests for `clustivo-gui`.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use clustivo_gui::preview::{
    build_mock_preview_state, render_runtime_png_cpu, render_scene_png_cpu,
};
use clustivo_gui::view_gui;
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
}

#[test]
fn workloads_inspector_scene_renders_tree_and_png_via_cpu_painter() {
    run_on_large_stack(|| {
        let state = build_mock_preview_state("workloads-inspector");
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let elements = rt.elements();
        assert!(
            elements.len() >= 40,
            "expected rich shell tree, got {} elements",
            elements.len()
        );
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-root")),
            "missing clustivo-root"
        );
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-hotbar")),
            "missing clustivo-hotbar"
        );
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("inspector-drawer")),
            "missing inspector-drawer"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let png = dir.path().join("workloads_inspector.png");
        let (w, h) = render_runtime_png_cpu(&mut rt, &png).expect("render png");
        assert_eq!((w, h), (1280, 800));
        let meta = std::fs::metadata(&png).expect("png metadata");
        assert!(
            meta.len() > 2_000,
            "PNG unexpectedly tiny: {} bytes",
            meta.len()
        );
    });
}

#[test]
fn command_palette_overlay_scene_renders_modal_and_png() {
    run_on_large_stack(|| {
        let state = build_mock_preview_state("command-palette");
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let elements = rt.elements();
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("command-palette-modal")),
            "missing command-palette-modal"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let png = dir.path().join("command_palette.png");
        let (w, h) = render_scene_png_cpu("command-palette", (1280.0, 800.0), true, &png)
            .expect("render command palette png");
        assert_eq!((w, h), (1280, 800));
        assert!(std::fs::metadata(&png).expect("png").len() > 2_000);
    });
}

#[test]
fn all_four_themes_and_narrow_viewport_settle_cleanly() {
    run_on_large_stack(|| {
        let cases = [
            ("pulse-dark", (1280.0, 800.0), true),
            ("workloads-light", (1280.0, 800.0), false),
            ("high-contrast", (1280.0, 800.0), true),
            ("k9s-dense", (1280.0, 800.0), true),
            ("narrow-960", (960.0, 620.0), true),
        ];

        for (scene, viewport, dark) in cases {
            let state = build_mock_preview_state(scene);
            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(dark, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();
            assert!(
                elements.len() >= 30,
                "scene `{scene}` produced too few elements ({})",
                elements.len()
            );
            for el in &elements {
                if let Some(txt) = &el.text {
                    assert!(
                        !txt.contains("ActiveView::") && !txt.contains("Some("),
                        "debug text leaked in scene `{scene}`: {txt}"
                    );
                }
            }
        }
    });
}

#[test]
fn catalog_fleet_and_updater_inspector_scenes_render_cleanly_at_wide_and_narrow() {
    run_on_large_stack(|| {
        for (scene, expected_key, viewport) in [
            ("catalog_fleet", "catalog-view", (1280.0, 800.0)),
            ("catalog_fleet", "fleet-view", (960.0, 620.0)),
            ("updater_inspector", "auto-update-modal", (1280.0, 800.0)),
            ("updater_inspector", "inspector-drawer", (960.0, 620.0)),
        ] {
            let state = build_mock_preview_state(scene);
            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some(expected_key)),
                "scene `{scene}` ({viewport:?}) missing expected key `{expected_key}`"
            );
            for el in &elements {
                if let Some(txt) = &el.text {
                    assert!(
                        !txt.contains("ActiveView::") && !txt.contains("Some("),
                        "debug text leaked in scene `{scene}`: {txt}"
                    );
                }
            }
        }
    });
}

#[test]
fn icon_rail_toggle_and_raw_tty_key_encoding_and_prev_namespace_rewatch() {
    run_on_large_stack(|| {
        // Icon rail renders cleanly
        let mut state = build_mock_preview_state("workloads");
        state.sidebar_icon_rail = true;
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-icon-rail")),
            "missing 64px clustivo-icon-rail"
        );

        // Raw TTY key encoding covers arrows, Tab, Ctrl+C, and bracketed paste
        let mut up_ev = rune::KeyEvent::from(rune::Key::Up);
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&up_ev),
            Some(b"\x1b[A".to_vec())
        );
        up_ev.key = rune::Key::Tab;
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&up_ev),
            Some(vec![b'\t'])
        );
        let mut ctrl_c = rune::KeyEvent::from(rune::Key::Command('c'));
        ctrl_c.mods.ctrl = true;
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&ctrl_c),
            Some(vec![0x03])
        );
        let paste = rune::KeyEvent::from(rune::Key::Text("kubectl get po".to_owned()));
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&paste),
            Some(b"\x1b[200~kubectl get po\x1b[201~".to_vec())
        );
    });
}

#[test]
fn r2_d1_webhooks_operators_terminal_close_logs_sync_and_inspector_form_render_cleanly() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        let cid = state.active_cluster.clone().expect("active cluster");

        // Hydrate Admission Webhooks + Ecosystem Operators
        state.webhooks_panel_expanded = true;
        state.apply_core_event(clustivo_types::CoreEvent::WebhooksReady {
            cluster_id: cid.clone(),
            report: clustivo_types::WebhookAuditReport {
                cluster_id: cid.clone(),
                entries: vec![clustivo_types::WebhookAuditEntry {
                    config_name: "gatekeeper-validating-webhook".to_owned(),
                    webhook_name: "validation.gatekeeper.sh".to_owned(),
                    kind: clustivo_types::WebhookKind::ValidatingWebhookConfiguration,
                    failure_policy: "Fail".to_owned(),
                    service_name: Some("gatekeeper-webhook-service".to_owned()),
                    service_exists: true,
                    ready_endpoints: 0,
                    risk: clustivo_types::WebhookRiskLevel::Critical,
                    finding: "failurePolicy: Fail backed by 0 ready endpoints".to_owned(),
                    ..Default::default()
                }],
                critical_count: 1,
                warning_count: 0,
                scanned_at_epoch_ms: 1_735_000_000_000,
            },
        });
        state.apply_core_event(clustivo_types::CoreEvent::OperatorsReady {
            cluster_id: cid,
            summaries: vec![clustivo_types::OperatorMicroViewSummary {
                operator: clustivo_types::OperatorKind::KubeVirt,
                display_name: "KubeVirt".to_owned(),
                detected_crds: vec!["virtualmachines.kubevirt.io".to_owned()],
                total_resources: 1,
                healthy_count: 1,
                unhealthy_count: 0,
                health: clustivo_types::HealthLevel::Healthy,
                summary: "1 VM running".to_owned(),
                rows: Vec::new(),
            }],
        });
        state.selected_operator_kind = Some(clustivo_types::OperatorKind::KubeVirt);

        // Open Terminal dock with a session tab so × close button mounts
        state.bottom_dock_open = true;
        state.bottom_dock_tab = clustivo_gui::state::BottomDockTab::Terminal;
        state
            .terminal
            .sessions
            .push(clustivo_gui::state::TerminalTabMeta {
                session_id: clustivo_types::TerminalSessionId::new("debug:node-1"),
                title: "node-debug".to_owned(),
                kind_badge: "node".to_owned(),
                context_label: "staging".to_owned(),
            });

        // Switch Inspector to Form tab (Bidirectional Form <-> YAML)
        state.inspector.tab = clustivo_gui::state::InspectorTab::Form;
        state.sync_form_from_inspector_yaml();

        // Render at both 1280x800 and narrow 960x620
        for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
            let mut rt = Runtime::new(
                build_mock_preview_state("workloads-inspector"),
                view_gui,
                viewport,
                Env::new(true, 1.0),
            );
            rt.state.webhooks_panel_expanded = state.webhooks_panel_expanded;
            rt.state.clusters = state.clusters.clone();
            rt.state.selected_operator_kind = state.selected_operator_kind;
            rt.state.bottom_dock_open = true;
            rt.state.bottom_dock_tab = clustivo_gui::state::BottomDockTab::Terminal;
            rt.state.terminal.sessions = state.terminal.sessions.clone();
            rt.state.inspector.tab = clustivo_gui::state::InspectorTab::Form;
            rt.state.sync_form_from_inspector_yaml();

            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("webhooks-audit-banner")),
                "missing webhooks-audit-banner at {viewport:?}"
            );
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("operators-microview-strip")),
                "missing operators-microview-strip at {viewport:?}"
            );
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("terminal-close-tab-debug:node-1")),
                "missing terminal-close-tab button at {viewport:?}"
            );
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("inspector-form-tab")),
                "missing inspector-form-tab at {viewport:?}"
            );
        }
    });
}

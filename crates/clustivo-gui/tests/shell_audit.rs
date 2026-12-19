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

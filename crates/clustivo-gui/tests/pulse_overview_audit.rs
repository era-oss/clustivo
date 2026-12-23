//! Focused Cluster Overview (`ActiveView::Pulse`) layout, readability, and geometry audit.
//!
//! Verifies across wide (`1280x800`, `1600x900`) and narrow (`960x620`) viewports,
//! Dark/Light/HighContrast themes, EN/VI locales, live/metrics-less/overcommit states,
//! and `1.0x`/`1.15x` font scales:
//! - CPU/Memory/Pods ring gauges mount cleanly with mathematical clearance between center
//!   `%` + `USE`/`REQ`/`PODS` text and the inner ring edge (zero overlap)
//! - `Usage`, `Requests`, `Limits`, `Allocatable`, and `Capacity` rows never truncate values
//!   even for large overcommitted values (e.g. `128.5 (321%)`, `256Gi (200%)`)
//! - All cards and values stay strictly within their card and viewport bounds

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::path::PathBuf;

use clustivo_gui::preview::{build_mock_preview_state, render_runtime_png_cpu};
use clustivo_gui::view_gui;
use clustivo_types::{Language, ThemeKind};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
}

fn find_rect(elements: &[rune::ElementInfo], key: &str, tag: &str) -> [f32; 4] {
    elements
        .iter()
        .find(|e| e.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("[{tag}] missing expected element key `{key}`"))
        .rect
}

fn assert_gauge_center_clear_of_rings(
    elements: &[rune::ElementInfo],
    prefix: &str,
    inner_clear_radius: f32,
    tag: &str,
) {
    let g = find_rect(elements, &format!("{prefix}-gauge"), tag);
    let pct = find_rect(elements, &format!("{prefix}-gauge-pct"), tag);
    let sub = find_rect(elements, &format!("{prefix}-gauge-sub"), tag);

    assert!(
        pct[2] > 0.0 && pct[3] > 0.0 && sub[2] > 0.0 && sub[3] > 0.0,
        "[{tag}] {prefix} gauge center text has degenerate rect: pct={pct:?}, sub={sub:?}"
    );
    assert!(
        pct[1] + pct[3] <= sub[1] + 0.5,
        "[{tag}] {prefix} gauge pct overlaps sub-label vertically: pct={pct:?}, sub={sub:?}"
    );

    let cx = g[0] + g[2] * 0.5;
    let cy = g[1] + g[3] * 0.5;
    for (name, r) in [("pct", pct), ("sub", sub)] {
        let corners = [
            (r[0], r[1]),
            (r[0] + r[2], r[1]),
            (r[0], r[1] + r[3]),
            (r[0] + r[2], r[1] + r[3]),
        ];
        for (px, py) in corners {
            let dist = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
            assert!(
                dist <= inner_clear_radius,
                "[{tag}] {prefix} gauge `{name}` corner ({px:.1}, {py:.1}) at dist {dist:.1}px \
                 exceeds inner ring clear radius {inner_clear_radius:.1}px (gauge={g:?}, rect={r:?})"
            );
        }
    }
}

fn assert_metric_rows_untruncated(
    elements: &[rune::ElementInfo],
    card_key: &str,
    prefix: &str,
    tag: &str,
) {
    let card = find_rect(elements, card_key, tag);
    for idx in 0..5 {
        let lbl_key = format!("{prefix}-lbl-{idx}");
        let val_key = format!("{prefix}-val-{idx}");
        let lbl = find_rect(elements, &lbl_key, tag);
        let val_el = elements
            .iter()
            .find(|e| e.key.as_deref() == Some(val_key.as_str()))
            .unwrap_or_else(|| panic!("[{tag}] missing `{val_key}`"));
        let val = val_el.rect;

        assert!(
            val[2] > 0.0 && val[3] > 0.0,
            "[{tag}] `{val_key}` has degenerate rect {val:?}"
        );
        assert!(
            val[0] >= card[0] && (val[0] + val[2]) <= (card[0] + card[2] + 1.5),
            "[{tag}] `{val_key}` overflows card `{card_key}`: val={val:?}, card={card:?}"
        );
        assert!(
            (lbl[0] + lbl[2]) <= (val[0] + 1.0),
            "[{tag}] `{lbl_key}` overlaps `{val_key}`: lbl={lbl:?}, val={val:?}"
        );
        // Ensure monospace value width accommodates every rendered character without clipping.
        if let Some(txt) = &val_el.text {
            let min_expected_w = (txt.chars().count() as f32) * 5.2;
            assert!(
                val[2] + 1.0 >= min_expected_w,
                "[{tag}] `{val_key}` text `{txt}` appears too narrow ({:.1}px < {min_expected_w:.1}px)",
                val[2]
            );
        }
    }
}

#[test]
fn pulse_overview_rings_and_limits_have_zero_overlap_or_truncation() {
    run_on_large_stack(|| {
        let dump_dir = std::env::var_os("CLUSTIVO_PULSE_DUMP_DIR").map(PathBuf::from);
        let dump_prefix =
            std::env::var("CLUSTIVO_PULSE_DUMP_PREFIX").unwrap_or_else(|_| "pulse".to_owned());

        #[derive(Clone, Copy)]
        enum Mode {
            Standard,
            Overcommit,
            MetricsLess,
        }

        #[derive(Clone, Copy)]
        struct PulseAuditCase {
            tag: &'static str,
            viewport: (f32, f32),
            theme: ThemeKind,
            dark: bool,
            lang: Language,
            font_scale: f32,
            mode: Mode,
        }

        let cases = [
            PulseAuditCase {
                tag: "1280x800_dark",
                viewport: (1280.0, 800.0),
                theme: ThemeKind::Adaptive,
                dark: true,
                lang: Language::En,
                font_scale: 1.0,
                mode: Mode::Standard,
            },
            PulseAuditCase {
                tag: "960x620_dark",
                viewport: (960.0, 620.0),
                theme: ThemeKind::Adaptive,
                dark: true,
                lang: Language::En,
                font_scale: 1.0,
                mode: Mode::Standard,
            },
            PulseAuditCase {
                tag: "1280x800_overcommit",
                viewport: (1280.0, 800.0),
                theme: ThemeKind::Adaptive,
                dark: true,
                lang: Language::En,
                font_scale: 1.0,
                mode: Mode::Overcommit,
            },
            PulseAuditCase {
                tag: "960x620_overcommit_scaled",
                viewport: (960.0, 620.0),
                theme: ThemeKind::Adaptive,
                dark: true,
                lang: Language::En,
                font_scale: 1.15,
                mode: Mode::Overcommit,
            },
            PulseAuditCase {
                tag: "1280x1450_full",
                viewport: (1280.0, 1450.0),
                theme: ThemeKind::Adaptive,
                dark: true,
                lang: Language::En,
                font_scale: 1.0,
                mode: Mode::Standard,
            },
            PulseAuditCase {
                tag: "1280x800_light",
                viewport: (1280.0, 800.0),
                theme: ThemeKind::StudioLight,
                dark: false,
                lang: Language::En,
                font_scale: 1.0,
                mode: Mode::Standard,
            },
            PulseAuditCase {
                tag: "1280x800_vi",
                viewport: (1280.0, 800.0),
                theme: ThemeKind::Adaptive,
                dark: true,
                lang: Language::Vi,
                font_scale: 1.0,
                mode: Mode::Standard,
            },
            PulseAuditCase {
                tag: "1280x800_metricsless",
                viewport: (1280.0, 800.0),
                theme: ThemeKind::Adaptive,
                dark: true,
                lang: Language::En,
                font_scale: 1.0,
                mode: Mode::MetricsLess,
            },
            PulseAuditCase {
                tag: "1600x900_hc",
                viewport: (1600.0, 900.0),
                theme: ThemeKind::HighContrast,
                dark: true,
                lang: Language::En,
                font_scale: 1.15,
                mode: Mode::Overcommit,
            },
        ];

        for PulseAuditCase {
            tag,
            viewport,
            theme,
            dark,
            lang,
            font_scale,
            mode,
        } in cases
        {
            let mut state = build_mock_preview_state("pulse");
            state.config.theme = theme;
            state.config.language = lang;
            state.config.ui_font_scale = font_scale;

            match mode {
                Mode::Standard => {}
                Mode::Overcommit => {
                    if let Some(cap) = state.capacity_rows.iter_mut().find(|r| r.depth == 0) {
                        cap.cpu_usage_m = Some(28_400);
                        cap.cpu_request_m = 34_200;
                        cap.cpu_limit_m = 128_500;
                        cap.cpu_allocatable_m = Some(40_000);
                        cap.mem_usage_bytes = Some(98 * 1024 * 1024 * 1024);
                        cap.mem_request_bytes = 112 * 1024 * 1024 * 1024;
                        cap.mem_limit_bytes = 256 * 1024 * 1024 * 1024;
                        cap.mem_allocatable_bytes = Some(128 * 1024 * 1024 * 1024);
                    }
                }
                Mode::MetricsLess => {
                    for cap in &mut state.capacity_rows {
                        cap.cpu_usage_m = None;
                        cap.mem_usage_bytes = None;
                    }
                    if let Some(cid) = state.active_cluster.clone()
                        && let Some(cs) = state.clusters.get_mut(&cid)
                    {
                        cs.metrics.clear();
                        for recs in cs.resources_by_kind.values_mut() {
                            for r in recs {
                                r.cpu_usage_m = None;
                                r.mem_usage_bytes = None;
                            }
                        }
                    }
                }
            }

            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(dark, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();

            // Inner ring inner edge is 29.0px for dual-ring CPU/Memory (35.0px for single-ring
            // metrics-less) and 36.0px for Pods. Require every center text corner to stay strictly
            // inside with comfortable clearance!
            assert_gauge_center_clear_of_rings(&elements, "pulse-cpu", 28.5, tag);
            assert_gauge_center_clear_of_rings(&elements, "pulse-mem", 28.5, tag);
            assert_gauge_center_clear_of_rings(&elements, "pulse-pods", 35.5, tag);

            // Every CPU & Memory 5-metric row displays untruncated values inside its card.
            assert_metric_rows_untruncated(&elements, "pulse-overview-cpu-card", "pulse-cpu", tag);
            assert_metric_rows_untruncated(
                &elements,
                "pulse-overview-memory-card",
                "pulse-mem",
                tag,
            );

            // In overcommit mode, verify exact full Limits strings are present and intact.
            if matches!(mode, Mode::Overcommit) {
                let cpu_lim_txt = elements
                    .iter()
                    .find(|e| e.key.as_deref() == Some("pulse-cpu-val-2"))
                    .and_then(|e| e.text.as_deref())
                    .expect("cpu limits text");
                assert_eq!(cpu_lim_txt, "128.5 (321%)", "[{tag}] unexpected CPU Limits");

                let mem_lim_txt = elements
                    .iter()
                    .find(|e| e.key.as_deref() == Some("pulse-mem-val-2"))
                    .and_then(|e| e.text.as_deref())
                    .expect("mem limits text");
                assert_eq!(
                    mem_lim_txt, "256Gi (200%)",
                    "[{tag}] unexpected Memory Limits"
                );
            }

            if let Some(dir) = &dump_dir {
                let path = dir.join(format!("{dump_prefix}_{tag}.png"));
                let (w, h) = render_runtime_png_cpu(&mut rt, &path).expect("render pulse png");
                assert_eq!((w, h), (viewport.0 as u32, viewport.1 as u32));
            }
        }
    });
}

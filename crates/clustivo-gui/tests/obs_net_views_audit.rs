//! Sharded headless Rune layout audits for v0.3.0 Track 5 views:
//! `:traces`, `:dns-probe`, and `:auth-health` at `1280x800` & narrow `960x620` across EN & VI.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{ActiveView, DnsProbeSubTab, GuiState};
use clustivo_gui::view_gui;
use clustivo_types::{ActiveDnsProbeResult, Language};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn obs-net layout audit thread");
    handle.join().expect("obs-net layout audit thread panicked");
}

fn assert_keys_within_viewport_x(
    rt: &Runtime<GuiState>,
    viewport: (f32, f32),
    keys: &[&str],
    label: &str,
) {
    let elements = rt.elements();
    let (vw, _vh) = viewport;
    let tol = 2.0_f32;
    for key in keys {
        let el = elements
            .iter()
            .find(|e| e.key.as_deref() == Some(*key))
            .unwrap_or_else(|| panic!("[{label}] expected key `{key}` to be mounted"));
        let [x, _y, w, h] = el.rect;
        assert!(
            w > 0.0 && h > 0.0,
            "[{label}] key `{key}` has degenerate rect {:?}",
            el.rect
        );
        assert!(
            x >= -tol && (x + w) <= vw + tol,
            "[{label}] key `{key}` overflows viewport width {vw}: rect={:?}",
            el.rect
        );
    }
}

fn assert_no_debug_or_secret_leaks(rt: &Runtime<GuiState>, label: &str) {
    for el in rt.elements() {
        if let Some(txt) = &el.text {
            assert!(
                !txt.contains("ActiveView::") && !txt.contains("Some("),
                "[{label}] debug text leaked: {txt}"
            );
            assert!(
                !txt.contains("BEGIN RSA PRIVATE KEY") && !txt.contains("Bearer topsecret"),
                "[{label}] secret leaked into rendered UI: {txt}"
            );
        }
    }
}

#[test]
fn shard_traces_layout_audit_en_vi_wide_and_narrow() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
                let label = format!("traces/{lang:?}/{}x{}", viewport.0, viewport.1);
                let mut state = build_mock_preview_state("traces");
                state.config.language = lang;
                assert_eq!(state.active_view, ActiveView::Traces);
                assert!(
                    !state.otlp_traces.receiver.running,
                    "OTLP receiver must default to OFF"
                );

                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);

                assert_keys_within_viewport_x(
                    &rt,
                    viewport,
                    &[
                        "view-traces",
                        "traces-receiver-toggle-btn",
                        "traces-clear-btn",
                        "traces-export-btn",
                        "traces-receiver-card",
                        "traces-kpi-strip",
                        "traces-filter-bar",
                        "traces-list-card",
                        "trace-row-0",
                        "traces-waterfall-card",
                        "trace-wf-row-0",
                        "traces-span-detail-card",
                    ],
                    &label,
                );
                assert_no_debug_or_secret_leaks(&rt, &label);
            }
        }
    });
}

#[test]
fn shard_dns_probe_layout_audit_en_vi_wide_and_narrow() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
                for sub_tab in [
                    DnsProbeSubTab::Matrix,
                    DnsProbeSubTab::Ndots,
                    DnsProbeSubTab::Findings,
                ] {
                    let label = format!(
                        "dns_probe/{sub_tab:?}/{lang:?}/{}x{}",
                        viewport.0, viewport.1
                    );
                    let mut state = build_mock_preview_state("dns_probe");
                    state.config.language = lang;
                    state.dns_probe_ui.sub_tab = sub_tab;
                    if let Some(cid) = state.active_cluster.clone()
                        && let Some(cs) = state.clusters.get_mut(&cid)
                        && let Some(rep) = cs.dns_probe.as_mut()
                    {
                        rep.active_probe = Some(ActiveDnsProbeResult {
                            target_host: "payments.default.svc.cluster.local".to_owned(),
                            target_port: Some(8080),
                            namespace: "default".to_owned(),
                            ephemeral_pod_name: "clustivo-dns-probe-abcd1234".to_owned(),
                            dns_resolved: true,
                            resolved_ips: vec!["10.96.42.18".to_owned()],
                            dns_latency_ms: Some(4),
                            tcp_reachable: Some(true),
                            tcp_latency_ms: Some(2),
                            raw_output: "DNS_STATUS=OK\nTCP_STATUS=OK".to_owned(),
                            cleaned_up: true,
                            executed_at_epoch_ms: 1_735_000_000_000,
                            error: None,
                        });
                    }

                    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);

                    let mut keys = vec![
                        "view-dns-probe",
                        "dns-probe-refresh-btn",
                        "dns-probe-coredns-card",
                        "dns-probe-kpi-strip",
                        "dns-probe-filter-bar",
                        "dns-probe-active-card",
                        "dns-probe-confirm-toggle-btn",
                        "dns-probe-run-active-btn",
                    ];
                    match sub_tab {
                        DnsProbeSubTab::Matrix => keys.push("dns-probe-matrix-card"),
                        DnsProbeSubTab::Ndots => keys.push("dns-probe-ndots-card"),
                        DnsProbeSubTab::Findings => keys.push("dns-probe-findings-card"),
                    }
                    assert_keys_within_viewport_x(&rt, viewport, &keys, &label);
                    assert_no_debug_or_secret_leaks(&rt, &label);
                }
            }
        }
    });
}

#[test]
fn shard_auth_health_layout_audit_en_vi_wide_and_narrow() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
                let label = format!("auth_health/{lang:?}/{}x{}", viewport.0, viewport.1);
                let mut state = build_mock_preview_state("auth_health");
                state.config.language = lang;

                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);

                assert_keys_within_viewport_x(
                    &rt,
                    viewport,
                    &[
                        "view-auth-health",
                        "auth-health-rescan-btn",
                        "auth-health-kpi-strip",
                        "auth-health-filter-bar",
                        "auth-health-list-card",
                        "auth-health-row-0",
                        "auth-health-detail-card",
                        "auth-health-copy-cmd-0",
                    ],
                    &label,
                );
                assert_no_debug_or_secret_leaks(&rt, &label);
            }
        }
    });
}

#[test]
fn k9s_colon_commands_navigate_to_traces_dns_probe_and_auth_health() {
    let mut state = build_mock_preview_state("workloads");

    let cmds = state.execute_k9s_command(":traces").expect(":traces");
    assert_eq!(state.active_view, ActiveView::Traces);
    assert!(!cmds.is_empty());

    let cmds = state.execute_k9s_command(":dns-probe").expect(":dns-probe");
    assert_eq!(state.active_view, ActiveView::DnsProbe);
    assert!(!cmds.is_empty());

    let cmds = state
        .execute_k9s_command(":auth-health")
        .expect(":auth-health");
    assert_eq!(state.active_view, ActiveView::AuthHealth);
    assert!(!cmds.is_empty());
}

#[test]
fn render_obs_net_mock_screenshots_cpu() {
    run_on_large_stack(|| {
        let out_dir = std::env::var("CLUSTIVO_OBS_NET_SCREENSHOT_DIR")
            .map(std::path::PathBuf::from)
            .ok();
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = out_dir.unwrap_or_else(|| tmp.path().to_path_buf());

        for (scene, filename) in [
            ("traces", "traces.png"),
            ("dns_probe", "dns_probe.png"),
            ("auth_health", "auth_health.png"),
        ] {
            let png = dir.join(filename);
            let (w, h) =
                clustivo_gui::preview::render_scene_png_cpu(scene, (1280.0, 800.0), true, &png)
                    .unwrap_or_else(|e| panic!("failed rendering {scene} screenshot: {e}"));
            assert_eq!((w, h), (1280, 800));
            let meta = std::fs::metadata(&png).expect("png metadata");
            assert!(meta.len() > 2_000, "{scene} PNG unexpectedly small");
        }
    });
}

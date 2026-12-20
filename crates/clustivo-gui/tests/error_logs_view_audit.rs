//! Sharded headless Rune layout audit for `ActiveView::ErrorLogs` (`F-18`).
//!
//! Mounts `ActiveView::ErrorLogs` with a `×4` burst-collapsed entry, open Detail Modal,
//! and expanded Raw Detail at `1280x800` and narrow `960x620` across English and Vietnamese,
//! asserting zero viewport overflow, zero leaked secrets, and clean AccessKit labels.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{ActiveView, BottomDockTab, GuiState, SettingsSubTab};
use clustivo_gui::view_gui;
use clustivo_types::{
    AppErrorLogEntry, AppErrorLogOrigin, AppErrorSeverity, AppErrorSource, ClusterId, Language,
    SidebarPersona,
};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn error-logs audit thread");
    handle.join().expect("error-logs audit thread panicked");
}

fn assert_keys_within_viewport(
    rt: &Runtime<GuiState>,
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
                !txt.contains("ghp_1234567890abcdef123456")
                    && !txt.contains("superpass123")
                    && !txt.contains("MIIEowIBAAKCAQEA"),
                "[{label}] raw secret leaked into rendered Error Logs UI: {txt}"
            );
        }
    }
}

fn build_burst_audit_state(lang: Language, open_modal: bool, expand_raw: bool) -> GuiState {
    let mut state = build_mock_preview_state("error_logs");
    state.config.language = lang;
    state.active_view = ActiveView::ErrorLogs;

    // Guarantee a deterministic ×4 burst entry with rich metadata + secret-bearing raw detail
    // (which must be redacted at render/report time).
    let burst_id = 42_001;
    let burst_entry = AppErrorLogEntry {
        id: burst_id,
        timestamp_epoch_ms: 1_735_000_000_000,
        severity: AppErrorSeverity::Error,
        source: AppErrorSource::K8s,
        target: "clustivo_k8s::watch".to_owned(),
        error_kind: None,
        error_code: Some("K8S_WATCH_403".to_owned()),
        os_errno: Some(13),
        cluster_id: Some(ClusterId::from("prod-us-east")),
        message: "Kubernetes API watch rejected with 403 Forbidden on pods in namespace payments"
            .to_owned(),
        detail: Some(
            "upstream=https://admin:superpass123@api.prod.internal/v1\n\
             token=ghp_1234567890abcdef123456\n\
             kubeconfig=/Users/alice/.kube/config\n\
             RBAC verb `watch` denied for ServiceAccount `clustivo-ro`"
                .to_owned(),
        ),
        callsite: Some("crates/clustivo-k8s/src/watch.rs:142".to_owned()),
        thread_name: Some("tokio-rt-worker".to_owned()),
        span_trace: vec![
            "cluster_watch{cluster_id=prod-us-east}".to_owned(),
            "watch_kind{kind=Pod}".to_owned(),
        ],
        session_id: Some("gui-9001-a1b2c3".to_owned()),
        app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        schema_version: Some(clustivo_platform::LATEST_SCHEMA_VERSION),
        origin: AppErrorLogOrigin::Live,
        occurrence_count: 4,
        first_seen_epoch_ms: Some(1_734_999_955_000),
        last_seen_epoch_ms: Some(1_735_000_000_000),
    };
    state.app_error_logs.retain(|e| e.id != burst_id);
    state.app_error_logs.insert(0, burst_entry);
    state.selected_app_error_id = Some(burst_id);
    state.app_error_detail_modal_open = open_modal;
    state.app_error_raw_detail_expanded.clear();
    if expand_raw {
        state.app_error_raw_detail_expanded.insert(burst_id);
    }
    state
}

#[test]
fn shard_1_error_logs_list_and_burst_en_and_vi_wide_and_narrow() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
                let label = format!("error_logs_list/{lang:?}/{}x{}", viewport.0, viewport.1);
                let state = build_burst_audit_state(lang, false, false);
                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);

                assert_keys_within_viewport(
                    &rt,
                    viewport,
                    &[
                        "clustivo-root",
                        "error-logs-view",
                        "error-logs-toolbar",
                        "error-logs-sev-session-bar",
                        "error-logs-source-bar",
                        "error-logs-actions-bar",
                        "error-logs-search-input",
                        "error-logs-copy-all-btn",
                        "error-logs-export-md-btn",
                        "error-logs-export-json-btn",
                        "error-logs-open-file-btn",
                        "error-logs-reload-btn",
                        "error-logs-clear-btn",
                        "error-log-row-0",
                        "status-error-logs-btn",
                    ],
                    &label,
                );
                assert_no_debug_or_secret_leaks(&rt, &label);

                let elements = rt.elements();
                let texts: Vec<&str> = elements.iter().filter_map(|e| e.text.as_deref()).collect();
                assert!(
                    texts.iter().any(|t| t.contains("×4")),
                    "[{label}] expected ×4 burst badge in rendered Error Logs list"
                );
            }
        }
    });
}

#[test]
fn shard_2_error_logs_detail_modal_and_raw_detail_en_and_vi_wide_and_narrow() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
                let label = format!("error_logs_modal/{lang:?}/{}x{}", viewport.0, viewport.1);
                let state = build_burst_audit_state(lang, true, true);
                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);

                assert_keys_within_viewport(
                    &rt,
                    viewport,
                    &[
                        "error-log-detail-modal-dialog",
                        "error-log-detail-summary",
                        "error-log-detail-message-card",
                        "error-log-detail-footer",
                        "error-log-github-issue-btn",
                        "error-log-copy-report-btn",
                        "error-log-close-modal-btn",
                    ],
                    &label,
                );
                assert_no_debug_or_secret_leaks(&rt, &label);

                let elements = rt.elements();
                assert!(
                    elements
                        .iter()
                        .any(|e| e.key.as_deref() == Some("error-log-copy-raw-btn")),
                    "[{label}] expected expanded raw detail mini Copy Raw button"
                );
                assert!(
                    elements
                        .iter()
                        .any(|e| e.key.as_deref() == Some("error-log-detail-report-preview")),
                    "[{label}] expected redacted Markdown bug report preview card"
                );
                // Ensure raw home path username and secrets are scrubbed from the modal text
                for el in &elements {
                    if let Some(txt) = &el.text {
                        assert!(
                            !txt.contains("/Users/alice"),
                            "[{label}] home username leaked in detail modal: {txt}"
                        );
                    }
                }
            }
        }
    });
}

#[test]
fn shard_3_shell_entry_points_unread_badge_and_settings_card() {
    run_on_large_stack(|| {
        for persona in [SidebarPersona::Operator, SidebarPersona::Developer] {
            let mut state = build_mock_preview_state("workloads");
            state.config.persona = persona;
            state.unread_error_count = 3;

            let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let label = format!("shell_unread/{persona:?}");
            assert_keys_within_viewport(
                &rt,
                (1280.0, 800.0),
                &[
                    "nav-view-ErrorLogs",
                    "sidebar-error-logs-unread-badge",
                    "status-error-logs-btn",
                ],
                &label,
            );
            let elements = rt.elements();
            let nav_row = elements
                .iter()
                .find(|e| e.key.as_deref() == Some("nav-view-ErrorLogs"))
                .expect("sidebar error logs row");
            assert!(
                nav_row.label.as_deref().is_some_and(|l| l.contains("(3)")),
                "[{label}] expected AccessKit label to include unread count `(3)`, got {:?}",
                nav_row.label
            );
        }

        // Bottom Dock Audit quick link + Settings General Diagnostics card at narrow 960x620
        let mut settings_state = build_mock_preview_state("settings_full");
        settings_state.settings_sub_tab = SettingsSubTab::General;
        settings_state.bottom_dock_open = true;
        settings_state.bottom_dock_tab = BottomDockTab::Audit;

        let mut rt = Runtime::new(
            settings_state,
            view_gui,
            (960.0, 620.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        assert_keys_within_viewport(
            &rt,
            (960.0, 620.0),
            &["audit-view-error-logs-btn", "settings-view"],
            "settings_general_and_audit_dock_narrow",
        );
        // `settings-diagnostics-card` lives inside the vertically scrollable `settings-view`;
        // with the bottom Audit dock open at 620px height it extends below the scroll fold,
        // so assert horizontal containment and non-degenerate bounds (never clipped in X).
        assert_keys_within_viewport_x(
            &rt,
            (960.0, 620.0),
            &[
                "settings-diagnostics-card",
                "settings-open-error-logs-btn",
                "settings-open-log-file-btn",
                "settings-export-diag-btn",
            ],
            "settings_general_and_audit_dock_narrow",
        );
    });
}

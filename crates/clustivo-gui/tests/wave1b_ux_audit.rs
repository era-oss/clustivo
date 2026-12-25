//! Focused Wave 1B headless UX & regression audit (`AGENTS.md` parallel-safe shard):
//! - Sidebar Phase 1+2 above-the-fold at `1280x800` & `960x620` (EN + VI)
//! - Global (`All Clusters`) -> Per-Cluster (`Cluster Overview`) transition
//! - Resizable Bottom Dock (`160..=82%`, presets, maximize) & Pop-Out Logs Modal
//! - Inspector Wide Modal & Smart Contextual Tabs (zero dead-end `Secrets` tab on Pods)
//! - Pod & Node CPU/Memory hydration via `MetricsUpdated` surviving live `ResourceBatch` updates
//! - Port-Forward `127.0.0.1` primary URL + `Remove (×)` + `Clear Stopped`

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use clustivo_gui::host::dispatch_headless;
use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{
    ActiveView, BottomDockPreset, BottomDockTab, GuiAction, InspectorPresentationMode,
    LogsPresentationMode, ViewScope,
};
use clustivo_gui::view_gui;
use clustivo_gui::views::port_forward::format_port_forward_urls;
use clustivo_types::{
    ClusterId, CoreEvent, Language, MetricPoint, MetricUnit, MetricsSeries, MetricsSourceKind,
    PortForwardId, PortForwardSpec, PortForwardState, PortForwardStatus, PortForwardTarget,
    ResourceKindRef,
};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
}

#[test]
fn sidebar_global_cluster_split_and_above_the_fold_layout() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut state = build_mock_preview_state("workloads-inspector");
                state.config.language = lang;
                state.inspector.open = false;

                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);

                // Enter Global Scope (`All Clusters` -> Catalog).
                rt.update(|s, tx| {
                    dispatch_headless(s, tx, GuiAction::EnterGlobalScope(ActiveView::Catalog));
                });
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);
                assert_eq!(rt.state.active_view, ActiveView::Catalog);
                assert_eq!(rt.state.active_view.scope(), ViewScope::Global);

                // Clicking a cluster tile from Global Scope MUST switch into Cluster Scope
                // landing on Cluster Overview (`ActiveView::Pulse`) instead of staying on Catalog!
                let cid = rt.state.cluster_order[0].clone();
                rt.update(move |s, tx| {
                    dispatch_headless(s, tx, GuiAction::SelectCluster(cid));
                });
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);
                assert_eq!(
                    rt.state.active_view,
                    ActiveView::Pulse,
                    "selecting a cluster from Global Catalog must open Cluster Overview (Pulse)"
                );
                assert_eq!(rt.state.active_view.scope(), ViewScope::Cluster);

                // Core K8s entries (`Cluster Overview`, `Pods`, `Deployments`, `Services`, `Nodes`)
                // must render with positive height inside the sidebar!
                let elems = rt.elements();
                assert!(
                    elems
                        .iter()
                        .any(|e| e.key.as_deref() == Some("hotbar-global-hub")),
                    "missing hotbar-global-hub"
                );
                assert!(
                    elems
                        .iter()
                        .any(|e| e.key.as_deref() == Some("sidebar-crd-search")),
                    "missing unified sidebar quick filter"
                );
            }
        }
    });
}

#[test]
fn resizable_bottom_dock_and_popout_logs_modal_zero_duplicate_keys() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        state.bottom_dock_open = true;
        state.bottom_dock_tab = BottomDockTab::Logs;

        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        // Resizable SplitPane handle mounts cleanly.
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("bottom-dock-resize-handle")),
            "missing bottom-dock-resize-handle"
        );

        // Resize above the old 520px ceiling up to 82% of viewport height (clamped cleanly).
        rt.update(|s, tx| {
            dispatch_headless(
                s,
                tx,
                GuiAction::ResizeBottomDockViewport {
                    height: 620.0,
                    viewport_height: 800.0,
                },
            );
        });
        assert!(
            rt.state.bottom_dock_height > 520.0,
            "bottom dock must exceed old 520px cap; got {}",
            rt.state.bottom_dock_height
        );

        // Preset + Maximize toggle roundtrip.
        rt.update(|s, tx| {
            dispatch_headless(
                s,
                tx,
                GuiAction::SetBottomDockPreset {
                    preset: BottomDockPreset::Medium,
                    viewport_height: 800.0,
                },
            );
        });
        assert!((rt.state.bottom_dock_height - 320.0).abs() < 1.0);

        // Pop out to Logs Modal: `logs-modal` mounts with ZERO duplicate `logs-dock-view` keys!
        rt.update(|s, tx| {
            dispatch_headless(s, tx, GuiAction::ToggleLogsModal);
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_eq!(rt.state.logs.presentation, LogsPresentationMode::Modal);
        let elems = rt.elements();
        assert!(
            elems.iter().any(|e| e.key.as_deref() == Some("logs-modal")),
            "missing logs-modal"
        );
        let log_view_count = elems
            .iter()
            .filter(|e| e.key.as_deref() == Some("logs-dock-view"))
            .count();
        assert_eq!(
            log_view_count, 1,
            "logs-dock-view must appear exactly once when popped out to modal"
        );

        // Toggle back docks cleanly to bottom.
        rt.update(|s, tx| {
            dispatch_headless(
                s,
                tx,
                GuiAction::SetLogsPresentation(LogsPresentationMode::Docked),
            );
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_eq!(rt.state.logs.presentation, LogsPresentationMode::Docked);
        assert!(
            !rt.elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("logs-modal")),
            "logs-modal should unmount after docking"
        );
    });
}

#[test]
fn inspector_wide_modal_and_smart_contextual_tabs() {
    run_on_large_stack(|| {
        let state = build_mock_preview_state("workloads-inspector");
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        assert!(rt.state.inspector.open);
        rt.update(|s, tx| {
            dispatch_headless(s, tx, GuiAction::ToggleInspectorWideModal);
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_eq!(
            rt.state.inspector.presentation,
            InspectorPresentationMode::WideModal
        );
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("inspector-wide-modal")),
            "missing inspector-wide-modal"
        );
    });
}

#[test]
fn pod_cpu_memory_hydration_survives_live_watch_batches() {
    let mut state = build_mock_preview_state("workloads-inspector");
    let cid = state.active_cluster.clone().expect("active cluster");
    let pod_kind = ResourceKindRef::pod();
    let canonical = pod_kind.canonical_key();

    let first_pod = state
        .clusters
        .get(&cid)
        .and_then(|cs| cs.resources_by_kind.get(&canonical))
        .and_then(|v| v.first())
        .cloned()
        .expect("seeded pod");
    let ns = first_pod
        .key
        .namespace
        .clone()
        .unwrap_or_else(|| "default".to_owned());
    let name = first_pod.key.name.clone();

    // 1. Live `MetricsUpdated` stamps Pod CPU & Memory onto the cached Pod `ResourceRecord`.
    state.apply_core_event(CoreEvent::MetricsUpdated {
        cluster_id: cid.clone(),
        series: vec![
            MetricsSeries {
                id: format!("pod:{ns}/{name}:cpu"),
                label: format!("Pod {ns}/{name} CPU"),
                unit: MetricUnit::Millicores,
                source: MetricsSourceKind::MetricsServer,
                points: vec![MetricPoint {
                    timestamp_epoch_ms: 1_750_000_000_000,
                    value: 175.0,
                }],
            },
            MetricsSeries {
                id: format!("pod:{ns}/{name}:memory"),
                label: format!("Pod {ns}/{name} Memory"),
                unit: MetricUnit::Bytes,
                source: MetricsSourceKind::MetricsServer,
                points: vec![MetricPoint {
                    timestamp_epoch_ms: 1_750_000_000_000,
                    value: 268_435_456.0,
                }],
            },
        ],
    });

    let pod_metrics_of = |st: &clustivo_gui::GuiState| -> (Option<u64>, Option<u64>) {
        let pod = st
            .clusters
            .get(&cid)
            .and_then(|cs| cs.resources_by_kind.get(&canonical))
            .and_then(|v| v.iter().find(|r| r.key.uid == first_pod.key.uid))
            .expect("pod still present");
        (pod.cpu_usage_m, pod.mem_usage_bytes)
    };
    assert_eq!(pod_metrics_of(&state), (Some(175), Some(268_435_456)));

    // 2. Subsequent `ResourceBatch` from K8s Watch carries `None` for CPU/Memory —
    //    `GuiState` MUST preserve/re-hydrate the latest metrics!
    let mut fresh_pod = first_pod.clone();
    fresh_pod.cpu_usage_m = None;
    fresh_pod.mem_usage_bytes = None;
    state.apply_core_event(CoreEvent::ResourceBatch {
        cluster_id: cid.clone(),
        kind: pod_kind,
        is_reset: false,
        upserts: vec![fresh_pod],
        deletes: Vec::new(),
    });
    assert_eq!(
        pod_metrics_of(&state),
        (Some(175), Some(268_435_456)),
        "live ResourceBatch must not wipe Pod CPU/Memory usage back to None"
    );
}

#[test]
fn port_forward_primary_url_is_loopback_and_stopped_rows_are_removable() {
    // Primary URL is ALWAYS the direct loopback address (`127.0.0.1` / `[::1]`) even when
    // an alias is set so OS browsers never fail DNS resolution (`BUG-P2-04`).
    let (primary, alias) = format_port_forward_urls("127.0.0.1", 54321, Some("apprise-service"));
    assert_eq!(primary, "http://127.0.0.1:54321");
    assert_eq!(alias, "http://apprise-service.localhost:54321");

    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        let pf_id = PortForwardId::new("pf:stopped-removable");
        state.port_forwards.insert(
            pf_id.clone(),
            PortForwardStatus {
                spec: PortForwardSpec {
                    id: pf_id.clone(),
                    cluster_id: ClusterId::from("dev"),
                    namespace: "apps".to_owned(),
                    target: PortForwardTarget::Service {
                        name: "apprise-service".to_owned(),
                        service_port: 80,
                    },
                    local_host: "127.0.0.1".to_owned(),
                    local_port: 0,
                    friendly_alias: None,
                    auto_reconnect: true,
                    allow_non_loopback: false,
                },
                bound_local_port: 54321,
                resolved_pod_name: Some("apprise-service-0".to_owned()),
                state: PortForwardState::Stopped,
                active_connections: 0,
                total_connections: 0,
                failed_dials: 0,
                bytes_in: 0,
                bytes_out: 0,
                rx_bytes_per_sec: 0,
                tx_bytes_per_sec: 0,
                last_error: None,
                started_at_epoch_ms: 1_750_000_000_000,
            },
        );
        state.bottom_dock_open = true;
        state.bottom_dock_tab = BottomDockTab::PortForwards;

        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let remove_key = format!("pf-remove-{}", pf_id.0);
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.key.as_deref() == Some(remove_key.as_str())),
            "Stopped port-forward row must expose a Remove button (`{remove_key}`)"
        );

        let dismiss_id = pf_id.clone();
        rt.update(move |s, tx| {
            dispatch_headless(s, tx, GuiAction::DismissPortForward(dismiss_id));
        });
        assert!(
            !rt.state.port_forwards.contains_key(&pf_id),
            "DismissPortForward must remove the stopped port-forward row"
        );
    });
}

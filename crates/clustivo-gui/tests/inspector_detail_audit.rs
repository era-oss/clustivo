//! Focused Inspector Pod Detail & Generic Resource Detail visual + layout audit.
//!
//! Sharded parallel-safe tests verifying SideDrawer and WideModal across Dark/Light/HighContrast
//! themes and `1280x800` / narrow `960x620` viewports. When `CLUSTIVO_INSPECTOR_SHOT_DIR` is set,
//! renders full-window PNGs using `CpuPainter` for before/after visual verification.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::path::PathBuf;

use clustivo_gui::preview::{PREVIEW_NOW_MS, build_mock_preview_state, render_runtime_png_cpu};
use clustivo_gui::state::{ActiveView, GuiState, InspectorPresentationMode, InspectorTab};
use clustivo_gui::view_gui;
use clustivo_types::{
    HealthLevel, Language, PodStartupPhase, PodStartupWaterfall, PodTriageCard, PodTriageCause,
    ResourceKindRef, ThemeKind,
};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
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

fn maybe_save_shot(rt: &mut Runtime<GuiState>, prefix_var: &str, file_name: &str) {
    if let Some(dir) = std::env::var_os("CLUSTIVO_INSPECTOR_SHOT_DIR") {
        let prefix = std::env::var(prefix_var).unwrap_or_else(|_| "shot".to_owned());
        let out_path = PathBuf::from(dir).join(format!("{prefix}_{file_name}"));
        let (w, h) = render_runtime_png_cpu(rt, &out_path).expect("render inspector png");
        assert!(w >= 960 && h >= 620, "unexpected dimensions {w}x{h}");
    }
}

/// Hydrates a realistic Pod detail state with main/sidecar/init containers, probes,
/// ports, requests/limits, mounts, env vars, restart/termination diagnostics, conditions,
/// startup waterfall, and triage card.
fn build_rich_pod_inspector_state(
    presentation: InspectorPresentationMode,
    theme: ThemeKind,
) -> GuiState {
    let mut state = build_mock_preview_state("workloads");
    state.config.theme = theme;
    state.active_view = ActiveView::Workloads;
    state.active_kind = ResourceKindRef::pod();

    let cid = state.active_cluster.clone().expect("active cluster");
    let pod_canonical = ResourceKindRef::pod().canonical_key();
    let pod_key = state
        .clusters
        .get(&cid)
        .and_then(|cs| cs.resources_by_kind.get(&pod_canonical))
        .and_then(|v| {
            v.iter()
                .find(|r| r.health == HealthLevel::Error)
                .or_else(|| v.first())
        })
        .map(|r| r.key.clone())
        .expect("seeded pod");

    // Enrich pod metrics on the cached record so resource bars / chips are populated
    if let Some(cs) = state.clusters.get_mut(&cid)
        && let Some(pods) = cs.resources_by_kind.get_mut(&pod_canonical)
        && let Some(rec) = pods.iter_mut().find(|r| r.key == pod_key)
    {
        rec.cpu_usage_m = Some(340);
        rec.cpu_request_m = Some(250);
        rec.cpu_limit_m = Some(500);
        rec.mem_usage_bytes = Some(412 * 1024 * 1024);
        rec.mem_request_bytes = Some(256 * 1024 * 1024);
        rec.mem_limit_bytes = Some(512 * 1024 * 1024);
        rec.restarts = Some(4);
        rec.node_name = Some("prod-worker-02".to_owned());
        rec.pod_ip = Some("10.42.18.94".to_owned());
    }

    state.open_inspector_local(pod_key.clone(), InspectorTab::Overview);
    state.inspector.presentation = presentation;
    state
        .widgets
        .inspector_pane
        .set_open(presentation == InspectorPresentationMode::SideDrawer);
    state
        .inspector
        .expanded_containers
        .insert("checkout-api".to_owned());
    state.inspector.raw_json = Some(serde_json::json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_key.name,
            "namespace": pod_key.namespace,
            "uid": pod_key.uid.0,
            "labels": {
                "app": "checkout-api",
                "tier": "backend",
                "version": "v2.4.2"
            },
            "annotations": {
                "prometheus.io/scrape": "true",
                "prometheus.io/port": "9090"
            },
            "ownerReferences": [
                {
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "checkout-api-7f9d4",
                    "uid": "rs-uid-checkout-7f9d4",
                    "controller": true
                }
            ]
        },
        "spec": {
            "nodeName": "prod-worker-02",
            "serviceAccountName": "checkout-api-sa",
            "restartPolicy": "Always",
            "dnsPolicy": "ClusterFirst",
            "priorityClassName": "system-cluster-critical",
            "volumes": [
                { "name": "config", "configMap": { "name": "checkout-config" } },
                { "name": "tls-certs", "secret": { "secretName": "checkout-tls" } },
                { "name": "tmp-cache", "emptyDir": {} }
            ],
            "initContainers": [
                {
                    "name": "db-migrate",
                    "image": "ghcr.io/acme/checkout-migrate:v2.4.2",
                    "resources": {
                        "requests": { "cpu": "100m", "memory": "128Mi" },
                        "limits": { "cpu": "250m", "memory": "256Mi" }
                    }
                },
                {
                    "name": "envoy-sidecar",
                    "image": "docker.io/envoyproxy/envoy:v1.31.2",
                    "restartPolicy": "Always",
                    "ports": [{ "containerPort": 15001, "name": "proxy", "protocol": "TCP" }],
                    "readinessProbe": { "httpGet": { "path": "/ready", "port": 15021 } },
                    "resources": {
                        "requests": { "cpu": "50m", "memory": "64Mi" },
                        "limits": { "cpu": "200m", "memory": "128Mi" }
                    }
                }
            ],
            "containers": [
                {
                    "name": "checkout-api",
                    "image": "ghcr.io/acme/checkout-api:v2.4.2",
                    "imagePullPolicy": "IfNotPresent",
                    "ports": [
                        { "containerPort": 8080, "name": "http", "protocol": "TCP" },
                        { "containerPort": 9090, "name": "metrics", "protocol": "TCP" }
                    ],
                    "env": [
                        { "name": "RUST_LOG", "value": "info,checkout=debug" },
                        { "name": "DB_PASSWORD", "valueFrom": { "secretKeyRef": { "name": "checkout-db-secret", "key": "password" } } },
                        { "name": "STRIPE_MODE", "valueFrom": { "configMapKeyRef": { "name": "checkout-config", "key": "stripe_mode" } } }
                    ],
                    "livenessProbe": { "httpGet": { "path": "/healthz", "port": 8080 }, "periodSeconds": 10, "failureThreshold": 3 },
                    "readinessProbe": { "httpGet": { "path": "/readyz", "port": 8080 }, "periodSeconds": 5, "failureThreshold": 2 },
                    "startupProbe": { "tcpSocket": { "port": 8080 }, "failureThreshold": 12 },
                    "resources": {
                        "requests": { "cpu": "250m", "memory": "256Mi" },
                        "limits": { "cpu": "500m", "memory": "512Mi" }
                    },
                    "volumeMounts": [
                        { "name": "config", "mountPath": "/etc/checkout", "readOnly": true },
                        { "name": "tls-certs", "mountPath": "/var/run/tls", "readOnly": true },
                        { "name": "tmp-cache", "mountPath": "/tmp/cache", "readOnly": false }
                    ]
                }
            ]
        },
        "status": {
            "phase": "Running",
            "podIP": "10.42.18.94",
            "hostIP": "10.0.14.22",
            "qosClass": "Burstable",
            "startTime": "2026-12-23T08:14:00Z",
            "conditions": [
                { "type": "Initialized", "status": "True", "lastTransitionTime": "2026-12-23T08:14:04Z" },
                { "type": "Ready", "status": "False", "reason": "ContainersNotReady", "message": "containers with unready status: [checkout-api]", "lastTransitionTime": "2026-12-23T08:21:12Z" },
                { "type": "ContainersReady", "status": "False", "reason": "ContainersNotReady", "message": "containers with unready status: [checkout-api]" },
                { "type": "PodScheduled", "status": "True", "lastTransitionTime": "2026-12-23T08:14:01Z" }
            ],
            "initContainerStatuses": [
                {
                    "name": "db-migrate",
                    "ready": true,
                    "restartCount": 0,
                    "state": { "terminated": { "reason": "Completed", "exitCode": 0 } }
                },
                {
                    "name": "envoy-sidecar",
                    "ready": true,
                    "restartCount": 0,
                    "started": true,
                    "state": { "running": { "startedAt": "2026-12-23T08:14:05Z" } }
                }
            ],
            "containerStatuses": [
                {
                    "name": "checkout-api",
                    "ready": false,
                    "restartCount": 4,
                    "started": false,
                    "state": {
                        "waiting": {
                            "reason": "CrashLoopBackOff",
                            "message": "back-off 40s restarting failed container=checkout-api"
                        }
                    },
                    "lastState": {
                        "terminated": {
                            "reason": "OOMKilled",
                            "exitCode": 137,
                            "finishedAt": "2026-12-23T08:21:08Z"
                        }
                    }
                }
            ]
        }
    }));
    state.inspector.triage = Some(PodTriageCard {
        cause: PodTriageCause::OomKilled,
        headline: "Container checkout-api OOMKilled (Exit 137)".to_owned(),
        explanation: "Container exceeded its 512Mi memory limit during traffic spikes and was terminated by the kernel OOM killer.".to_owned(),
        exit_code: Some(137),
        container_name: Some("checkout-api".to_owned()),
        suggested_actions: vec![
            "Inspect previous container logs for memory spikes before termination.".to_owned(),
            "Raise memory limits to 768Mi–1Gi or profile heap usage.".to_owned(),
        ],
    });
    state.inspector.startup_waterfall = Some(PodStartupWaterfall {
        key: pod_key.clone(),
        total_duration_ms: 14_280,
        is_ready: false,
        phases: vec![
            PodStartupPhase {
                phase_name: "Scheduling".to_owned(),
                duration_ms: 420,
                start_epoch_ms: PREVIEW_NOW_MS - 14_280,
                bottleneck: false,
                detail: "Bound to prod-worker-02".to_owned(),
            },
            PodStartupPhase {
                phase_name: "Image Pull".to_owned(),
                duration_ms: 8_940,
                start_epoch_ms: PREVIEW_NOW_MS - 13_860,
                bottleneck: true,
                detail: "Pulled ghcr.io/acme/checkout-api:v2.4.2 (412 MiB)".to_owned(),
            },
            PodStartupPhase {
                phase_name: "Init Containers".to_owned(),
                duration_ms: 3_120,
                start_epoch_ms: PREVIEW_NOW_MS - 4_920,
                bottleneck: false,
                detail: "db-migrate exited 0".to_owned(),
            },
            PodStartupPhase {
                phase_name: "Readiness Probe".to_owned(),
                duration_ms: 1_800,
                start_epoch_ms: PREVIEW_NOW_MS - 1_800,
                bottleneck: false,
                detail: "HTTP GET :8080/readyz pending".to_owned(),
            },
        ],
    });
    state.reference_now_ms = Some(PREVIEW_NOW_MS);
    state
}

/// Hydrates a realistic generic Resource (Deployment) detail state with rich spec/status,
/// conditions, replicas, derived pod health, relationships, and labels/annotations.
fn build_rich_resource_inspector_state(
    presentation: InspectorPresentationMode,
    theme: ThemeKind,
) -> GuiState {
    let mut state = build_mock_preview_state("workloads");
    state.config.theme = theme;
    state.active_view = ActiveView::Workloads;
    state.active_kind = ResourceKindRef::deployment();
    state.inspector.open = true;
    state.inspector.tab = InspectorTab::Overview;
    state.inspector.presentation = presentation;
    state
        .widgets
        .inspector_pane
        .set_open(presentation == InspectorPresentationMode::SideDrawer);

    if let Some(key) = state.inspector.key.clone() {
        state.inspector.raw_json = Some(serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": key.name,
                "namespace": key.namespace,
                "uid": key.uid.0,
                "generation": 12,
                "labels": {
                    "app": "checkout-api",
                    "team": "payments",
                    "env": "production"
                },
                "annotations": {
                    "deployment.kubernetes.io/revision": "9",
                    "argocd.argoproj.io/tracking-id": "payments-stack:apps/Deployment:payments/checkout-api"
                }
            },
            "spec": {
                "replicas": 3,
                "revisionHistoryLimit": 10,
                "strategy": {
                    "type": "RollingUpdate",
                    "rollingUpdate": { "maxSurge": "25%", "maxUnavailable": "0" }
                },
                "selector": {
                    "matchLabels": { "app": "checkout-api", "tier": "backend" }
                },
                "template": {
                    "spec": {
                        "serviceAccountName": "checkout-api-sa",
                        "containers": [
                            {
                                "name": "checkout-api",
                                "image": "ghcr.io/acme/checkout-api:v2.4.2",
                                "ports": [{ "containerPort": 8080, "protocol": "TCP" }],
                                "resources": {
                                    "requests": { "cpu": "250m", "memory": "256Mi" },
                                    "limits": { "cpu": "500m", "memory": "512Mi" }
                                }
                            }
                        ]
                    }
                }
            },
            "status": {
                "replicas": 3,
                "updatedReplicas": 3,
                "readyReplicas": 2,
                "availableReplicas": 2,
                "unavailableReplicas": 1,
                "observedGeneration": 12,
                "conditions": [
                    {
                        "type": "Available",
                        "status": "True",
                        "reason": "MinimumReplicasAvailable",
                        "message": "Deployment has minimum availability.",
                        "lastTransitionTime": "2026-12-23T06:00:00Z"
                    },
                    {
                        "type": "Progressing",
                        "status": "True",
                        "reason": "ReplicaSetUpdated",
                        "message": "ReplicaSet checkout-api-7f9d4 has successfully progressed.",
                        "lastTransitionTime": "2026-12-23T08:14:00Z"
                    },
                    {
                        "type": "ReplicaFailure",
                        "status": "False",
                        "reason": "NoReplicaFailure"
                    }
                ]
            }
        }));
    }
    state.reference_now_ms = Some(PREVIEW_NOW_MS);
    state
}

#[test]
fn inspector_pod_detail_drawer_and_wide_modal_visual_audit() {
    run_on_large_stack(|| {
        // 1. Pod SideDrawer Dark (1280x800)
        let st_drawer = build_rich_pod_inspector_state(
            InspectorPresentationMode::SideDrawer,
            ThemeKind::Adaptive,
        );
        let mut rt = Runtime::new(st_drawer, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_keys_within_viewport(
            &rt,
            (1280.0, 800.0),
            &["clustivo-root", "inspector-drawer", "inspector-header"],
            "pod-drawer-dark-1280",
        );
        maybe_save_shot(
            &mut rt,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "pod_drawer_dark.png",
        );

        // 2. Pod WideModal Dark (1280x800)
        let st_modal = build_rich_pod_inspector_state(
            InspectorPresentationMode::WideModal,
            ThemeKind::Adaptive,
        );
        let mut rt_m = Runtime::new(st_modal, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_m.frame(0.0);
        rt_m.settle_all();
        rt_m.frame(0.0);
        assert_keys_within_viewport(
            &rt_m,
            (1280.0, 800.0),
            &["clustivo-root", "inspector-wide-modal", "inspector-drawer"],
            "pod-modal-dark-1280",
        );
        maybe_save_shot(
            &mut rt_m,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "pod_modal_dark.png",
        );

        // 3. Pod SideDrawer StudioLight (1280x800)
        let st_light = build_rich_pod_inspector_state(
            InspectorPresentationMode::SideDrawer,
            ThemeKind::StudioLight,
        );
        let mut rt_l = Runtime::new(st_light, view_gui, (1280.0, 800.0), Env::new(false, 1.0));
        rt_l.frame(0.0);
        rt_l.settle_all();
        rt_l.frame(0.0);
        assert_keys_within_viewport(
            &rt_l,
            (1280.0, 800.0),
            &["clustivo-root", "inspector-drawer", "inspector-header"],
            "pod-drawer-light-1280",
        );
        maybe_save_shot(
            &mut rt_l,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "pod_drawer_light.png",
        );
    });
}

#[test]
fn inspector_generic_resource_detail_drawer_and_wide_modal_visual_audit() {
    run_on_large_stack(|| {
        // 1. Deployment SideDrawer Dark (1280x800)
        let st_drawer = build_rich_resource_inspector_state(
            InspectorPresentationMode::SideDrawer,
            ThemeKind::Adaptive,
        );
        let mut rt = Runtime::new(st_drawer, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert_keys_within_viewport(
            &rt,
            (1280.0, 800.0),
            &["clustivo-root", "inspector-drawer", "inspector-header"],
            "resource-drawer-dark-1280",
        );
        maybe_save_shot(
            &mut rt,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "resource_drawer_dark.png",
        );

        // 2. Deployment WideModal Dark (1280x800)
        let st_modal = build_rich_resource_inspector_state(
            InspectorPresentationMode::WideModal,
            ThemeKind::Adaptive,
        );
        let mut rt_m = Runtime::new(st_modal, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_m.frame(0.0);
        rt_m.settle_all();
        rt_m.frame(0.0);
        assert_keys_within_viewport(
            &rt_m,
            (1280.0, 800.0),
            &["clustivo-root", "inspector-wide-modal", "inspector-drawer"],
            "resource-modal-dark-1280",
        );
        maybe_save_shot(
            &mut rt_m,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "resource_modal_dark.png",
        );
    });
}

#[test]
fn inspector_narrow_960x620_pod_and_resource_containment() {
    run_on_large_stack(|| {
        let viewport = (960.0, 620.0);
        for (theme, dark, lang, scale) in [
            (ThemeKind::Adaptive, true, Language::En, 1.0),
            (ThemeKind::StudioLight, false, Language::Vi, 1.25),
            (ThemeKind::HighContrast, true, Language::En, 1.0),
            (ThemeKind::K9sDense, true, Language::Vi, 1.0),
        ] {
            let mut st_pod =
                build_rich_pod_inspector_state(InspectorPresentationMode::SideDrawer, theme);
            st_pod.config.language = lang;
            st_pod.config.ui_font_scale = scale;
            let mut rt_p = Runtime::new(st_pod, view_gui, viewport, Env::new(dark, 1.0));
            rt_p.frame(0.0);
            rt_p.settle_all();
            rt_p.frame(0.0);
            assert_keys_within_viewport(
                &rt_p,
                viewport,
                &["clustivo-root", "inspector-drawer", "inspector-header"],
                &format!("narrow-pod-{theme:?}-{lang:?}"),
            );

            let mut st_res =
                build_rich_resource_inspector_state(InspectorPresentationMode::WideModal, theme);
            st_res.config.language = lang;
            st_res.config.ui_font_scale = scale;
            let mut rt_r = Runtime::new(st_res, view_gui, viewport, Env::new(dark, 1.0));
            rt_r.frame(0.0);
            rt_r.settle_all();
            rt_r.frame(0.0);
            assert_keys_within_viewport(
                &rt_r,
                viewport,
                &["clustivo-root", "inspector-wide-modal", "inspector-drawer"],
                &format!("narrow-resource-modal-{theme:?}-{lang:?}"),
            );
        }
    });
}

#[test]
fn node_overview_renders_healthy_conditions_above_not_met_conditions() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads");
        state.config.theme = ThemeKind::Adaptive;
        state.active_view = ActiveView::Workloads;
        state.active_kind = ResourceKindRef::node();

        let cid = state.active_cluster.clone().expect("active cluster");
        let node_canonical = ResourceKindRef::node().canonical_key();
        let node_key = state
            .clusters
            .get(&cid)
            .and_then(|cs| cs.resources_by_kind.get(&node_canonical))
            .and_then(|v| v.first())
            .map(|r| r.key.clone())
            .expect("seeded node");

        state.open_inspector_local(node_key.clone(), InspectorTab::Overview);
        state.inspector.presentation = InspectorPresentationMode::SideDrawer;
        state.widgets.inspector_pane.set_open(true);
        state.inspector.raw_json = Some(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": node_key.name,
                "uid": node_key.uid.0
            },
            "status": {
                "nodeInfo": {
                    "kubeletVersion": "v1.31.6-eks",
                    "osImage": "Bottlerocket OS 1.32.0",
                    "containerRuntimeVersion": "containerd://1.7.25"
                },
                "conditions": [
                    {
                        "type": "CustomNodePluginReady",
                        "status": "False",
                        "reason": "PluginNotInitialized",
                        "message": "Waiting for optional node plugin warmup"
                    },
                    {
                        "type": "MemoryPressure",
                        "status": "False",
                        "reason": "KubeletHasSufficientMemory"
                    },
                    {
                        "type": "DiskPressure",
                        "status": "False",
                        "reason": "KubeletHasNoDiskPressure"
                    },
                    {
                        "type": "PIDPressure",
                        "status": "False",
                        "reason": "KubeletHasSufficientPID"
                    },
                    {
                        "type": "NetworkUnavailable",
                        "status": "False",
                        "reason": "RouteCreated"
                    },
                    {
                        "type": "NTPProblem",
                        "status": "False",
                        "reason": "NTPUp"
                    },
                    {
                        "type": "Ready",
                        "status": "True",
                        "reason": "KubeletReady",
                        "message": "kubelet is posting ready status"
                    }
                ]
            }
        }));
        state.reference_now_ms = Some(PREVIEW_NOW_MS);

        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let elems = rt.elements();
        let healthy = elems
            .iter()
            .find(|e| e.key.as_deref() == Some("inspector-conditions-healthy"))
            .expect("inspector-conditions-healthy must be mounted");
        let inactive = elems
            .iter()
            .find(|e| e.key.as_deref() == Some("inspector-conditions-inactive"))
            .expect("inspector-conditions-inactive must be mounted");
        let active = elems
            .iter()
            .find(|e| e.key.as_deref() == Some("inspector-conditions-active"))
            .expect("inspector-conditions-active must be mounted");

        assert!(
            healthy.rect[1] < inactive.rect[1],
            "Healthy conditions (y={}) must render above Not Occurring conditions (y={})",
            healthy.rect[1],
            inactive.rect[1]
        );
        assert!(
            inactive.rect[1] < active.rect[1],
            "Healthy/Not Occurring conditions (y={}) must render above Not Met conditions (y={})",
            inactive.rect[1],
            active.rect[1]
        );
        assert!(
            healthy.rect[1] < active.rect[1],
            "Healthy conditions (y={}) must render above Not Met conditions (y={})",
            healthy.rect[1],
            active.rect[1]
        );

        maybe_save_shot(
            &mut rt,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "node_overview_conditions_dark.png",
        );
    });
}

#[test]
fn node_overview_disk_kpi_and_storage_card_live_and_fallback_layout() {
    run_on_large_stack(|| {
        // 1. Live kubelet stats/summary in SideDrawer (1280x800 + narrow 960x620) & WideModal
        for (presentation, viewport, shot_name) in [
            (
                InspectorPresentationMode::SideDrawer,
                (1280.0_f32, 800.0_f32),
                Some("node_disk_sidedrawer_dark.png"),
            ),
            (
                InspectorPresentationMode::SideDrawer,
                (960.0_f32, 620.0_f32),
                None,
            ),
            (
                InspectorPresentationMode::WideModal,
                (1280.0_f32, 800.0_f32),
                Some("node_disk_widemodal_dark.png"),
            ),
        ] {
            let mut state = build_mock_preview_state("workloads");
            state.config.theme = ThemeKind::Adaptive;
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::node();

            let cid = state.active_cluster.clone().expect("active cluster");
            let node_canonical = ResourceKindRef::node().canonical_key();
            let node_rec = state
                .clusters
                .get(&cid)
                .and_then(|cs| cs.resources_by_kind.get(&node_canonical))
                .and_then(|v| v.first())
                .cloned()
                .expect("seeded node");

            state.open_inspector_local(node_rec.key.clone(), InspectorTab::Overview);
            state.inspector.presentation = presentation;
            state
                .widgets
                .inspector_pane
                .set_open(presentation == InspectorPresentationMode::SideDrawer);
            state.inspector.raw_json = node_rec.summary_json.as_deref().cloned();
            state.reference_now_ms = Some(PREVIEW_NOW_MS);

            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            assert_keys_within_viewport(
                &rt,
                viewport,
                &[
                    "clustivo-root",
                    "inspector-kpi-strip",
                    "inspector-node-disk-kpi",
                ],
                &format!("node-disk-live-{presentation:?}-{viewport:?}"),
            );
            // Storage card lives inside the vertical scroll body: verify mounted & zero horizontal overflow.
            let elems = rt.elements();
            for skey in [
                "inspector-node-storage-card",
                "inspector-node-disk-refresh-btn",
            ] {
                let el = elems
                    .iter()
                    .find(|e| e.key.as_deref() == Some(skey))
                    .unwrap_or_else(|| panic!("expected `{skey}` mounted"));
                let [x, _y, w, h] = el.rect;
                assert!(
                    w > 0.0 && h > 0.0,
                    "`{skey}` has degenerate rect {:?}",
                    el.rect
                );
                assert!(
                    x >= -2.0 && (x + w) <= viewport.0 + 2.0,
                    "`{skey}` overflows horizontal viewport {viewport:?}: rect={:?}",
                    el.rect
                );
            }

            if let Some(file) = shot_name {
                maybe_save_shot(&mut rt, "CLUSTIVO_INSPECTOR_SHOT_PREFIX", file);
            }
        }

        // 1b. Node list table with Disk column (SideDrawer closed so CPU/Mem/Disk bars are visible)
        let mut table_state = build_mock_preview_state("workloads");
        table_state.config.theme = ThemeKind::Adaptive;
        table_state.active_view = ActiveView::Workloads;
        table_state.active_kind = ResourceKindRef::node();
        table_state.inspector.open = false;
        table_state.widgets.inspector_pane.set_open(false);
        table_state.reference_now_ms = Some(PREVIEW_NOW_MS);
        let mut rt_tbl = Runtime::new(table_state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_tbl.frame(0.0);
        rt_tbl.settle_all();
        rt_tbl.frame(0.0);
        assert_keys_within_viewport(
            &rt_tbl,
            (1280.0, 800.0),
            &["clustivo-root"],
            "node-table-disk",
        );
        maybe_save_shot(
            &mut rt_tbl,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "node_table_disk_dark.png",
        );

        // 2. RBAC 403 / unavailable kubelet stats fallback to ephemeral-storage baseline
        let mut fallback_state = build_mock_preview_state("workloads");
        fallback_state.config.theme = ThemeKind::Adaptive;
        fallback_state.active_view = ActiveView::Workloads;
        fallback_state.active_kind = ResourceKindRef::node();

        let cid = fallback_state
            .active_cluster
            .clone()
            .expect("active cluster");
        let node_canonical = ResourceKindRef::node().canonical_key();
        let node_rec = fallback_state
            .clusters
            .get(&cid)
            .and_then(|cs| cs.resources_by_kind.get(&node_canonical))
            .and_then(|v| v.first())
            .cloned()
            .expect("seeded node");

        if let Some(cs) = fallback_state.clusters.get_mut(&cid) {
            cs.kubelet_stats
                .retain(|s| s.node_name != node_rec.key.name);
            cs.kubelet_stats.push(clustivo_types::KubeletNodeStats {
                cluster_id: cid.clone(),
                node_name: node_rec.key.name.clone(),
                stats_unavailable_reason: Some("RBAC denied (nodes/proxy GET)".to_owned()),
                collected_at_epoch_ms: PREVIEW_NOW_MS,
                ..clustivo_types::KubeletNodeStats::default()
            });
        }

        fallback_state.open_inspector_local(node_rec.key.clone(), InspectorTab::Overview);
        fallback_state.inspector.presentation = InspectorPresentationMode::SideDrawer;
        fallback_state.widgets.inspector_pane.set_open(true);
        fallback_state.inspector.raw_json = node_rec.summary_json.as_deref().cloned();
        fallback_state.reference_now_ms = Some(PREVIEW_NOW_MS);

        let mut rt_fb = Runtime::new(
            fallback_state,
            view_gui,
            (1280.0, 800.0),
            Env::new(true, 1.0),
        );
        rt_fb.frame(0.0);
        rt_fb.settle_all();
        rt_fb.frame(0.0);

        assert_keys_within_viewport(
            &rt_fb,
            (1280.0, 800.0),
            &[
                "clustivo-root",
                "inspector-kpi-strip",
                "inspector-node-disk-kpi",
                "inspector-node-storage-card",
                "inspector-node-disk-refresh-btn",
            ],
            "node-disk-fallback-403",
        );
        maybe_save_shot(
            &mut rt_fb,
            "CLUSTIVO_INSPECTOR_SHOT_PREFIX",
            "node_disk_fallback_dark.png",
        );
    });
}

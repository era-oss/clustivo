//! Deterministic `MockCoreBackend`-hydrated preview scenes, headless `Runtime`
//! layout audit helpers, and pure-CPU `CpuPainter` PNG screenshot renderer.

use std::path::Path;

use clustivo_core::{CoreBackend, MockCoreBackend, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
use clustivo_types::{
    ClusterId, CoreCommand, CoreEvent, Language, ResourceKindRef, ThemeKind, TopologyLayoutKind,
};
use rune::{Env, Runtime};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::host::view_gui;
use crate::state::{ActiveView, GuiState, InspectorTab, PaletteMode, now_epoch_ms};

/// Deterministic reference timestamp so screenshots & ages are reproducible.
pub const PREVIEW_NOW_MS: i64 = 1_735_000_000_000;

/// Metadata for a registered preview scene.
#[derive(Clone, Copy, Debug)]
pub struct PreviewSceneMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub viewport: (f32, f32),
    pub dark: bool,
}

pub const PREVIEW_SCENES: &[PreviewSceneMeta] = &[
    PreviewSceneMeta {
        id: "workloads-inspector",
        title: "Workloads & Pods Table + Right Inspector Drawer (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "command-palette",
        title: "k9s Command Palette Overlay (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "pulse-dark",
        title: "Cluster Pulse & Control Plane Health (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "workloads-light",
        title: "Workloads Table (Studio Light)",
        viewport: (1280.0, 800.0),
        dark: false,
    },
    PreviewSceneMeta {
        id: "high-contrast",
        title: "Workloads Table (High Contrast AAA)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "k9s-dense",
        title: "Workloads Table (k9s Dense Mode)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "narrow-960",
        title: "Narrow Viewport Check (960x620)",
        viewport: (960.0, 620.0),
        dark: true,
    },
];

/// Hydrates a [`GuiState`] synchronously from [`MockCoreBackend`] for deterministic previews/tests.
#[must_use]
pub fn hydrate_gui_from_mock(backend: &MockCoreBackend) -> GuiState {
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.demo_mode = true;
    state.reference_now_ms = Some(PREVIEW_NOW_MS);

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return state;
    };

    let events: Vec<CoreEvent> = rt.block_on(async {
        let (tx, mut rx) = mpsc::channel(1024);
        let cancel = CancellationToken::new();
        let prod = ClusterId::from(PROD_CLUSTER_ID);
        let staging = ClusterId::from(STAGING_CLUSTER_ID);

        let commands = vec![
            CoreCommand::ReloadKubeconfigs,
            CoreCommand::ConnectCluster {
                cluster_id: prod.clone(),
            },
            CoreCommand::ConnectCluster {
                cluster_id: staging.clone(),
            },
            CoreCommand::ProbeControlPlane {
                cluster_id: prod.clone(),
            },
            CoreCommand::WatchResourceKind {
                cluster_ids: vec![prod.clone()],
                kind: ResourceKindRef::deployment(),
                namespace: None,
            },
            CoreCommand::WatchResourceKind {
                cluster_ids: vec![prod.clone()],
                kind: ResourceKindRef::pod(),
                namespace: None,
            },
            CoreCommand::WatchResourceKind {
                cluster_ids: vec![prod.clone()],
                kind: ResourceKindRef::service(),
                namespace: None,
            },
            CoreCommand::WatchResourceKind {
                cluster_ids: vec![prod.clone()],
                kind: ResourceKindRef::node(),
                namespace: None,
            },
            CoreCommand::RunSanitizer {
                cluster_id: prod.clone(),
            },
            CoreCommand::BuildTopology {
                cluster_id: prod.clone(),
                namespace: None,
                layout: TopologyLayoutKind::Architecture,
                hidden_kinds: Vec::new(),
                ego_center: None,
                ego_hops: 1,
            },
            CoreCommand::PollMetrics {
                cluster_id: prod,
                namespace: None,
            },
        ];

        for cmd in commands {
            drop(backend.execute(cmd, tx.clone(), cancel.clone()).await);
        }
        drop(tx);

        let mut collected = Vec::new();
        while let Some(ev) = rx.recv().await {
            collected.push(ev);
        }
        collected
    });

    for ev in events {
        state.apply_core_event(ev);
    }

    // Fetch full YAML & triage for the first failing pod or deployment so inspector is populated!
    let prod = ClusterId::from(PROD_CLUSTER_ID);
    state.select_cluster_local(prod);
    state.active_kind = ResourceKindRef::deployment();
    let sample_key = state
        .filtered_resources(now_epoch_ms())
        .into_iter()
        .find(|r| r.record.derived_pod_health.is_some())
        .or_else(|| state.filtered_resources(now_epoch_ms()).into_iter().next())
        .map(|r| r.record.key);

    if let Some(key) = sample_key {
        let full_events: Vec<CoreEvent> = rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(32);
            drop(
                backend
                    .execute(
                        CoreCommand::FetchResourceFull {
                            key: key.clone(),
                            strip_managed_fields: true,
                        },
                        tx,
                        CancellationToken::new(),
                    )
                    .await,
            );
            let mut out = Vec::new();
            while let Some(ev) = rx.recv().await {
                out.push(ev);
            }
            out
        });
        state.open_inspector_local(key, InspectorTab::Overview);
        for ev in full_events {
            state.apply_core_event(ev);
        }
    }

    state.status_message = "Demo mode — 3 clusters loaded (MockCoreBackend)".to_owned();
    state
}

/// Builds a hydrated mock preview state and applies `scene_id`.
#[must_use]
pub fn build_mock_preview_state(scene_id: &str) -> GuiState {
    let backend = MockCoreBackend::with_now(PREVIEW_NOW_MS);
    let mut state = hydrate_gui_from_mock(&backend);
    apply_scene_preset(&mut state, scene_id);
    state
}

/// Applies a named preview scene preset onto an existing [`GuiState`].
pub fn apply_scene_preset(state: &mut GuiState, scene_id: &str) {
    state.palette_mode = None;
    state.palette_query.clear();
    state.confirm_modal = None;
    state.shortcuts_help_open = false;
    state.config.theme = ThemeKind::Adaptive;
    state.config.language = Language::En;
    state.error_zoom = false;

    match scene_id {
        "workloads-inspector" | "default" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::deployment();
            state.inspector.open = true;
            state.inspector.tab = InspectorTab::Overview;
            state.widgets.inspector_pane.set_open(true);
        }
        "command-palette" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::pod();
            state.inspector.open = false;
            state.widgets.inspector_pane.set_open(false);
            state.palette_mode = Some(PaletteMode::K9sCommand);
            state.palette_query = ":".to_owned();
            state.widgets.palette_edit = rune::TextEdit::new(":");
        }
        "pulse-dark" => {
            state.active_view = ActiveView::Pulse;
            state.inspector.open = false;
            state.widgets.inspector_pane.set_open(false);
        }
        "workloads-light" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::pod();
            state.config.theme = ThemeKind::StudioLight;
        }
        "high-contrast" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::pod();
            state.config.theme = ThemeKind::HighContrast;
        }
        "k9s-dense" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::pod();
            state.config.theme = ThemeKind::K9sDense;
        }
        "narrow-960" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::deployment();
            state.inspector.open = false;
            state.widgets.inspector_pane.set_open(false);
        }
        _ => {
            state.active_view = ActiveView::Workloads;
        }
    }
    state.bump_revision();
}

/// Renders a settled [`Runtime<GuiState>`] to a pixel-accurate PNG using Rune's pure-CPU
/// [`rune::render::cpu_boot::CpuPainter`] (zero GPU / zero Vulkan / zero display server).
pub fn render_runtime_png_cpu(
    rt: &mut Runtime<GuiState>,
    out_path: &Path,
) -> Result<(u32, u32), String> {
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    let mut painter = rune::render::cpu_boot::CpuPainter::new(4);
    let pixels = painter.capture_subtree(rt, "kit-root")?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    let dims = pixels
        .with_rgba(|w, h, rgba| {
            image::save_buffer_with_format(
                out_path,
                rgba,
                w,
                h,
                image::ColorType::Rgba8,
                image::ImageFormat::Png,
            )
            .map(|()| (w, h))
            .map_err(|e| format!("failed to encode PNG {}: {e}", out_path.display()))
        })
        .ok_or_else(|| "CpuPainter returned empty Pixels buffer".to_owned())??;

    Ok(dims)
}

/// Convenience helper rendering a named scene at `(width, height)` directly to a PNG file.
pub fn render_scene_png_cpu(
    scene_id: &str,
    viewport: (f32, f32),
    dark: bool,
    out_path: &Path,
) -> Result<(u32, u32), String> {
    let state = build_mock_preview_state(scene_id);
    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(dark, 1.0));
    render_runtime_png_cpu(&mut rt, out_path)
}

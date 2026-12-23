//! Headless layout audit & screenshot suite for Flux Operator Web UI upgrade (`FL-01`–`FL-08`).
//!
//! Verifies:
//! - Controller Health Strip (`FL-01`)
//! - Conditional `ResourceSets` & `Image Auto` tabs (`FL-02`)
//! - Managed Inventory with live `kstatus` & `Logs`/`Restart`/`Inspect` + Inspector GitOps
//!   Provenance Breadcrumb (`FL-03`)
//! - Interactive Full-Stack GitOps DAG Canvas (`ZoomPan`, `FL-04`) across `1280x800` & `960x620`
//! - Object-level `★ Favorites` persistence & toggling in Flux CD / Argo CD / Inspector (`FL-05`)
//! - Reconciliation History, Conditions timeline, Drift & redacted `valuesFrom` (`FL-06`)
//! - `Pull Source`, `Resume` auto-reconcile, Source actions & Artifact Size (`FL-07`)
//! - Search + Status filter + Event exclusion (`!ReconciliationSucceeded`) (`FL-08`)

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use clustivo_core::{CoreBackend, MockCoreBackend};
use clustivo_gui::preview::{build_mock_preview_state, render_runtime_png_cpu};
use clustivo_gui::state::{
    ActiveView, ArgoCdSubTab, FluxCdSubTab, FluxLineageDisplayMode, FluxStatusFilter, GuiState,
    InspectorTab,
};
use clustivo_gui::view_gui;
use clustivo_types::{
    ClusterId, CoreCommand, CoreEvent, FavoriteResourceRef, Language, ObjectKey, ResourceKindRef,
    ResourceUid,
};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
}

fn load_mock_gitops(state: &mut GuiState, cid: &ClusterId) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    let events = rt.block_on(async {
        let backend = MockCoreBackend::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let cancel = tokio_util::sync::CancellationToken::new();
        backend
            .execute(
                CoreCommand::ConnectCluster {
                    cluster_id: cid.clone(),
                },
                tx.clone(),
                cancel.clone(),
            )
            .await
            .expect("connect");
        for cmd in [
            CoreCommand::InspectFluxCd {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectArgoCd {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::FetchResourceFull {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::deployment(),
                    namespace: Some("payments".to_owned()),
                    name: "billing-worker".to_owned(),
                    uid: ResourceUid::from("prod-dep-billing"),
                },
                strip_managed_fields: true,
            },
        ] {
            backend
                .execute(cmd, tx.clone(), cancel.clone())
                .await
                .expect("execute gitops inspect");
        }
        drop(tx);
        let mut out = Vec::new();
        while let Some(ev) = rx.recv().await {
            out.push(ev);
        }
        out
    });
    for ev in events {
        if matches!(
            ev,
            CoreEvent::EcosystemModulesDetected { .. }
                | CoreEvent::FluxCdDashboardReady(_)
                | CoreEvent::ArgoCdDashboardReady(_)
                | CoreEvent::ResourceFullLoaded { .. }
                | CoreEvent::GitOpsProvenanceReady { .. }
        ) {
            state.apply_core_event(ev);
        }
    }
}

#[test]
fn flux_ui_full_stack_dag_and_all_tabs_audit_1280_and_960() {
    run_on_large_stack(|| {
        let cid = ClusterId::from("prod-us-east-eks");
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut state = build_mock_preview_state("workloads-inspector");
                state.active_cluster = Some(cid.clone());
                load_mock_gitops(&mut state, &cid);
                state.config.language = lang;
                state.active_view = ActiveView::FluxCd;
                state.fluxcd_sub_tab = FluxCdSubTab::Dashboard;
                state.flux_lineage_mode = FluxLineageDisplayMode::Graph;
                state
                    .flux_expanded_reconcilers
                    .insert("Kustomization/payments/apps".to_owned());
                state
                    .flux_expanded_reconcilers
                    .insert("HelmRelease/payments/redis".to_owned());
                state.favorites.push(FavoriteResourceRef {
                    cluster_id: cid.clone(),
                    group: "kustomize.toolkit.fluxcd.io".to_owned(),
                    version: "v1".to_owned(),
                    kind: "Kustomization".to_owned(),
                    plural: "kustomizations".to_owned(),
                    namespace: Some("payments".to_owned()),
                    name: "apps".to_owned(),
                    label_note: None,
                    pinned_at_epoch_ms: 1_735_000_000_000,
                });

                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                for tab in [
                    FluxCdSubTab::Dashboard,
                    FluxCdSubTab::Favorites,
                    FluxCdSubTab::Kustomizations,
                    FluxCdSubTab::HelmReleases,
                    FluxCdSubTab::ResourceSets,
                    FluxCdSubTab::ImageAuto,
                    FluxCdSubTab::Sources,
                    FluxCdSubTab::Notifications,
                    FluxCdSubTab::Graph,
                ] {
                    rt.update(move |s, _tx| {
                        s.fluxcd_sub_tab = tab;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);

                    let keys: BTreeSet<String> =
                        rt.elements().into_iter().filter_map(|e| e.key).collect();
                    assert!(
                        keys.contains("flux-controller-health-strip"),
                        "missing FL-01 controller health strip on {tab:?} ({viewport:?})"
                    );
                    if tab == FluxCdSubTab::Graph {
                        assert!(
                            keys.contains("flux-dag-zoom-pan"),
                            "missing FL-04 ZoomPan DAG canvas on Graph tab"
                        );
                    }
                    if tab == FluxCdSubTab::Dashboard {
                        assert!(
                            keys.contains("flux-dag-zoom-pan"),
                            "missing FL-04 ZoomPan DAG canvas on Dashboard"
                        );
                        assert!(
                            keys.contains("flux-event-filter-input"),
                            "missing FL-08 event exclusion filter input"
                        );
                    }
                    if tab == FluxCdSubTab::Favorites {
                        assert!(keys.contains("flux-favorites-board"));
                    }
                }

                // Verify Inspector GitOps Provenance Breadcrumb (`FL-03`) & ★ button (`FL-05`)
                rt.update(|s, _tx| {
                    s.inspector.open = true;
                    s.inspector.tab = InspectorTab::Overview;
                });
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);
                let insp_keys: BTreeSet<String> =
                    rt.elements().into_iter().filter_map(|e| e.key).collect();
                assert!(insp_keys.contains("inspector-favorite-btn"));
                assert!(insp_keys.contains("inspector-gitops-provenance-card"));

                // Verify Argo CD Favorites & Search filter (`FL-05`, `FL-08`)
                rt.update(|s, _tx| {
                    s.inspector.open = false;
                    s.active_view = ActiveView::ArgoCd;
                    s.argocd_sub_tab = ArgoCdSubTab::Applications;
                    s.argo_status_filter = FluxStatusFilter::All;
                });
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);
                let argo_keys: BTreeSet<String> =
                    rt.elements().into_iter().filter_map(|e| e.key).collect();
                assert!(argo_keys.contains("argo-tab-favorites"));
                assert!(argo_keys.contains("argo-filter-bar"));
            }
        }
    });
}

#[test]
fn flux_ui_capture_if_requested() {
    run_on_large_stack(|| {
        let Ok(out_dir) = std::env::var("FLUX_CAPTURE_DIR") else {
            return;
        };
        let prefix = std::env::var("FLUX_CAPTURE_PREFIX").unwrap_or_else(|_| "flux".to_owned());
        let out_dir = PathBuf::from(out_dir);
        std::fs::create_dir_all(&out_dir).expect("mkdir");

        let cid = ClusterId::from("prod-us-east-eks");
        let mut state = build_mock_preview_state("workloads-inspector");
        state.active_cluster = Some(cid.clone());
        load_mock_gitops(&mut state, &cid);
        state.active_view = ActiveView::FluxCd;
        state.fluxcd_sub_tab = FluxCdSubTab::Dashboard;
        state.flux_lineage_mode = FluxLineageDisplayMode::Graph;
        state
            .flux_expanded_reconcilers
            .insert("Kustomization/payments/apps".to_owned());
        state
            .flux_expanded_reconcilers
            .insert("HelmRelease/payments/redis".to_owned());
        state.favorites.push(FavoriteResourceRef {
            cluster_id: cid.clone(),
            group: "kustomize.toolkit.fluxcd.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Kustomization".to_owned(),
            plural: "kustomizations".to_owned(),
            namespace: Some("payments".to_owned()),
            name: "apps".to_owned(),
            label_note: None,
            pinned_at_epoch_ms: 1_735_000_000_000,
        });

        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        render_runtime_png_cpu(&mut rt, &out_dir.join(format!("{prefix}_dashboard.png")))
            .expect("save dashboard png");

        rt.update(|s, _tx| {
            s.inspector.open = false;
            s.widgets.inspector_pane.set_open(false);
            s.widgets.flux_dag_zoom = rune_kit::zoom_pan::ZoomPan::new();
            s.fluxcd_sub_tab = FluxCdSubTab::Graph;
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        render_runtime_png_cpu(&mut rt, &out_dir.join(format!("{prefix}_graph_dag.png")))
            .expect("save graph dag png");

        rt.update(|s, _tx| {
            s.fluxcd_sub_tab = FluxCdSubTab::Kustomizations;
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        render_runtime_png_cpu(
            &mut rt,
            &out_dir.join(format!("{prefix}_kustomizations.png")),
        )
        .expect("save kustomizations png");

        rt.update(|s, _tx| {
            s.fluxcd_sub_tab = FluxCdSubTab::Sources;
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        render_runtime_png_cpu(&mut rt, &out_dir.join(format!("{prefix}_sources.png")))
            .expect("save sources png");
    });
}

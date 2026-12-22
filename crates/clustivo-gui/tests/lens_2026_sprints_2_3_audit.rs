//! Focused Lens 2026 Sprints 2–3 headless GUI & conditional sidebar audit (`AGENTS.md` parallel-safe shard):
//! - `ActiveView` scope/slug/i18n contract for all 36 views
//! - `detected_modules()` fallback excludes Argo Workflows from `argo_cd`
//! - Conditional sidebar sections appear on `prod-us-east-eks` and hide on minimal clusters
//! - All 5 new views (`AutoScaling`, `DeviceResources`, `ArgoCd`, `FluxCd`, `ExternalSecrets`) and sub-tabs
//!   render cleanly at `1280x800` & `960x620` (EN & VI, `ui_font_scale = 1.15`) using real `MockCoreBackend` reports

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use clustivo_core::{CoreBackend, MockCoreBackend};
use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{
    ActiveView, ArgoCdSubTab, ConfirmActionKind, DeviceResourcesSubTab, ExternalSecretsSubTab,
    FluxCdSubTab, GuiState, ViewScope,
};
use clustivo_gui::view_gui;
use clustivo_types::{
    ArgoRolloutAction, ClusterId, CoreCommand, CoreEvent, DetectedEcosystemModules, Language,
    ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
}

fn load_mock_lens_reports_into_state(state: &mut GuiState, cid: &ClusterId) {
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
            .expect("connect mock cluster");
        for cmd in [
            CoreCommand::InspectAutoScaling {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectDeviceResources {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectArgoCd {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectFluxCd {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectExternalSecrets {
                cluster_id: cid.clone(),
                namespace: None,
            },
        ] {
            backend
                .execute(cmd, tx.clone(), cancel.clone())
                .await
                .expect("execute inspect command");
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
                | CoreEvent::AutoScalingReportReady(_)
                | CoreEvent::DeviceResourcesReportReady(_)
                | CoreEvent::ArgoCdDashboardReady(_)
                | CoreEvent::FluxCdDashboardReady(_)
                | CoreEvent::ExternalSecretsDashboardReady(_)
        ) {
            state.apply_core_event(ev);
        }
    }
}

#[test]
fn active_view_contract_and_argo_workflow_exclusion() {
    assert_eq!(ActiveView::ALL.len(), 36);
    let mut slugs = BTreeSet::new();
    for view in ActiveView::ALL {
        assert!(slugs.insert(view.as_slug()), "duplicate slug for {view:?}");
        assert_eq!(ActiveView::from_slug(view.as_slug()), Some(view));
        for lang in [Language::En, Language::Vi] {
            let lbl = view.localized_label(lang);
            assert!(
                !lbl.trim().is_empty(),
                "empty label for {view:?} ({lang:?})"
            );
        }
    }
    for v in [
        ActiveView::AutoScaling,
        ActiveView::DeviceResources,
        ActiveView::ArgoCd,
        ActiveView::FluxCd,
        ActiveView::ExternalSecrets,
    ] {
        assert_eq!(v.scope(), ViewScope::Cluster);
    }

    // ConfirmActionKind mappings preserve SafetyGuard high-risk classification.
    let key = ObjectKey {
        cluster_id: ClusterId::from("prod-us-east-eks"),
        kind: ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Rollout".to_owned(),
            plural: "rollouts".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: Some("prod".to_owned()),
        name: "checkout".to_owned(),
        uid: ResourceUid::from("uid-ro"),
    };
    let promote_full = ConfirmActionKind::ArgoRolloutMutate {
        key: key.clone(),
        action: ArgoRolloutAction::PromoteFull,
    }
    .to_core_command(Some("checkout".to_owned()));
    assert!(promote_full.is_cluster_mutation());
    let force_eso = ConfirmActionKind::ExternalSecretForceRefresh { key }.to_core_command(None);
    assert!(force_eso.is_cluster_mutation());

    // Fallback detection MUST NOT trigger `argo_cd` on Argo Workflows CRDs.
    let mut state = build_mock_preview_state("workloads-inspector");
    let cid = state.active_cluster.clone().expect("active cluster");
    let cs = state.clusters.entry(cid).or_default();
    cs.ecosystem_modules = None;
    cs.discovered_kinds = vec![
        ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Workflow".to_owned(),
            plural: "workflows".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "CronWorkflow".to_owned(),
            plural: "cronworkflows".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
    ];
    cs.resources_by_kind.clear();
    let mods = state.detected_modules();
    assert!(!mods.argo_cd);
    assert!(!mods.argo_rollouts);
    assert!(!mods.show_argo_cd_section());
}

#[test]
fn conditional_sidebar_visibility_toggles_by_cluster_modules() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        state.inspector.open = false;
        let cid = state.active_cluster.clone().expect("active cluster");
        load_mock_lens_reports_into_state(&mut state, &cid);

        // Full prod mock cluster shows Auto Scaling + all 4 conditional sections.
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        let keys: BTreeSet<String> = rt.elements().into_iter().filter_map(|e| e.key).collect();
        assert!(keys.contains("nav-view-AutoScaling"));
        assert!(keys.contains("sidebar-section-device-resources"));
        assert!(keys.contains("sidebar-section-argocd"));
        assert!(keys.contains("sidebar-section-fluxcd"));
        assert!(keys.contains("sidebar-section-external-secrets"));

        // Minimal cluster with zero ecosystem modules hides all 4 conditional sections.
        rt.update(|s, _tx| {
            let cs = s.clusters.entry(cid.clone()).or_default();
            cs.ecosystem_modules = Some(DetectedEcosystemModules::default());
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        let keys_empty: BTreeSet<String> =
            rt.elements().into_iter().filter_map(|e| e.key).collect();
        assert!(keys_empty.contains("nav-view-AutoScaling"));
        assert!(!keys_empty.contains("sidebar-section-device-resources"));
        assert!(!keys_empty.contains("sidebar-section-argocd"));
        assert!(!keys_empty.contains("sidebar-section-fluxcd"));
        assert!(!keys_empty.contains("sidebar-section-external-secrets"));
    });
}

#[test]
fn sprint2_autoscaling_and_device_resources_render_narrow_and_scaled() {
    run_on_large_stack(|| {
        let cid = ClusterId::from("prod-us-east-eks");
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut state = build_mock_preview_state("workloads-inspector");
                state.inspector.open = false;
                state.active_cluster = Some(cid.clone());
                load_mock_lens_reports_into_state(&mut state, &cid);
                state.config.language = lang;
                state.active_view = ActiveView::AutoScaling;
                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.15));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);
                assert!(!rt.elements().is_empty());

                rt.update(|s, _tx| {
                    s.active_view = ActiveView::DeviceResources;
                });
                for tab in [
                    DeviceResourcesSubTab::Overview,
                    DeviceResourcesSubTab::Claims,
                    DeviceResourcesSubTab::Templates,
                    DeviceResourcesSubTab::Classes,
                    DeviceResourcesSubTab::Slices,
                ] {
                    rt.update(move |s, _tx| {
                        s.device_resources_sub_tab = tab;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);
                    assert!(!rt.elements().is_empty());
                }
            }
        }
    });
}

#[test]
fn sprint3_argocd_fluxcd_and_eso_render_narrow_and_scaled() {
    run_on_large_stack(|| {
        let cid = ClusterId::from("prod-us-east-eks");
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut state = build_mock_preview_state("workloads-inspector");
                state.inspector.open = false;
                state.active_cluster = Some(cid.clone());
                load_mock_lens_reports_into_state(&mut state, &cid);
                state.config.language = lang;
                state.active_view = ActiveView::ArgoCd;
                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.15));
                for tab in [
                    ArgoCdSubTab::Dashboard,
                    ArgoCdSubTab::Applications,
                    ArgoCdSubTab::AppSets,
                    ArgoCdSubTab::Projects,
                    ArgoCdSubTab::Rollouts,
                    ArgoCdSubTab::Settings,
                ] {
                    rt.update(move |s, _tx| {
                        s.argocd_sub_tab = tab;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);
                    assert!(!rt.elements().is_empty());
                }

                rt.update(|s, _tx| {
                    s.active_view = ActiveView::FluxCd;
                });
                for tab in [
                    FluxCdSubTab::Dashboard,
                    FluxCdSubTab::HelmReleases,
                    FluxCdSubTab::Kustomizations,
                    FluxCdSubTab::Notifications,
                    FluxCdSubTab::Sources,
                ] {
                    rt.update(move |s, _tx| {
                        s.fluxcd_sub_tab = tab;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);
                    assert!(!rt.elements().is_empty());
                }

                rt.update(|s, _tx| {
                    s.active_view = ActiveView::ExternalSecrets;
                });
                for tab in [
                    ExternalSecretsSubTab::Dashboard,
                    ExternalSecretsSubTab::ExternalSecrets,
                    ExternalSecretsSubTab::SecretStores,
                    ExternalSecretsSubTab::ClusterExternalSecrets,
                    ExternalSecretsSubTab::PushSecrets,
                    ExternalSecretsSubTab::Generators,
                ] {
                    rt.update(move |s, _tx| {
                        s.external_secrets_sub_tab = tab;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);
                    assert!(!rt.elements().is_empty());
                }
            }
        }
    });
}

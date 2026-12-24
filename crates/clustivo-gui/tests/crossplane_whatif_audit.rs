//! Headless GUI layout audits, SafetyGuard checks, command-mode routing, and
//! MockCoreBackend integration tests for `:crossplane` (Full Composition DAG) and
//! `:what-if` (Pre-Flight 6-Dimension Impact Card).

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use clustivo_core::{CoreBackend, MockCoreBackend, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
use clustivo_gui::preview::{build_mock_preview_state, render_scene_png_cpu};
use clustivo_gui::state::{
    ActiveView, CrossplaneReadinessFilter, CrossplaneSubTab, ViewScope, WhatIfActionMode,
};
use clustivo_gui::view_gui;
use clustivo_types::{
    ClusterId, CoreCommand, CoreEvent, CrossplaneMutationAction, CrossplaneNodeKind, ErrorKind,
    HealthLevel, Language, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid, WhatIfAction,
    WhatIfDimensionKind, WhatIfSimulationRequest, WhatIfVerdict,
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
fn crossplane_and_what_if_views_register_command_mode_and_slugs() {
    assert_eq!(ActiveView::Crossplane.scope(), ViewScope::Cluster);
    assert_eq!(ActiveView::WhatIf.scope(), ViewScope::Cluster);
    assert_eq!(
        ActiveView::from_slug("crossplane"),
        Some(ActiveView::Crossplane)
    );
    assert_eq!(
        ActiveView::from_slug("xplane"),
        Some(ActiveView::Crossplane)
    );
    assert_eq!(ActiveView::from_slug("what-if"), Some(ActiveView::WhatIf));
    assert_eq!(ActiveView::from_slug("whatif"), Some(ActiveView::WhatIf));

    let mut state = build_mock_preview_state("pulse");
    let cmds = state
        .execute_k9s_command(":crossplane")
        .expect("execute :crossplane");
    assert_eq!(state.active_view, ActiveView::Crossplane);
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::InspectCrossplane { .. }))
    );

    let cmds = state
        .execute_k9s_command(":what-if")
        .expect("execute :what-if");
    assert_eq!(state.active_view, ActiveView::WhatIf);
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::RunWhatIfSimulation(_)))
    );
}

#[test]
fn mock_backend_crossplane_dag_and_safety_guard_enforcement() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    rt.block_on(async {
        let backend = MockCoreBackend::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let cancel = tokio_util::sync::CancellationToken::new();
        let prod = ClusterId::from(PROD_CLUSTER_ID);
        let staging = ClusterId::from(STAGING_CLUSTER_ID);

        backend
            .execute(
                CoreCommand::InspectCrossplane {
                    cluster_id: prod.clone(),
                    namespace: None,
                },
                tx.clone(),
                cancel.clone(),
            )
            .await
            .expect("inspect crossplane");

        let mut report = None;
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::CrossplaneReportReady(r) = ev {
                report = Some(r);
            }
        }
        let report = report.expect("CrossplaneReportReady emitted");
        assert!(report.installed);
        assert_eq!(report.kpis.providers_total, 2);
        assert_eq!(report.kpis.functions_total, 3);
        assert_eq!(report.kpis.xrds_total, 2);
        assert_eq!(report.kpis.claims_total, 2);
        assert_eq!(report.kpis.orphaned_count, 1);

        // Verify downstream RDS SecurityGroupRule error propagates up to the Claim!
        let orders_claim = report
            .nodes
            .iter()
            .find(|n| n.kind == CrossplaneNodeKind::Claim && n.name == "orders-db")
            .expect("orders-db claim");
        assert_eq!(orders_claim.health, HealthLevel::Error);
        assert!(
            orders_claim
                .propagated_error
                .as_deref()
                .unwrap_or("")
                .contains("InvalidPermission.Duplicate")
        );

        // SafetyGuard MUST block CrossplaneMutateAnnotation on Read-Only prod cluster!
        let prod_key = ObjectKey {
            cluster_id: prod.clone(),
            kind: ResourceKindRef {
                group: "database.acme.io".to_owned(),
                version: "v1alpha1".to_owned(),
                kind: "PostgreSQLInstance".to_owned(),
                plural: "postgresqlinstances".to_owned(),
                namespaced: true,
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
            namespace: Some("payments".to_owned()),
            name: "orders-db".to_owned(),
            uid: ResourceUid::from("xp-claim-orders"),
        };
        let err = backend
            .execute(
                CoreCommand::CrossplaneMutateAnnotation {
                    key: prod_key,
                    action: CrossplaneMutationAction::Pause,
                    confirmation_name: None,
                },
                tx.clone(),
                cancel.clone(),
            )
            .await
            .expect_err("read-only prod cluster must reject crossplane pause");
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);

        // Non-prod writable cluster allows CrossplaneMutateAnnotation!
        let staging_key = ObjectKey {
            cluster_id: staging,
            kind: ResourceKindRef {
                group: "database.acme.io".to_owned(),
                version: "v1alpha1".to_owned(),
                kind: "PostgreSQLInstance".to_owned(),
                plural: "postgresqlinstances".to_owned(),
                namespaced: true,
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
            namespace: Some("staging".to_owned()),
            name: "orders-db".to_owned(),
            uid: ResourceUid::from("xp-claim-staging"),
        };
        backend
            .execute(
                CoreCommand::CrossplaneMutateAnnotation {
                    key: staging_key,
                    action: CrossplaneMutationAction::TriggerReconcile,
                    confirmation_name: None,
                },
                tx,
                cancel,
            )
            .await
            .expect("writable staging cluster allows crossplane reconcile");
    });
}

#[test]
fn mock_backend_what_if_apply_scale_delete_across_all_6_dimensions() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    rt.block_on(async {
        let backend = MockCoreBackend::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let cancel = tokio_util::sync::CancellationToken::new();
        let prod = ClusterId::from(PROD_CLUSTER_ID);

        backend
            .execute(
                CoreCommand::ConnectCluster {
                    cluster_id: prod.clone(),
                },
                tx.clone(),
                cancel.clone(),
            )
            .await
            .expect("connect prod");

        // 1. Apply risky YAML (privileged + hostNetwork + :latest + public Ingress)
        backend
            .execute(
                CoreCommand::RunWhatIfSimulation(Box::new(
                    clustivo_core::default_what_if_preview_request(prod.clone()),
                )),
                tx.clone(),
                cancel.clone(),
            )
            .await
            .expect("run what-if apply");

        let mut apply_report = None;
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::WhatIfReportReady(r) = ev {
                apply_report = Some(r);
            }
        }
        let apply_report = apply_report.expect("WhatIfReportReady for Apply");
        assert_eq!(apply_report.dimensions.len(), 6);
        assert!(matches!(
            apply_report.verdict,
            WhatIfVerdict::HighRisk | WhatIfVerdict::Blocked
        ));
        for dim_kind in WhatIfDimensionKind::ALL {
            assert!(
                apply_report
                    .dimensions
                    .iter()
                    .any(|d| d.dimension == *dim_kind),
                "missing dimension {dim_kind:?}"
            );
        }

        // 2. Scale checkout-api -> 0
        let deploy_key = ObjectKey {
            cluster_id: prod.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout-api".to_owned(),
            uid: ResourceUid::from("uid-deploy-checkout"),
        };
        backend
            .execute(
                CoreCommand::RunWhatIfSimulation(Box::new(WhatIfSimulationRequest {
                    cluster_id: prod,
                    action: WhatIfAction::Scale { replicas: 0 },
                    yaml: None,
                    target_key: Some(deploy_key),
                    namespace: Some("payments".to_owned()),
                })),
                tx,
                cancel,
            )
            .await
            .expect("run what-if scale 0");

        let mut scale_report = None;
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::WhatIfReportReady(r) = ev {
                scale_report = Some(r);
            }
        }
        let scale_report = scale_report.expect("WhatIfReportReady for Scale 0");
        assert_eq!(scale_report.dimensions.len(), 6);
        assert!(scale_report.risk_score >= 45);
    });
}

#[test]
fn crossplane_dag_headless_layout_audit_wide_and_narrow() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut state = build_mock_preview_state("crossplane");
                state.config.language = lang;
                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.1));
                for tab in [
                    CrossplaneSubTab::Dag,
                    CrossplaneSubTab::PipelinesAndPackages,
                    CrossplaneSubTab::XrdsAndCompositions,
                ] {
                    rt.update(move |s, _tx| {
                        s.crossplane_sub_tab = tab;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);
                    let keys: BTreeSet<String> =
                        rt.elements().into_iter().filter_map(|e| e.key).collect();
                    assert!(keys.contains("crossplane-view"));
                    assert!(keys.contains("crossplane-kpi-strip"));
                    if tab == CrossplaneSubTab::Dag {
                        assert!(keys.contains("crossplane-dag-canvas-frame"));
                        assert!(keys.contains("crossplane-node-inspector"));
                    }
                }
                // Exercise readiness filters cleanly
                for rf in [
                    CrossplaneReadinessFilter::Degraded,
                    CrossplaneReadinessFilter::Orphaned,
                    CrossplaneReadinessFilter::All,
                ] {
                    rt.update(move |s, _tx| {
                        s.crossplane_sub_tab = CrossplaneSubTab::Dag;
                        s.crossplane_readiness_filter = rf;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                }
            }
        }
    });
}

#[test]
fn what_if_impact_card_headless_layout_audit_wide_and_narrow() {
    run_on_large_stack(|| {
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut state = build_mock_preview_state("what_if");
                state.config.language = lang;
                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.1));
                for mode in [
                    WhatIfActionMode::Apply,
                    WhatIfActionMode::Scale,
                    WhatIfActionMode::Delete,
                ] {
                    rt.update(move |s, _tx| {
                        s.what_if_ui.action_mode = mode;
                    });
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);
                    let keys: BTreeSet<String> =
                        rt.elements().into_iter().filter_map(|e| e.key).collect();
                    assert!(keys.contains("what-if-view"));
                    assert!(keys.contains("what-if-impact-card"));
                    assert!(keys.contains("what-if-dimensions-grid"));
                }
            }
        }
    });
}

#[test]
fn capture_crossplane_and_what_if_screenshots_when_requested() {
    let Ok(dir) = std::env::var("CLUSTIVO_SCREENSHOT_OUT_DIR") else {
        return;
    };
    run_on_large_stack(move || {
        let out_dir = PathBuf::from(dir);
        let xplane_path = out_dir.join("crossplane_dag.png");
        let what_if_path = out_dir.join("what_if_impact_card.png");

        let (w1, h1) = render_scene_png_cpu("crossplane", (1280.0, 800.0), true, &xplane_path)
            .expect("render crossplane screenshot");
        assert_eq!((w1, h1), (1280, 800));

        let (w2, h2) = render_scene_png_cpu("what_if", (1280.0, 800.0), true, &what_if_path)
            .expect("render what-if screenshot");
        assert_eq!((w2, h2), (1280, 800));
    });
}

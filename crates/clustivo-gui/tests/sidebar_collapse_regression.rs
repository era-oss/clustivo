//! Regression tests verifying sidebar expand/collapse always collapses on the first click,
//! even when the section contains the active view/resource kind, is a default-collapsed add-on
//! or domain auto-expanded by navigation, or is a `More (N)` secondary-kind sub-fold.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use clustivo_core::{CoreBackend, MockCoreBackend};
use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{ActiveView, GuiState, SidebarSectionId};
use clustivo_gui::view_gui;
use clustivo_types::{ClusterId, CoreCommand, CoreEvent, Language, ResourceKindRef};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn regression thread");
    handle.join().expect("regression thread panicked");
}

fn load_mock_modules(state: &mut GuiState, cid: &ClusterId) {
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
                .expect("execute inspect");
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
                | CoreEvent::DeviceResourcesReportReady(_)
                | CoreEvent::ArgoCdDashboardReady(_)
                | CoreEvent::FluxCdDashboardReady(_)
                | CoreEvent::ExternalSecretsDashboardReady(_)
        ) {
            state.apply_core_event(ev);
        }
    }
}

fn settle_keys(rt: &mut Runtime<GuiState>) -> BTreeSet<String> {
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    rt.elements().into_iter().filter_map(|e| e.key).collect()
}

fn find_section_header(
    rt: &Runtime<GuiState>,
    section_key: &str,
) -> Option<(Option<bool>, [f32; 4])> {
    let elems = rt.elements();
    let sec_path = elems
        .iter()
        .find(|e| e.key.as_deref() == Some(section_key))
        .map(|e| e.path.clone())?;
    let prefix = format!("{sec_path}/");
    elems
        .into_iter()
        .find(|e| e.path.starts_with(&prefix) && e.key.as_deref() == Some("section-header"))
        .map(|e| (e.expanded, e.rect))
}

fn section_header_has_expanded(rt: &Runtime<GuiState>, section_key: &str) -> Option<bool> {
    find_section_header(rt, section_key).and_then(|(expanded, _)| expanded)
}

fn click_section_header(rt: &mut Runtime<GuiState>, section_key: &str) {
    let (_, header_rect) = find_section_header(rt, section_key)
        .unwrap_or_else(|| panic!("section-header inside `{section_key}` not found"));
    let cx = header_rect[0] + header_rect[2] * 0.5;
    let cy = header_rect[1] + header_rect[3] * 0.5;
    rt.pointer_move(cx, cy);
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
}

#[test]
fn active_core_category_and_more_kinds_collapse_and_reexpand() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        state.inspector.open = false;
        state.config.language = Language::En;
        // Active resource is a primary workload (`Deployment`) inside `WORKLOADS`.
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-kind--pods"));
        assert_eq!(
            section_header_has_expanded(&rt, "sidebar-section-workloads"),
            Some(true)
        );

        // First click MUST collapse even though `active_kind` (`Deployment`) is inside WORKLOADS.
        click_section_header(&mut rt, "sidebar-section-workloads");
        let keys = settle_keys(&mut rt);
        assert_eq!(
            rt.state
                .sidebar_domain_overrides
                .get(SidebarSectionId::K8sWorkloads.slug())
                .copied(),
            Some(false)
        );
        assert!(!keys.contains("nav-kind--pods"));
        assert_eq!(
            section_header_has_expanded(&rt, "sidebar-section-workloads"),
            Some(false)
        );

        // Second click MUST re-expand cleanly.
        click_section_header(&mut rt, "sidebar-section-workloads");
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-kind--pods"));
        assert_eq!(
            section_header_has_expanded(&rt, "sidebar-section-workloads"),
            Some(true)
        );

        // Now switch to a secondary kind (`CronJob`) so `More (N)` auto-expands, then collapse it.
        rt.update(|s, _tx| {
            s.active_view = ActiveView::Workloads;
            s.active_kind = ResourceKindRef {
                group: "batch".to_owned(),
                version: "v1".to_owned(),
                kind: "CronJob".to_owned(),
                plural: "cronjobs".to_owned(),
                namespaced: true,
                short_names: Vec::new(),
                category: clustivo_types::ResourceCategory::Workloads,
            };
        });
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-kind-batch-cronjobs"));

        rt.click("sidebar-more-kinds-k8s_workloads");
        let keys = settle_keys(&mut rt);
        assert!(!keys.contains("nav-kind-batch-cronjobs"));
        assert_eq!(
            rt.state
                .sidebar_domain_overrides
                .get("more:k8s_workloads")
                .copied(),
            Some(false)
        );

        // Clicking `More (N)` again re-expands secondary kinds.
        rt.click("sidebar-more-kinds-k8s_workloads");
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-kind-batch-cronjobs"));
    });
}

#[test]
fn active_default_collapsed_addon_and_outer_addons_collapse_on_first_click() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        state.inspector.open = false;
        state.config.language = Language::En;
        let cid = state.active_cluster.clone().expect("active cluster");
        load_mock_modules(&mut state, &cid);

        // Collapse Workloads & Cluster so ADD-ONS & ECOSYSTEM is well inside the viewport.
        state
            .sidebar_domain_overrides
            .insert(SidebarSectionId::K8sWorkloads.slug().to_owned(), false);
        state
            .sidebar_domain_overrides
            .insert(SidebarSectionId::K8sNetworking.slug().to_owned(), false);
        state
            .sidebar_domain_overrides
            .insert(SidebarSectionId::K8sCluster.slug().to_owned(), false);

        // Navigate directly into Argo CD with NO explicit override for `eco_argocd`.
        // It defaults to collapsed, so `active_in_group` auto-expands it.
        state.active_view = ActiveView::ArgoCd;
        assert!(
            !state
                .sidebar_domain_overrides
                .contains_key(SidebarSectionId::EcoArgoCd.slug())
        );

        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("sidebar-section-addons"));
        assert!(keys.contains("sidebar-section-argocd"));
        assert!(keys.contains("nav-eco-argocd-dashboard"));

        // FIRST click on Argo CD header MUST collapse it (not invert to `Some(true)`!).
        rt.click("sidebar-section-argocd-header");
        let keys = settle_keys(&mut rt);
        assert_eq!(
            rt.state
                .sidebar_domain_overrides
                .get(SidebarSectionId::EcoArgoCd.slug())
                .copied(),
            Some(false)
        );
        assert!(!keys.contains("nav-eco-argocd-dashboard"));

        // Second click re-expands Argo CD cleanly.
        rt.click("sidebar-section-argocd-header");
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-eco-argocd-dashboard"));

        // FIRST click on outer ADD-ONS & ECOSYSTEM header MUST collapse the entire section
        // even though `active_view` is still `ArgoCd`!
        click_section_header(&mut rt, "sidebar-section-addons");
        let keys = settle_keys(&mut rt);
        assert_eq!(
            rt.state
                .sidebar_domain_overrides
                .get(SidebarSectionId::EcosystemAddons.slug())
                .copied(),
            Some(false)
        );
        assert!(!keys.contains("sidebar-section-argocd"));

        // Second click re-expands outer ADD-ONS & ECOSYSTEM.
        click_section_header(&mut rt, "sidebar-section-addons");
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("sidebar-section-argocd"));

        // While a search filter is active, matching sections stay expanded; clearing filter
        // restores the user's explicit collapsed state.
        rt.update(|s, _tx| {
            s.sidebar_domain_overrides
                .insert(SidebarSectionId::EcoArgoCd.slug().to_owned(), false);
            s.sidebar_filter_query = "argo".to_owned();
        });
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-eco-argocd-dashboard"));

        rt.update(|s, _tx| {
            s.sidebar_filter_query.clear();
        });
        let keys = settle_keys(&mut rt);
        assert!(!keys.contains("nav-eco-argocd-dashboard"));
    });
}

#[test]
fn active_default_collapsed_domain_collapses_on_first_click() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        state.inspector.open = false;
        state.config.language = Language::En;
        // Collapse upper sections so OBSERVE & MAPS is visible within viewport bounds.
        for sec in [
            SidebarSectionId::K8sWorkloads,
            SidebarSectionId::K8sNetworking,
            SidebarSectionId::K8sCluster,
            SidebarSectionId::EcosystemAddons,
        ] {
            state
                .sidebar_domain_overrides
                .insert(sec.slug().to_owned(), false);
        }
        state.active_view = ActiveView::Topology;

        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-view-Topology"));

        // FIRST click on OBSERVE & MAPS header collapses it even while Topology is active.
        click_section_header(&mut rt, "sidebar-section-observe");
        let keys = settle_keys(&mut rt);
        assert_eq!(
            rt.state
                .sidebar_domain_overrides
                .get(SidebarSectionId::DomainObserve.slug())
                .copied(),
            Some(false)
        );
        assert!(!keys.contains("nav-view-Topology"));

        // Second click re-expands it cleanly.
        click_section_header(&mut rt, "sidebar-section-observe");
        let keys = settle_keys(&mut rt);
        assert!(keys.contains("nav-view-Topology"));
    });
}

#[test]
fn nav_registry_drives_sidebar_and_icon_rail_parity_across_personas_and_addons() {
    run_on_large_stack(|| {
        // Operator persona with all mock ecosystem add-ons loaded in collapsed Icon Rail.
        let mut op_state = build_mock_preview_state("workloads");
        let cid = op_state.active_cluster.clone().expect("active cluster");
        load_mock_modules(&mut op_state, &cid);
        op_state.config.persona = clustivo_types::SidebarPersona::Operator;
        op_state.sidebar_icon_rail = true;
        let mut rt_op = Runtime::new(op_state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        let op_keys = settle_keys(&mut rt_op);
        assert!(op_keys.contains("clustivo-icon-rail"));
        assert!(op_keys.contains("icon-rail-addons-flyout-btn"));
        assert!(op_keys.contains("icon-rail-domain-security"));

        // Developer persona hides Security domain in Icon Rail to match full Sidebar.
        let mut dev_state = build_mock_preview_state("workloads");
        let cid = dev_state.active_cluster.clone().expect("active cluster");
        load_mock_modules(&mut dev_state, &cid);
        dev_state.config.persona = clustivo_types::SidebarPersona::Developer;
        dev_state.sidebar_icon_rail = true;
        let mut rt_dev = Runtime::new(dev_state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        let dev_keys = settle_keys(&mut rt_dev);
        assert!(dev_keys.contains("icon-rail-addons-flyout-btn"));
        assert!(!dev_keys.contains("icon-rail-domain-security"));

        // Global scope renders Global Fleet & Tool rail items from NavRegistry.
        let mut global_state = build_mock_preview_state("workloads");
        global_state.active_view = ActiveView::Catalog;
        global_state.sidebar_icon_rail = true;
        let mut rt_global =
            Runtime::new(global_state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        let global_keys = settle_keys(&mut rt_global);
        assert!(global_keys.contains("icon-rail-global-Catalog"));
        assert!(global_keys.contains("icon-rail-global-Settings"));
    });
}

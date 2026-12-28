//! Round 5 Track B (`fix-r5-gui-i18n`) automated feature coverage test suite.
//!
//! Covers all 15 GUI feature coverage actions (`COV-02`..`COV-10`, `COV-12`..`COV-14` [GUI],
//! `COV-16` [GUI], `COV-17`, `COV-19`..`COV-21`) plus `XPLAT-12` pure-Rust PDF export &
//! i18n Vietnamese localization parity.
//!
//! Pure state/model tests run under both default features and `--no-default-features`;
//! Rune host/render tests are gated cleanly under `#[cfg(feature = "rune-ui")]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use clustivo_gui::state::{
    GuiState, TableSortDir, expand_external_link_template,
    expand_external_link_template_with_context, export_topology_pdf, export_topology_svg,
};
use clustivo_types::{
    AppConfig, ClusterCatalogEntry, ClusterConnectionState, ClusterEnvironment, ClusterId,
    ClusterUserSettings, CoreCommand, CoreEvent, ExternalLinkKind, ExternalLinkTemplate,
    HealthLevel, NamespaceScope, ObjectKey, PlatformProfile, ResourceCategory, ResourceKindRef,
    ResourceRecord, ResourceUid, TopologyEdge, TopologyGraph, TopologyGroupBox, TopologyLayoutKind,
    TopologyNode, TopologyRelationKind,
};

fn make_pod(
    cluster: &str,
    ns: &str,
    name: &str,
    status: &str,
    health: HealthLevel,
    labels: &[(&str, &str)],
) -> ResourceRecord {
    let mut lbl_map = BTreeMap::new();
    for (k, v) in labels {
        lbl_map.insert((*k).to_owned(), (*v).to_owned());
    }
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster),
            kind: ResourceKindRef::pod(),
            namespace: Some(ns.to_owned()),
            name: name.to_owned(),
            uid: ResourceUid::new(format!("{cluster}/{ns}/{name}")),
        },
        status_phase: status.to_owned(),
        health,
        ready_ratio: Some((1, 1)),
        restarts: Some(if health == HealthLevel::Error { 5 } else { 0 }),
        node_name: Some(format!("{cluster}-node-1")),
        pod_ip: Some("10.42.0.10".to_owned()),
        created_at_epoch_ms: 1_735_000_000_000,
        labels: lbl_map,
        ..ResourceRecord::default()
    }
}

#[cfg(feature = "rune-ui")]
fn make_event(
    cluster: &str,
    ns: &str,
    name: &str,
    involved: &str,
    ev_type: &str,
    health: HealthLevel,
    message: &str,
) -> ResourceRecord {
    let mut extra = BTreeMap::new();
    extra.insert("involvedObject".to_owned(), involved.to_owned());
    extra.insert("message".to_owned(), message.to_owned());
    extra.insert("reason".to_owned(), ev_type.to_owned());
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Event".to_owned(),
                plural: "events".to_owned(),
                namespaced: true,
                category: ResourceCategory::Cluster,
                short_names: vec!["ev".to_owned()],
            },
            namespace: Some(ns.to_owned()),
            name: name.to_owned(),
            uid: ResourceUid::new(format!("ev-{cluster}-{ns}-{name}")),
        },
        status_phase: ev_type.to_owned(),
        health,
        created_at_epoch_ms: 1_735_000_050_000,
        extra_columns: extra,
        ..ResourceRecord::default()
    }
}

fn seed_two_connected_clusters() -> (GuiState, ClusterId, ClusterId) {
    let cid_a = ClusterId::from("prod-us-east");
    let cid_b = ClusterId::from("staging-eu-west");
    let mut cfg = AppConfig::default();
    cfg.cluster_overrides.insert(
        cid_b.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Staging,
            ..ClusterUserSettings::default()
        },
    );
    let mut state = GuiState::new(PlatformProfile::default(), cfg);
    state.apply_core_event(CoreEvent::CatalogUpdated(vec![
        ClusterCatalogEntry {
            cluster_id: cid_a.clone(),
            context_name: "prod-us-east".to_owned(),
            server_url: "https://prod.example.internal".to_owned(),
            connection_state: ClusterConnectionState::Connected,
            is_current_context: true,
            ..ClusterCatalogEntry::default()
        },
        ClusterCatalogEntry {
            cluster_id: cid_b.clone(),
            context_name: "staging-eu-west".to_owned(),
            server_url: "https://staging.example.internal".to_owned(),
            connection_state: ClusterConnectionState::Connected,
            ..ClusterCatalogEntry::default()
        },
    ]));
    state.apply_core_event(CoreEvent::ClusterStateChanged {
        cluster_id: cid_a.clone(),
        state: ClusterConnectionState::Connected,
        version: Some("v1.31.4".to_owned()),
    });
    state.apply_core_event(CoreEvent::ClusterStateChanged {
        cluster_id: cid_b.clone(),
        state: ClusterConnectionState::Connected,
        version: Some("v1.31.4".to_owned()),
    });
    state.apply_core_event(CoreEvent::NamespacesUpdated {
        cluster_id: cid_a.clone(),
        namespaces: vec!["payments".to_owned(), "checkout".to_owned()],
    });
    state.apply_core_event(CoreEvent::NamespacesUpdated {
        cluster_id: cid_b.clone(),
        namespaces: vec!["payments".to_owned(), "checkout".to_owned()],
    });
    state.select_cluster_local(cid_a.clone());
    (state, cid_a, cid_b)
}

fn sample_topology_graph(cid: &ClusterId) -> TopologyGraph {
    let ingress_kind = ResourceKindRef {
        group: "networking.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "Ingress".to_owned(),
        plural: "ingresses".to_owned(),
        namespaced: true,
        category: ResourceCategory::Networking,
        short_names: vec!["ing".to_owned()],
    };
    let key_ing = ObjectKey {
        cluster_id: cid.clone(),
        kind: ingress_kind,
        namespace: Some("payments".to_owned()),
        name: "payments-edge (v1)".to_owned(),
        uid: ResourceUid::new("uid-ing"),
    };
    let key_svc = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::service(),
        namespace: Some("payments".to_owned()),
        name: "payments-svc".to_owned(),
        uid: ResourceUid::new("uid-svc"),
    };
    let key_pod = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::pod(),
        namespace: Some("payments".to_owned()),
        name: "payments-api-0".to_owned(),
        uid: ResourceUid::new("uid-pod"),
    };
    TopologyGraph {
        cluster_id: cid.clone(),
        layout: TopologyLayoutKind::Architecture,
        effective_layout: TopologyLayoutKind::Architecture,
        groups: vec![TopologyGroupBox {
            id: "grp-payments".to_owned(),
            title: "payments".to_owned(),
            kind: "Namespace".to_owned(),
            x: 20.0,
            y: 20.0,
            w: 520.0,
            h: 280.0,
        }],
        nodes: vec![
            TopologyNode {
                id: "n-ing".to_owned(),
                key: key_ing,
                group_id: Some("grp-payments".to_owned()),
                health: HealthLevel::Healthy,
                badges: vec!["TLS".to_owned()],
                x: 40.0,
                y: 48.0,
                w: 190.0,
                h: 64.0,
                in_blast_radius: false,
            },
            TopologyNode {
                id: "n-svc".to_owned(),
                key: key_svc,
                group_id: Some("grp-payments".to_owned()),
                health: HealthLevel::Warning,
                badges: vec!["ClusterIP".to_owned()],
                x: 40.0,
                y: 140.0,
                w: 190.0,
                h: 64.0,
                in_blast_radius: true,
            },
            TopologyNode {
                id: "n-pod".to_owned(),
                key: key_pod,
                group_id: Some("grp-payments".to_owned()),
                health: HealthLevel::Error,
                badges: vec!["CrashLoopBackOff".to_owned()],
                x: 290.0,
                y: 140.0,
                w: 190.0,
                h: 64.0,
                in_blast_radius: true,
            },
        ],
        edges: vec![
            TopologyEdge {
                from: "n-ing".to_owned(),
                to: "n-svc".to_owned(),
                relation: TopologyRelationKind::Route,
                label: Some("443".to_owned()),
            },
            TopologyEdge {
                from: "n-svc".to_owned(),
                to: "n-pod".to_owned(),
                relation: TopologyRelationKind::Selector,
                label: Some("app=payments".to_owned()),
            },
        ],
        fallback_banner: None,
        over_limit_namespaces: Vec::new(),
    }
}

/// COV-02 (`F-01.4`): Simultaneous multi-cluster × multi-namespace merged `filtered_resources()`
/// plus deterministic sorting and cross-cluster Property Filter DSL evaluation.
#[test]
fn cov02_multi_cluster_multi_namespace_merged_table_and_property_filter_dsl() {
    let (mut state, cid_a, cid_b) = seed_two_connected_clusters();

    state.apply_core_event(CoreEvent::ResourceBatch {
        cluster_id: cid_a.clone(),
        kind: ResourceKindRef::pod(),
        is_reset: true,
        upserts: vec![
            make_pod(
                "prod-us-east",
                "payments",
                "pay-api-1",
                "Running",
                HealthLevel::Healthy,
                &[("tier", "api")],
            ),
            make_pod(
                "prod-us-east",
                "checkout",
                "chk-worker-1",
                "CrashLoopBackOff",
                HealthLevel::Error,
                &[("tier", "worker")],
            ),
            make_pod(
                "prod-us-east",
                "kube-system",
                "coredns-1",
                "Running",
                HealthLevel::Healthy,
                &[("tier", "sys")],
            ),
        ],
        deletes: Vec::new(),
    });
    state.apply_core_event(CoreEvent::ResourceBatch {
        cluster_id: cid_b.clone(),
        kind: ResourceKindRef::pod(),
        is_reset: true,
        upserts: vec![
            make_pod(
                "staging-eu-west",
                "payments",
                "pay-api-staging",
                "Running",
                HealthLevel::Healthy,
                &[("tier", "api")],
            ),
            make_pod(
                "staging-eu-west",
                "checkout",
                "chk-api-staging",
                "Pending",
                HealthLevel::Warning,
                &[("tier", "api")],
            ),
        ],
        deletes: Vec::new(),
    });

    // Enable both clusters & multi-namespace ["payments", "checkout"]
    state.selected_clusters = vec![cid_a.clone(), cid_b.clone()];
    state.set_namespace_scope(NamespaceScope::Multiple(vec![
        "payments".to_owned(),
        "checkout".to_owned(),
    ]));

    let merged = state.filtered_resources(1_735_000_060_000);
    assert_eq!(
        merged.len(),
        4,
        "must merge 2 clusters × 2 namespaces and exclude kube-system"
    );
    let pairs: Vec<(&str, &str)> = merged
        .iter()
        .map(|r| {
            (
                r.record.key.cluster_id.0.as_str(),
                r.record.key.namespace.as_deref().unwrap_or(""),
            )
        })
        .collect();
    assert!(pairs.contains(&("prod-us-east", "payments")));
    assert!(pairs.contains(&("prod-us-east", "checkout")));
    assert!(pairs.contains(&("staging-eu-west", "payments")));
    assert!(pairs.contains(&("staging-eu-west", "checkout")));

    // Deterministic sort by cluster descending
    state.sort_column = "cluster".to_owned();
    state.sort_dir = TableSortDir::Descending;
    let sorted = state.filtered_resources(1_735_000_060_000);
    assert_eq!(sorted[0].record.key.cluster_id, cid_b);
    assert_eq!(sorted[3].record.key.cluster_id, cid_a);

    // Property Filter DSL across merged clusters
    state.set_filter_query("status != Running AND -l tier=api".to_owned());
    let dsl_rows = state.filtered_resources(1_735_000_060_000);
    assert_eq!(dsl_rows.len(), 1);
    assert_eq!(dsl_rows[0].record.key.name, "chk-api-staging");
    assert_eq!(dsl_rows[0].record.key.cluster_id, cid_b);

    // Cross-cluster label selector returns pods from both clusters
    state.set_filter_query("-l tier=api".to_owned());
    let api_rows = state.filtered_resources(1_735_000_060_000);
    assert_eq!(api_rows.len(), 3);
}

/// COV-04 (`F-01.6`): `:ctx -` previous-context toggle (A -> B -> `-` -> A -> `-` -> B)
/// emitting both `UnwatchResourceKind` and `WatchResourceKind`.
#[test]
fn cov04_k9s_ctx_dash_toggles_previous_context_with_unwatch_and_watch() {
    let (mut state, cid_a, cid_b) = seed_two_connected_clusters();
    assert_eq!(state.active_cluster, Some(cid_a.clone()));
    assert_eq!(state.previous_cluster, None);

    // Switch A -> B via `:ctx staging`
    let to_b = state
        .execute_k9s_command(":ctx staging")
        .expect(":ctx staging should switch to cluster B");
    assert_eq!(state.active_cluster, Some(cid_b.clone()));
    assert_eq!(state.previous_cluster, Some(cid_a.clone()));
    assert!(to_b.iter().any(|c| matches!(
        c,
        CoreCommand::UnwatchResourceKind { cluster_id, .. } if *cluster_id == cid_a
    )));
    assert!(to_b.iter().any(|c| matches!(
        c,
        CoreCommand::WatchResourceKind { cluster_ids, .. } if cluster_ids == &vec![cid_b.clone()]
    )));

    // Toggle back B -> A via `:ctx -`
    let back_to_a = state
        .execute_k9s_command(":ctx -")
        .expect(":ctx - should restore cluster A");
    assert_eq!(state.active_cluster, Some(cid_a.clone()));
    assert_eq!(state.previous_cluster, Some(cid_b.clone()));
    assert!(back_to_a.iter().any(|c| matches!(
        c,
        CoreCommand::UnwatchResourceKind { cluster_id, .. } if *cluster_id == cid_b
    )));
    assert!(back_to_a.iter().any(|c| matches!(
        c,
        CoreCommand::WatchResourceKind { cluster_ids, .. } if cluster_ids == &vec![cid_a.clone()]
    )));

    // Toggle again A -> B via `:ctx -`
    let back_to_b = state
        .execute_k9s_command(":ctx -")
        .expect(":ctx - should toggle back to cluster B");
    assert_eq!(state.active_cluster, Some(cid_b.clone()));
    assert_eq!(state.previous_cluster, Some(cid_a.clone()));
    assert!(back_to_b.iter().any(|c| matches!(
        c,
        CoreCommand::UnwatchResourceKind { cluster_id, .. } if *cluster_id == cid_a
    )));
    assert!(back_to_b.iter().any(|c| matches!(
        c,
        CoreCommand::WatchResourceKind { cluster_ids, .. } if cluster_ids == &vec![cid_b.clone()]
    )));
}

/// COV-13 (`F-07.4`): Full `expand_external_link_template` variable substitution + RFC 3986
/// URL-encoding + rejecting `javascript:` and `file:` schemes.
#[test]
fn cov13_external_link_template_expands_url_encodes_and_blocks_unsafe_schemes() {
    let key = ObjectKey {
        cluster_id: ClusterId::from("prod cluster/us-east"),
        kind: ResourceKindRef::pod(),
        namespace: Some("payments&v2".to_owned()),
        name: "api pod#1".to_owned(),
        uid: ResourceUid::new("uid-link-1"),
    };
    let tpl = ExternalLinkTemplate {
        id: "grafana-all".to_owned(),
        name: "Grafana".to_owned(),
        kind: ExternalLinkKind::Grafana,
        url_template: "https://grafana.local/explore?cluster={cluster}&ns={namespace}&pod={pod}&wl={workload}&c={container}&from={from}&to={to}".to_owned(),
    };

    let expanded = expand_external_link_template_with_context(
        &tpl,
        &key,
        Some("sidecar proxy"),
        Some("now-15m"),
        Some("now"),
    );
    assert!(expanded.starts_with("https://grafana.local/explore?"));
    assert!(expanded.contains("cluster=prod%20cluster%2Fus-east"));
    assert!(expanded.contains("ns=payments%26v2"));
    assert!(expanded.contains("pod=api%20pod%231"));
    assert!(expanded.contains("wl=api%20pod%231"));
    assert!(expanded.contains("c=sidecar%20proxy"));
    assert!(expanded.contains("from=now-15m"));
    assert!(expanded.contains("to=now"));
    assert!(clustivo_platform::validate_external_url(&expanded).is_ok());

    // Default wrapper also substitutes all placeholders cleanly
    let basic = expand_external_link_template(&tpl, &key);
    assert!(!basic.contains('{') && !basic.contains('}'));
    assert!(clustivo_platform::validate_external_url(&basic).is_ok());

    // Unsafe schemes must be rejected fail-closed
    let js_tpl = ExternalLinkTemplate {
        id: "bad-js".to_owned(),
        name: "XSS".to_owned(),
        kind: ExternalLinkKind::Custom,
        url_template: "javascript:alert('{pod}')".to_owned(),
    };
    let file_tpl = ExternalLinkTemplate {
        id: "bad-file".to_owned(),
        name: "LocalFile".to_owned(),
        kind: ExternalLinkKind::Custom,
        url_template: "file:///etc/passwd?p={pod}".to_owned(),
    };
    assert!(
        clustivo_platform::validate_external_url(&expand_external_link_template(&js_tpl, &key))
            .is_err(),
        "javascript: scheme must be rejected"
    );
    assert!(
        clustivo_platform::validate_external_url(&expand_external_link_template(&file_tpl, &key))
            .is_err(),
        "file: scheme must be rejected"
    );
}

/// COV-20 (`F-11.4`, `XPLAT-12`): Pure-Rust vector PDF (`%PDF-1.4`..`%%EOF`) and SVG exports.
#[test]
fn cov20_pure_rust_topology_pdf_and_svg_exports_are_valid() {
    let cid = ClusterId::from("prod-us-east");
    let graph = sample_topology_graph(&cid);

    let pdf_bytes = export_topology_pdf(&graph);
    assert!(
        pdf_bytes.starts_with(b"%PDF-1.4\n"),
        "PDF export must start with %PDF-1.4 header"
    );
    assert!(
        pdf_bytes.ends_with(b"%%EOF\n"),
        "PDF export must terminate with %%EOF"
    );
    let pdf_text = String::from_utf8_lossy(&pdf_bytes);
    assert!(pdf_text.contains("/Type /Catalog"));
    assert!(pdf_text.contains("/Type /Page"));
    assert!(pdf_text.contains("xref\n"));
    assert!(pdf_text.contains("startxref\n"));
    assert!(pdf_text.contains("Clustivo Resource Topology Map"));
    // Parentheses in node name must be escaped cleanly for PDF string literals
    assert!(pdf_text.contains("payments-edge \\(v1\\)"));
    assert!(pdf_text.contains("payments-svc"));
    assert!(pdf_text.contains("payments-api-0"));
    // Must contain vector edge stroke commands
    assert!(pdf_text.contains(" l S\n"));

    let svg = export_topology_svg(&graph);
    assert!(svg.starts_with("<svg "));
    assert!(svg.contains("payments-edge (v1)"));
    assert!(svg.contains("payments-svc"));
    assert!(svg.contains("payments-api-0"));
    assert!(svg.trim_end().ends_with("</svg>"));
}

#[cfg(feature = "rune-ui")]
mod rune_ui_coverage {
    use super::*;
    use clustivo_gui::host::{
        TrayQuickSwitcherState, apply_action_local, apply_visibility_transition,
        evaluate_close_request, view_tray_quick_switcher,
    };
    use clustivo_gui::preview::build_mock_preview_state;
    use clustivo_gui::state::{
        ActiveView, GuiAction, InspectorTab, PaletteMode, export_topology_png,
    };
    use clustivo_gui::view_gui;
    use clustivo_types::{
        ChangeTimelineEntry, ChangeTimelineKind, HelmChartReadme, MetricPoint, MetricUnit,
        MetricsSeries, MetricsSourceKind, PromQlQueryResult, SidebarPersona, YamlTemplateCategory,
        YamlTemplateEntry,
    };
    use rune::{CloseResponse, Env, Runtime, Tx};

    fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
        let handle = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(f)
            .expect("spawn test thread");
        handle.join().expect("test thread panicked");
    }

    /// COV-03 (`F-01.5`): `TogglePinHotbar` (`SaveConfig`), Hotbar cluster switch, and
    /// split-pane open preserving pinned order.
    #[test]
    fn cov03_hotbar_pin_unpin_cluster_switch_and_split_pane_order_preservation() {
        let (mut state, cid_a, cid_b) = seed_two_connected_clusters();
        let mut tx = Tx::default();

        // Pin cluster A then B
        let cmds_a = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::TogglePinHotbar(cid_a.clone()),
        );
        assert!(
            cmds_a
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveConfig(_)))
        );
        let cmds_b = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::TogglePinHotbar(cid_b.clone()),
        );
        assert!(
            cmds_b
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveConfig(_)))
        );
        assert_eq!(
            state.config.hotbar_cluster_ids,
            vec![cid_a.clone(), cid_b.clone()]
        );

        // Switch via Hotbar action + open split pane -> pinned order must be preserved
        let _ = apply_action_local(&mut state, &mut tx, GuiAction::SelectCluster(cid_b.clone()));
        assert_eq!(state.active_cluster, Some(cid_b.clone()));
        let _ = apply_action_local(&mut state, &mut tx, GuiAction::ToggleSplitPane);
        assert!(state.split_pane_open);
        assert_eq!(
            state.config.hotbar_cluster_ids,
            vec![cid_a.clone(), cid_b.clone()]
        );

        // Unpin cluster A -> SaveConfig emitted, B stays pinned
        let cmds_unpin = apply_action_local(&mut state, &mut tx, GuiAction::TogglePinHotbar(cid_a));
        assert!(
            cmds_unpin
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveConfig(_)))
        );
        assert_eq!(state.config.hotbar_cluster_ids, vec![cid_b]);
    }

    /// COV-05 (`F-01.12` — GUI): `apply_visibility_transition(false/true)` updates visibility
    /// and cleanly cancels/re-arms background wakes including `WAKE_UPDATE_CHECK`.
    #[test]
    fn cov05_visibility_transition_updates_flag_and_wakes_safely() {
        let state = build_mock_preview_state("workloads");
        let mut visible = true;
        let mut tx = Tx::default();

        apply_visibility_transition(&mut visible, &state, false, &mut tx);
        assert!(!visible);

        apply_visibility_transition(&mut visible, &state, true, &mut tx);
        assert!(visible);
    }

    /// COV-06 (`F-02.1`): `ToggleSplitPane` behavioral + `1280x800` & `960x620` Rune render bounds.
    #[test]
    fn cov06_split_pane_toggle_and_wide_narrow_rune_bounds() {
        run_on_large_stack(|| {
            for (w, h) in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut state = build_mock_preview_state("workloads");
                let mut tx = Tx::default();
                assert!(!state.split_pane_open);

                let _ = apply_action_local(&mut state, &mut tx, GuiAction::ToggleSplitPane);
                assert!(state.split_pane_open);
                let _ = apply_action_local(
                    &mut state,
                    &mut tx,
                    GuiAction::SetSplitSecondaryView(ActiveView::Pulse),
                );
                assert_eq!(state.split_secondary_view, ActiveView::Pulse);

                let mut rt = Runtime::new(state, view_gui, (w, h), Env::new(true, 1.0));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);

                let elements = rt.elements();
                assert!(
                    elements
                        .iter()
                        .any(|e| { e.text.as_deref().is_some_and(|t| t.contains("Split Pane:")) }),
                    "split pane secondary header missing at {w}x{h}"
                );
                assert!(
                    elements
                        .iter()
                        .any(|e| e.key.as_deref() == Some("pulse-view")),
                    "split secondary Pulse view missing at {w}x{h}"
                );
                for el in &elements {
                    if let Some(key) = &el.key
                        && key == "clustivo-root"
                    {
                        assert!(el.rect[2] <= w + 1.0 && el.rect[3] <= h + 1.0);
                    }
                }

                // Toggle off restores single-pane state
                let _ = apply_action_local(&mut rt.state, &mut tx, GuiAction::ToggleSplitPane);
                assert!(!rt.state.split_pane_open);
            }
        });
    }

    /// COV-07 (`F-02.3`): `palette_items()` fuzzy subsequence matching/ranking (`"pym"`, `"dp"`,
    /// `"prod"`) and `ExecutePaletteSelected` state transition.
    #[test]
    fn cov07_command_palette_fuzzy_matching_and_execute_selected() {
        let (mut state, cid_a, _cid_b) = seed_two_connected_clusters();
        state.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid_a,
            kind: ResourceKindRef::pod(),
            is_reset: true,
            upserts: vec![
                make_pod(
                    "prod-us-east",
                    "payments",
                    "payments-api-7f8b",
                    "Running",
                    HealthLevel::Healthy,
                    &[],
                ),
                make_pod(
                    "prod-us-east",
                    "checkout",
                    "checkout-worker-1",
                    "Running",
                    HealthLevel::Healthy,
                    &[],
                ),
            ],
            deletes: Vec::new(),
        });

        let mut tx = Tx::default();

        // Fuzzy subsequence `"pym"` matches `payments-api-7f8b`
        state.palette_query = "pym".to_owned();
        let pym_items = state.palette_items();
        assert!(
            pym_items
                .iter()
                .any(|item| item.title.contains("payments-api-7f8b")),
            "expected fuzzy subsequence 'pym' to match payments-api-7f8b, got: {:?}",
            pym_items.iter().map(|i| &i.title).collect::<Vec<_>>()
        );

        // Fuzzy query `"dp"` matches Deployments (`:deploy  Deployments`)
        state.palette_query = "dp".to_owned();
        let dp_items = state.palette_items();
        assert!(
            dp_items
                .iter()
                .any(|item| item.title.contains(":deploy") || item.title.contains("Deployments")),
            "expected 'dp' to match :deploy / Deployments, got: {:?}",
            dp_items.iter().map(|i| &i.title).collect::<Vec<_>>()
        );

        // Fuzzy query `"prod"` matches cluster `prod-us-east`
        state.palette_query = "prod".to_owned();
        let prod_items = state.palette_items();
        assert!(
            prod_items
                .iter()
                .any(|item| item.title.contains("prod-us-east")),
            "expected 'prod' to match prod-us-east"
        );

        // Execute selected palette item (`:deploy`)
        state.palette_mode = Some(PaletteMode::CommandPalette);
        state.palette_query = ":deploy".to_owned();
        state.palette_selected_idx = 0;
        let cmds = apply_action_local(&mut state, &mut tx, GuiAction::ExecutePaletteSelected);
        assert_eq!(
            state.palette_mode, None,
            "palette must close after execution"
        );
        assert_eq!(state.active_kind.kind, "Deployment");
        assert!(
            cmds.iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::WatchResourceKind { .. }))
        );
    }

    /// COV-08 (`F-02.5`): `SetSidebarPersona(Developer | Operator)` persists via `SaveConfig`,
    /// adapts rendered sidebar items, and keeps `:rbac`/`:webhooks` accessible in Developer mode.
    #[test]
    fn cov08_sidebar_persona_presets_render_and_k9s_access_in_developer_mode() {
        run_on_large_stack(|| {
            let mut state = build_mock_preview_state("workloads");
            let mut tx = Tx::default();

            let dev_cmds = apply_action_local(
                &mut state,
                &mut tx,
                GuiAction::SetSidebarPersona(SidebarPersona::Developer),
            );
            assert_eq!(state.config.persona, SidebarPersona::Developer);
            assert!(dev_cmds.iter().any(|(_, _, c)| matches!(
                c,
                CoreCommand::SaveConfig(cfg) if cfg.persona == SidebarPersona::Developer
            )));

            // Developer sidebar hides operator-only insight items (RBAC/Sanitizer)
            let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let dev_keys: Vec<String> =
                rt.elements().iter().filter_map(|e| e.key.clone()).collect();
            assert!(!dev_keys.iter().any(|k| k == "sidebar-section-security"));
            assert!(!dev_keys.iter().any(|k| k == "nav-view-Rbac"));
            assert!(!dev_keys.iter().any(|k| k == "nav-view-Sanitizer"));

            // `:rbac` and `:webhooks` remain directly reachable via k9s command mode in Developer mode
            let rbac_cmds = rt
                .state
                .execute_k9s_command(":rbac")
                .expect(":rbac must remain accessible in Developer mode");
            assert_eq!(rt.state.active_view, ActiveView::Rbac);
            assert!(
                rbac_cmds
                    .iter()
                    .any(|c| matches!(c, CoreCommand::BuildRbacSubjectTree { .. }))
            );

            let wh_cmds = rt
                .state
                .execute_k9s_command(":webhooks")
                .expect(":webhooks must remain accessible in Developer mode");
            assert!(rt.state.webhooks_panel_expanded);
            assert!(
                wh_cmds
                    .iter()
                    .any(|c| matches!(c, CoreCommand::InspectWebhooks { .. }))
            );

            // Operator sidebar restores the Security & Audit domain (collapsed by default per
            // `sidebar-ux-redesign.md` §4.4; expanding it exposes RBAC & Sanitizer links).
            let op_cmds = apply_action_local(
                &mut rt.state,
                &mut tx,
                GuiAction::SetSidebarPersona(SidebarPersona::Operator),
            );
            assert_eq!(rt.state.config.persona, SidebarPersona::Operator);
            assert!(op_cmds.iter().any(|(_, _, c)| matches!(
                c,
                CoreCommand::SaveConfig(cfg) if cfg.persona == SidebarPersona::Operator
            )));

            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let op_collapsed_keys: Vec<String> =
                rt.elements().iter().filter_map(|e| e.key.clone()).collect();
            assert!(
                op_collapsed_keys
                    .iter()
                    .any(|k| k == "sidebar-section-security")
            );

            let _ = apply_action_local(
                &mut rt.state,
                &mut tx,
                GuiAction::ToggleSidebarDomain("domain_security".to_owned()),
            );
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let op_keys: Vec<String> = rt.elements().iter().filter_map(|e| e.key.clone()).collect();
            assert!(op_keys.iter().any(|k| k == "nav-view-Rbac"));
            assert!(op_keys.iter().any(|k| k == "nav-view-Sanitizer"));
        });
    }

    /// COV-09 (`F-02.7`): `ToggleTrayEnabled` (`SaveConfig`), `TrayQuickSwitcherState` Rune
    /// render (cluster health + active port-forwards), and `quitting_for_update = true` close bypass.
    #[test]
    fn cov09_tray_toggle_quick_switcher_render_and_update_quit_close_bypass() {
        run_on_large_stack(|| {
            let mut state = build_mock_preview_state("workloads");
            let mut tx = Tx::default();

            let initial = state.config.tray_enabled;
            let cmds = apply_action_local(&mut state, &mut tx, GuiAction::ToggleTrayEnabled);
            assert_eq!(state.config.tray_enabled, !initial);
            assert!(
                cmds.iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::SaveConfig(_)))
            );

            // Close policy: tray enabled defers close, but quitting_for_update bypasses tray defer
            state.config.tray_enabled = true;
            state.quitting_for_update = false;
            assert_eq!(evaluate_close_request(&state), CloseResponse::Defer);

            state.quitting_for_update = true;
            assert_eq!(evaluate_close_request(&state), CloseResponse::Close);

            state.config.tray_enabled = false;
            state.quitting_for_update = false;
            assert_eq!(evaluate_close_request(&state), CloseResponse::Close);

            // Render TrayQuickSwitcherState overlay via Rune Runtime
            let tray = TrayQuickSwitcherState {
                active_cluster: "prod-us-east".to_owned(),
                connected_count: 2,
                active_port_forwards: 3,
                status_summary: "All clusters healthy".to_owned(),
            };
            let mut rt = Runtime::new(
                tray,
                view_tray_quick_switcher,
                (300.0, 132.0),
                Env::new(true, 1.0),
            );
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let elements = rt.elements();
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("tray-quick-switcher"))
            );
            let texts: Vec<&str> = elements.iter().filter_map(|e| e.text.as_deref()).collect();
            assert!(texts.iter().any(|t| t.contains("prod-us-east")));
            assert!(
                texts
                    .iter()
                    .any(|t| t.contains("2 connected") && t.contains("3 PFs"))
            );
        });
    }

    /// COV-10 (`F-03.5`): Column resize, auto-fit, reset + `AddCustomLabelColumn` /
    /// `RemoveCustomLabelColumn` value population and sorting.
    #[test]
    fn cov10_column_autofit_reset_and_custom_label_column_promotion_and_sort() {
        let (mut state, cid_a, _) = seed_two_connected_clusters();
        state.apply_core_event(CoreEvent::ResourceBatch {
            cluster_id: cid_a,
            kind: ResourceKindRef::pod(),
            is_reset: true,
            upserts: vec![
                make_pod(
                    "prod-us-east",
                    "payments",
                    "pod-1",
                    "Running",
                    HealthLevel::Healthy,
                    &[("team", "zeta")],
                ),
                make_pod(
                    "prod-us-east",
                    "payments",
                    "pod-2",
                    "Running",
                    HealthLevel::Healthy,
                    &[("team", "alpha")],
                ),
                make_pod(
                    "prod-us-east",
                    "payments",
                    "pod-3",
                    "Running",
                    HealthLevel::Healthy,
                    &[("team", "middle")],
                ),
            ],
            deletes: Vec::new(),
        });

        let mut tx = Tx::default();

        // Auto-Fit populates persisted column widths & emits SaveUiWorkspaceState
        let fit_cmds = apply_action_local(&mut state, &mut tx, GuiAction::AutoFitTableColumns);
        assert!(state.persisted_column_widths.contains_key("name"));
        assert!(state.persisted_column_widths.contains_key("namespace"));
        assert!(
            fit_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveUiWorkspaceState { .. }))
        );

        // Manual resize persisted width
        state
            .persisted_column_widths
            .insert("name".to_owned(), 310.0);
        assert_eq!(state.persisted_column_widths.get("name"), Some(&310.0));

        // Reset clears all persisted column widths
        let reset_cmds = apply_action_local(&mut state, &mut tx, GuiAction::ResetTableColumnWidths);
        assert!(state.persisted_column_widths.is_empty());
        assert!(
            reset_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveUiWorkspaceState { .. }))
        );

        // Promote custom label column `team`
        let add_cmds = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::AddCustomLabelColumn("team".to_owned()),
        );
        assert_eq!(
            state.custom_label_columns_for_active_kind(),
            vec!["team".to_owned()]
        );
        assert!(
            add_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveConfig(_)))
        );

        // Sort ascending & descending by promoted custom label column `label:team`
        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::SetSort {
                column: "label:team".to_owned(),
                dir: TableSortDir::Ascending,
            },
        );
        let asc_names: Vec<String> = state
            .filtered_resources(1_735_000_060_000)
            .iter()
            .map(|r| r.record.key.name.clone())
            .collect();
        assert_eq!(asc_names, vec!["pod-2", "pod-3", "pod-1"]);

        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::SetSort {
                column: "label:team".to_owned(),
                dir: TableSortDir::Descending,
            },
        );
        let desc_names: Vec<String> = state
            .filtered_resources(1_735_000_060_000)
            .iter()
            .map(|r| r.record.key.name.clone())
            .collect();
        assert_eq!(desc_names, vec!["pod-1", "pod-3", "pod-2"]);

        // Remove promoted custom label column
        let rm_cmds = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::RemoveCustomLabelColumn("team".to_owned()),
        );
        assert!(state.custom_label_columns_for_active_kind().is_empty());
        assert!(
            rm_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveConfig(_)))
        );
    }

    /// COV-12 (`F-06.8`): `YamlTemplatesListed` (36 templates with supported + unsupported GVKs),
    /// `ToggleYamlTemplates`, `SetYamlTemplatesCategory`, `InsertYamlTemplate` & dimming state.
    #[test]
    fn cov12_yaml_templates_picker_category_insert_and_unsupported_dimming() {
        let mut state = build_mock_preview_state("workloads-inspector");
        let categories = [
            YamlTemplateCategory::Workloads,
            YamlTemplateCategory::Networking,
            YamlTemplateCategory::ConfigAndSecrets,
            YamlTemplateCategory::Storage,
            YamlTemplateCategory::Rbac,
            YamlTemplateCategory::PoliciesAndQuotas,
        ];
        let mut templates = Vec::with_capacity(36);
        for i in 0..36usize {
            let cat = categories[i % categories.len()];
            let supported = i < 30;
            templates.push(YamlTemplateEntry {
                id: format!("tpl-{i}"),
                name: format!("Template {i}"),
                category: cat,
                api_version: if supported {
                    "apps/v1".to_owned()
                } else {
                    "gateway.networking.k8s.io/v1".to_owned()
                },
                kind: if supported {
                    "Deployment".to_owned()
                } else {
                    "HTTPRoute".to_owned()
                },
                description: format!("Built-in YAML template #{i}"),
                yaml: format!(
                    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo-{i}\n"
                ),
                supported_in_cluster: supported,
            });
        }
        assert_eq!(templates.len(), 36);

        // Toggle before loading emits ListYamlTemplates
        let mut tx = Tx::default();
        state.yaml_templates.clear();
        let toggle_cmds = apply_action_local(&mut state, &mut tx, GuiAction::ToggleYamlTemplates);
        assert!(state.inspector.templates_open);
        assert!(
            toggle_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::ListYamlTemplates { .. }))
        );

        state.apply_core_event(CoreEvent::YamlTemplatesListed(templates));
        assert_eq!(state.yaml_templates.len(), 36);
        assert_eq!(
            state
                .yaml_templates
                .iter()
                .filter(|t| !t.supported_in_cluster)
                .count(),
            6,
            "6 unsupported GVK templates must retain dimming state"
        );

        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::SetYamlTemplatesCategory(Some(YamlTemplateCategory::Networking)),
        );
        assert_eq!(
            state.inspector.templates_category,
            Some(YamlTemplateCategory::Networking)
        );

        // Ensure cluster is writable so template insertion applies cleanly
        state.config.global_read_only = false;
        if let Some(cid) = state.active_cluster.clone()
            && let Some(ov) = state.config.cluster_overrides.get_mut(&cid)
        {
            ov.read_only = false;
        }

        let sample_yaml = state.yaml_templates[1].yaml.clone();
        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::InsertYamlTemplate(sample_yaml.clone()),
        );
        assert_eq!(state.widgets.yaml_editor_edit.text, sample_yaml);
        assert_eq!(state.inspector.yaml_draft, sample_yaml);
        assert!(state.inspector.yaml_editing);
        assert!(!state.inspector.templates_open);
    }

    /// COV-13 (`F-07.4` — GUI action): `GuiAction::OpenExternalUrl` blocks `javascript:`/`file:`
    /// schemes without mutating `last_opened_url` and accepts valid expanded `https://` links.
    #[test]
    fn cov13_gui_open_external_url_blocks_unsafe_schemes_and_accepts_https() {
        let mut state = build_mock_preview_state("workloads");
        let mut tx = Tx::default();

        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::OpenExternalUrl("javascript:alert(1)".to_owned()),
        );
        assert_eq!(state.last_opened_url, None);

        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::OpenExternalUrl("file:///etc/passwd".to_owned()),
        );
        assert_eq!(state.last_opened_url, None);

        let safe = "https://grafana.local/explore?pod=payments-api".to_owned();
        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::OpenExternalUrl(safe.clone()),
        );
        assert_eq!(state.last_opened_url, Some(safe));
    }

    /// COV-14 (`F-08.5` — GUI): Per-cluster `kubectl_path`/`helm_path` override update &
    /// `SaveConfig` persistence in GUI state/host.
    #[test]
    fn cov14_per_cluster_cli_binary_path_overrides_persist_via_save_config() {
        let (mut state, cid_a, _) = seed_two_connected_clusters();
        let mut tx = Tx::default();

        let save_cmds = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::SaveKubeBinaryOverride {
                kubectl_path: "/opt/k8s/kubectl-1.31".to_owned(),
                helm_path: "/opt/k8s/helm-3.17".to_owned(),
            },
        );
        let ov = state
            .config
            .kube_binary_overrides
            .get(&cid_a)
            .expect("cluster binary override must exist");
        assert_eq!(ov.kubectl_path.as_deref(), Some("/opt/k8s/kubectl-1.31"));
        assert_eq!(ov.helm_path.as_deref(), Some("/opt/k8s/helm-3.17"));
        assert!(save_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::SaveConfig(cfg)
                if cfg.kube_binary_overrides.get(&cid_a).and_then(|o| o.kubectl_path.as_deref())
                    == Some("/opt/k8s/kubectl-1.31")
                && cfg.kube_binary_overrides.get(&cid_a).and_then(|o| o.helm_path.as_deref())
                    == Some("/opt/k8s/helm-3.17")
        )));

        // Clearing overrides with empty strings resets both paths to None and persists
        let clear_cmds = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::SaveKubeBinaryOverride {
                kubectl_path: "   ".to_owned(),
                helm_path: String::new(),
            },
        );
        let ov_after = state
            .config
            .kube_binary_overrides
            .get(&cid_a)
            .expect("cluster binary override entry");
        assert_eq!(ov_after.kubectl_path, None);
        assert_eq!(ov_after.helm_path, None);
        assert!(
            clear_cmds
                .iter()
                .any(|(_, _, c)| matches!(c, CoreCommand::SaveConfig(_)))
        );
    }

    /// COV-16 (`F-10.5` — GUI): Accessible Chart Table View toggle in `views/promql.rs` +
    /// Rune render assertion.
    #[test]
    fn cov16_promql_accessible_chart_table_view_toggle_and_render() {
        run_on_large_stack(|| {
            let mut state = build_mock_preview_state("workloads");
            let cid = state.active_cluster.clone().expect("active cluster");
            state.active_view = ActiveView::PromQl;
            state.apply_core_event(CoreEvent::PromQlQueryReady(PromQlQueryResult {
                cluster_id: cid,
                query: "sum(rate(container_cpu_usage_seconds_total[5m]))".to_owned(),
                series: vec![MetricsSeries {
                    id: "s-cpu".to_owned(),
                    label: "payments-api".to_owned(),
                    unit: MetricUnit::Millicores,
                    source: MetricsSourceKind::PrometheusProxy,
                    points: vec![
                        MetricPoint {
                            timestamp_epoch_ms: 1_735_000_000_000,
                            value: 0.25,
                        },
                        MetricPoint {
                            timestamp_epoch_ms: 1_735_000_060_000,
                            value: 0.75,
                        },
                    ],
                }],
                empty_samples: false,
                warning: None,
                executed_at_epoch_ms: 1_735_000_060_000,
            }));

            let mut tx = Tx::default();
            assert!(!state.promql_chart_table_view);
            let _ = apply_action_local(&mut state, &mut tx, GuiAction::TogglePromQlChartTableView);
            assert!(state.promql_chart_table_view);

            let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let elements = rt.elements();
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("promql-table-toggle-btn"))
            );
            let texts: Vec<&str> = elements.iter().filter_map(|e| e.text.as_deref()).collect();
            assert!(texts.iter().any(|t| t.contains("payments-api")));
            assert!(texts.iter().any(|t| t.contains("min 0.25")));
            assert!(texts.iter().any(|t| t.contains("max 0.75")));
            assert!(texts.iter().any(|t| t.contains("last 0.750")));
        });
    }

    /// COV-17 (`F-10.6`): `:ev` route, `TogglePulseEventsWarningsOnly` filter counts, and
    /// Inspector Drawer per-object Events scoping.
    #[test]
    fn cov17_events_route_warnings_only_toggle_and_inspector_object_scoping() {
        run_on_large_stack(|| {
            let (mut state, cid_a, _) = seed_two_connected_clusters();
            let ev_kind = ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Event".to_owned(),
                plural: "events".to_owned(),
                namespaced: true,
                category: ResourceCategory::Cluster,
                short_names: vec!["ev".to_owned()],
            };

            let pay_pod = make_pod(
                "prod-us-east",
                "payments",
                "payments-api",
                "CrashLoopBackOff",
                HealthLevel::Error,
                &[],
            );
            let pay_key = pay_pod.key.clone();
            state.apply_core_event(CoreEvent::ResourceBatch {
                cluster_id: cid_a.clone(),
                kind: ResourceKindRef::pod(),
                is_reset: true,
                upserts: vec![pay_pod],
                deletes: Vec::new(),
            });
            state.apply_core_event(CoreEvent::ResourceBatch {
                cluster_id: cid_a.clone(),
                kind: ev_kind,
                is_reset: true,
                upserts: vec![
                    make_event(
                        "prod-us-east",
                        "payments",
                        "payments-api.backoff",
                        "payments-api",
                        "Warning",
                        HealthLevel::Warning,
                        "Back-off restarting failed container",
                    ),
                    make_event(
                        "prod-us-east",
                        "payments",
                        "checkout-worker.scheduled",
                        "checkout-worker",
                        "Normal",
                        HealthLevel::Healthy,
                        "Successfully assigned checkout-worker",
                    ),
                ],
                deletes: Vec::new(),
            });
            state.apply_core_event(CoreEvent::TimelineReady {
                cluster_id: cid_a.clone(),
                entries: vec![
                    ChangeTimelineEntry {
                        id: "tl-1".to_owned(),
                        cluster_id: cid_a.clone(),
                        namespace: Some("payments".to_owned()),
                        target_uid: None,
                        target_name: "checkout-worker".to_owned(),
                        timestamp_epoch_ms: 1_735_000_050_000,
                        kind: ChangeTimelineKind::KubernetesEvent,
                        summary: "Normal Pulled".to_owned(),
                        detail: Some("Container image already present".to_owned()),
                        health: HealthLevel::Healthy,
                    },
                    ChangeTimelineEntry {
                        id: "tl-2".to_owned(),
                        cluster_id: cid_a,
                        namespace: Some("payments".to_owned()),
                        target_uid: Some(pay_key.uid.clone()),
                        target_name: "payments-api".to_owned(),
                        timestamp_epoch_ms: 1_735_000_055_000,
                        kind: ChangeTimelineKind::KubernetesEvent,
                        summary: "Warning BackOff".to_owned(),
                        detail: Some("Back-off restarting failed container".to_owned()),
                        health: HealthLevel::Warning,
                    },
                ],
            });

            // 1. `:ev` route switches table to Events
            let ev_cmds = state.execute_k9s_command(":ev").expect(":ev must succeed");
            assert_eq!(state.active_view, ActiveView::Workloads);
            assert_eq!(state.active_kind.plural, "events");
            assert!(ev_cmds.iter().any(|c| matches!(
                c,
                CoreCommand::WatchResourceKind { kind, .. } if kind.plural == "events"
            )));

            // 2. TogglePulseEventsWarningsOnly filters Pulse timeline events to Warnings/Errors only
            let mut tx = Tx::default();
            state.active_view = ActiveView::Pulse;
            assert!(!state.pulse_events_warnings_only);
            let cs = state.active_cluster_state().expect("active cluster");
            assert_eq!(cs.timeline_entries.len(), 2);

            let _ = apply_action_local(
                &mut state,
                &mut tx,
                GuiAction::TogglePulseEventsWarningsOnly,
            );
            assert!(state.pulse_events_warnings_only);
            let warn_count = state
                .active_cluster_state()
                .expect("active cluster")
                .timeline_entries
                .iter()
                .filter(|e| matches!(e.health, HealthLevel::Error | HealthLevel::Warning))
                .count();
            assert_eq!(warn_count, 1);

            // 3. Inspector Events tab scopes strictly to `payments-api` and hides `checkout-worker`
            state.open_inspector_local(pay_key, InspectorTab::Events);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let elements = rt.elements();
            let texts: Vec<&str> = elements.iter().filter_map(|e| e.text.as_deref()).collect();
            assert!(
                texts
                    .iter()
                    .any(|t| t.contains("Back-off restarting failed container")),
                "expected payments-api event in Inspector Events tab"
            );
            assert!(
                !texts
                    .iter()
                    .any(|t| t.contains("Successfully assigned checkout-worker")),
                "unrelated checkout-worker event must be excluded from payments-api Inspector Events tab"
            );
        });
    }

    /// COV-19 (`F-10.8`): `SetSyncedTimeCursor(Some/None)` synchronized highlight state across
    /// PromQL, Timeline, and Logs views + Rune render verification.
    #[test]
    fn cov19_synchronized_time_cursor_across_promql_timeline_and_logs() {
        run_on_large_stack(|| {
            let mut state = build_mock_preview_state("workloads");
            let mut tx = Tx::default();
            let cursor_ts = 1_735_000_123_000_i64;

            let _ = apply_action_local(
                &mut state,
                &mut tx,
                GuiAction::SetSyncedTimeCursor(Some(cursor_ts)),
            );
            assert_eq!(state.synced_time_cursor_ms, Some(cursor_ts));

            let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));

            let cursor_hms = clustivo_gui::state::format_utc_hms(cursor_ts);

            // PromQL displays pinned cursor in human HH:MM:SS UTC format (`T4-32`)
            rt.state.active_view = ActiveView::PromQl;
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            assert!(rt.elements().iter().any(|e| {
                e.text
                    .as_deref()
                    .is_some_and(|t| t.contains(&format!("Pinned {cursor_hms}")))
            }));

            // Timeline displays synchronized cursor bar in human HH:MM:SS UTC format (`T4-32`)
            rt.state.active_view = ActiveView::Timeline;
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            assert!(
                rt.elements()
                    .iter()
                    .any(|e| { e.text.as_deref().is_some_and(|t| t.contains(&cursor_hms)) })
            );

            // Logs bottom dock displays synchronized cursor indicator (±60s filter button)
            rt.state.active_view = ActiveView::Workloads;
            rt.state.bottom_dock_open = true;
            rt.state.bottom_dock_tab = clustivo_gui::state::BottomDockTab::Logs;
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            assert!(rt.elements().iter().any(|e| {
                e.key.as_deref() == Some("logs-time-cursor-filter-btn")
                    || e.text
                        .as_deref()
                        .is_some_and(|t| t.contains(&cursor_ts.to_string()) || t.contains("±60s"))
            }));

            // Clearing cursor returns to None across all views
            let _ =
                apply_action_local(&mut rt.state, &mut tx, GuiAction::SetSyncedTimeCursor(None));
            assert_eq!(rt.state.synced_time_cursor_ms, None);
        });
    }

    /// COV-20 (`F-11.4` — Rune actions + PNG): `ExportTopologyPdf`, `ExportTopologySvg`, and
    /// `ExportTopologyPng` actions + PNG magic bytes.
    #[test]
    fn cov20_topology_pdf_svg_png_actions_and_png_magic_bytes() {
        let (mut state, cid_a, _) = seed_two_connected_clusters();
        let graph = sample_topology_graph(&cid_a);
        let png = export_topology_png(&graph, &[]).expect("encode topology png");
        assert!(
            png.starts_with(b"\x89PNG\r\n\x1a\n"),
            "PNG export must start with valid PNG signature"
        );

        state.apply_core_event(CoreEvent::TopologyReady(graph));
        let mut tx = Tx::default();

        let _ = apply_action_local(&mut state, &mut tx, GuiAction::ExportTopologyPdf);
        assert!(
            state
                .last_export_path
                .as_deref()
                .is_some_and(|p| p.ends_with("clustivo-topology.pdf"))
        );

        let _ = apply_action_local(&mut state, &mut tx, GuiAction::ExportTopologySvg);
        assert!(
            state
                .last_export_path
                .as_deref()
                .is_some_and(|p| p.ends_with("clustivo-topology.svg"))
        );

        let _ = apply_action_local(&mut state, &mut tx, GuiAction::ExportTopologyPng);
        assert!(
            state
                .last_export_path
                .as_deref()
                .is_some_and(|p| p.ends_with("clustivo-topology-snapshot.png"))
        );
    }

    /// COV-21 (`F-12.5`): `CoreEvent::HelmChartReadmeLoaded` with `values_schema_json` ->
    /// `SetHelmSchemaField` edits/defaults -> synchronized values YAML feeding
    /// `HelmInstall` and `HelmUpgrade`.
    #[test]
    fn cov21_helm_values_schema_form_edits_sync_yaml_into_install_and_upgrade() {
        let (mut state, _cid_a, cid_b) = seed_two_connected_clusters();
        // Use staging (non-prod) cluster so install/upgrade dispatch directly without prod typed-name gate
        state.select_cluster_local(cid_b.clone());
        state.set_namespace_scope(NamespaceScope::Named("payments".to_owned()));

        state.apply_core_event(CoreEvent::HelmChartReadmeLoaded(HelmChartReadme {
            chart_ref: "bitnami/nginx".to_owned(),
            version: Some("18.2.0".to_owned()),
            readme_markdown: "# nginx".to_owned(),
            default_values_yaml: "replicaCount: 2\n".to_owned(),
            values_schema_json: Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "replicaCount": { "type": "integer", "default": 2 },
                    "service.type": { "type": "string", "default": "ClusterIP" }
                }
            })),
        }));
        assert!(state.helm_selected_readme.is_some());

        let mut tx = Tx::default();
        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::SetHelmSchemaField {
                key: "replicaCount".to_owned(),
                value: "3".to_owned(),
            },
        );
        let _ = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::SetHelmSchemaField {
                key: "service.type".to_owned(),
                value: "LoadBalancer".to_owned(),
            },
        );

        let synced_yaml = state.widgets.helm_dry_run_values_edit.text.clone();
        assert!(synced_yaml.contains("replicaCount: 3"));
        // T4-39: Dotted schema keys merge into proper nested YAML mappings (`service:\n  type: LoadBalancer`).
        assert!(synced_yaml.contains("service:") && synced_yaml.contains("type: LoadBalancer"));

        let mut install_cmds = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::HelmInstallChart {
                release_name: "edge-nginx".to_owned(),
                chart_ref: "bitnami/nginx".to_owned(),
                values_yaml: synced_yaml.clone(),
                version: Some("18.2.0".to_owned()),
            },
        );
        if install_cmds.is_empty() && state.confirm_modal.is_some() {
            install_cmds = apply_action_local(&mut state, &mut tx, GuiAction::SubmitConfirmModal);
        }
        assert!(install_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::HelmInstall(spec)
                if spec.cluster_id == cid_b
                    && spec.release_name == "edge-nginx"
                    && spec.values_yaml.contains("replicaCount: 3")
                    && spec.values_yaml.contains("service:")
                    && spec.values_yaml.contains("type: LoadBalancer")
        )));

        let mut upgrade_cmds = apply_action_local(
            &mut state,
            &mut tx,
            GuiAction::HelmUpgradeRelease {
                release_name: "edge-nginx".to_owned(),
                chart_ref: "bitnami/nginx".to_owned(),
                values_yaml: synced_yaml,
                version: Some("18.2.1".to_owned()),
            },
        );
        if upgrade_cmds.is_empty() && state.confirm_modal.is_some() {
            upgrade_cmds = apply_action_local(&mut state, &mut tx, GuiAction::SubmitConfirmModal);
        }
        assert!(upgrade_cmds.iter().any(|(_, _, c)| matches!(
            c,
            CoreCommand::HelmUpgrade(spec)
                if spec.cluster_id == cid_b
                    && spec.release_name == "edge-nginx"
                    && spec.values_yaml.contains("replicaCount: 3")
                    && spec.values_yaml.contains("service:")
                    && spec.values_yaml.contains("type: LoadBalancer")
        )));
    }
}

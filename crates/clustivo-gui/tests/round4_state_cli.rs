//! Round 4 Track A regression test suite covering every Track A finding
//! (`GUI-01`..`GUI-11`, `GUI-13`, `GUI-15`..`GUI-19`, `GUI-24`, `GUI-26`, `GUI-27`).
//!
//! Compiles and passes both with default features (`rune-ui`) and with `--no-default-features`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use clustivo_core::CoreBackend;
use clustivo_gui::cli::{
    CliArgs, execute_headless_cli, run_headless_sanitize_with_backend,
    run_headless_snapshot_with_backend_timeout, validate_explicit_kubeconfig,
};
use clustivo_gui::state::{
    GuiState, InspectorTab, MAX_AI_MESSAGES, MAX_AI_PENDING_PROPOSALS, MAX_AI_TOOL_NOTICES,
    MAX_LOG_RING_BYTES, MAX_MINIMIZED_DRAWERS, MAX_STOPPED_PORT_FORWARDS, MAX_TIMELINE_ENTRIES,
    MAX_WORKSPACE_TABS, TableSortDir,
};
use clustivo_gui::state_models::{
    HeatmapColorBy, HeatmapGroupBy, SettingsSubTab, StructuredResourceForm, apply_form_to_yaml,
    parse_log_timestamp_epoch_ms, parse_yaml_to_form,
};
use clustivo_i18n::{Language, tr};
use clustivo_types::{
    AiActionProposal, AiEvent, AppConfig, AppError, ChangeTimelineEntry, ChangeTimelineKind,
    ClusterCatalogEntry, ClusterConnectionState, ClusterId, ControlPlaneHealth, CoreCommand,
    CoreEvent, ErrorKind, HealthLevel, LogChunk, LogLine, LogSeverity, LogStreamId, NamespaceScope,
    ObjectKey, PlatformProfile, PortForwardId, PortForwardSpec, PortForwardState,
    PortForwardStatus, PortForwardTarget, PromQlQueryResult, ResourceKindRef, ResourceRecord,
    ResourceUid, TopologyGraph, TopologyLayoutKind, TopologyNode,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type ExecFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

/// Mock backend whose `WatchResourceKind` stays open indefinitely until `cancel.cancelled()`,
/// and emits >600 events to verify concurrent `rx` draining never deadlocks (`GUI-01`).
struct StreamingWatchMockBackend {
    watches_cancelled: Arc<AtomicUsize>,
    burst_events: usize,
    home_dir: tempfile::TempDir,
}

impl CoreBackend for StreamingWatchMockBackend {
    fn profile(&self) -> PlatformProfile {
        PlatformProfile::default()
    }

    fn config(&self) -> AppConfig {
        AppConfig::default()
    }

    fn paths(&self) -> clustivo_platform::StandardPaths {
        clustivo_platform::StandardPaths::for_home(self.home_dir.path().to_path_buf())
    }

    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        tx: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> ExecFuture<'async_trait>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let watches_cancelled = Arc::clone(&self.watches_cancelled);
        let burst_events = self.burst_events;
        Box::pin(async move {
            match cmd {
                CoreCommand::ConnectCluster { cluster_id } => {
                    drop(
                        tx.send(CoreEvent::ClusterStateChanged {
                            cluster_id: cluster_id.clone(),
                            state: ClusterConnectionState::Connected,
                            version: Some("v1.34.1".to_owned()),
                        })
                        .await,
                    );
                    drop(
                        tx.send(CoreEvent::NamespacesUpdated {
                            cluster_id,
                            namespaces: vec!["default".to_owned(), "payments".to_owned()],
                        })
                        .await,
                    );
                }
                CoreCommand::ProbeControlPlane { cluster_id } => {
                    drop(
                        tx.send(CoreEvent::ControlPlaneUpdated {
                            cluster_id,
                            health: ControlPlaneHealth::default(),
                        })
                        .await,
                    );
                }
                CoreCommand::WatchResourceKind {
                    cluster_ids, kind, ..
                } => {
                    let cid = cluster_ids
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| ClusterId::from("live-1"));
                    let rec = ResourceRecord {
                        key: ObjectKey {
                            cluster_id: cid.clone(),
                            kind: kind.clone(),
                            namespace: kind.namespaced.then(|| "default".to_owned()),
                            name: format!("sample-{}", kind.plural),
                            uid: ResourceUid::from(format!("uid-{}", kind.plural)),
                        },
                        status_phase: "Running".to_owned(),
                        health: HealthLevel::Healthy,
                        ..Default::default()
                    };
                    drop(
                        tx.send(CoreEvent::ResourceBatch {
                            cluster_id: cid,
                            kind,
                            is_reset: true,
                            upserts: vec![rec],
                            deletes: Vec::new(),
                        })
                        .await,
                    );
                    // Stay open until child cancellation token fires (simulating real k8s watch).
                    cancel.cancelled().await;
                    watches_cancelled.fetch_add(1, Ordering::SeqCst);
                }
                CoreCommand::RunSanitizer { cluster_id } => {
                    // Emit >512 warning toasts before the sanitizer report to verify concurrent rx drain.
                    for i in 0..burst_events {
                        drop(tx.send(CoreEvent::WarningToast(format!("burst-{i}"))).await);
                    }
                    drop(
                        tx.send(CoreEvent::SanitizerCompleted(
                            clustivo_types::SanitizerReport {
                                cluster_id,
                                score: 94,
                                findings: Vec::new(),
                                scanned_at_epoch_ms: 1_735_000_000_000,
                                ..Default::default()
                            },
                        ))
                        .await,
                    );
                }
                _ => {}
            }
            Ok(())
        })
    }
}

fn make_key(cluster: &str, kind: ResourceKindRef, ns: Option<&str>, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind,
        namespace: ns.map(ToOwned::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::from(format!("uid-{cluster}-{name}")),
    }
}

fn make_topo_node(id: &str, key: ObjectKey) -> TopologyNode {
    TopologyNode {
        id: id.to_owned(),
        key,
        x: 0.0,
        y: 0.0,
        w: 160.0,
        h: 56.0,
        group_id: None,
        health: HealthLevel::Healthy,
        badges: Vec::new(),
        in_blast_radius: false,
    }
}

// =========================================================================
// GUI-01: Headless --snapshot & --sanitize concurrent drain & child cancel
// =========================================================================

#[tokio::test]
async fn gui01_headless_snapshot_cancels_live_streaming_watches_and_completes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("live-snapshot.json");
    let cancelled = Arc::new(AtomicUsize::new(0));
    let backend = StreamingWatchMockBackend {
        watches_cancelled: Arc::clone(&cancelled),
        burst_events: 0,
        home_dir: tempfile::tempdir().expect("tempdir"),
    };

    let count = tokio::time::timeout(
        Duration::from_secs(5),
        run_headless_snapshot_with_backend_timeout(
            &backend,
            ClusterId::from("live-1"),
            &out_path,
            Duration::from_secs(2),
        ),
    )
    .await
    .expect("snapshot must not hang against streaming watches")
    .expect("snapshot succeeds");

    assert_eq!(count, 4, "should collect all 4 watched kinds");
    assert_eq!(
        cancelled.load(Ordering::SeqCst),
        4,
        "all 4 streaming watches must be cancelled upon initial reset batch"
    );
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_path).expect("read snapshot"))
            .expect("valid json");
    assert_eq!(json["schema"], "clustivo.snapshot.v1");
    assert_eq!(json["total_resources"], 4);
}

#[tokio::test]
async fn gui01_headless_sanitize_does_not_deadlock_on_more_than_512_events() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("sanitize.json");
    let cancelled = Arc::new(AtomicUsize::new(0));
    let backend = StreamingWatchMockBackend {
        watches_cancelled: Arc::clone(&cancelled),
        burst_events: 700,
        home_dir: tempfile::tempdir().expect("tempdir"),
    };

    let (score, findings) = tokio::time::timeout(
        Duration::from_secs(5),
        run_headless_sanitize_with_backend(&backend, ClusterId::from("live-1"), &out_path),
    )
    .await
    .expect("sanitize must not deadlock on >512 events")
    .expect("sanitize succeeds");

    assert_eq!(score, 94);
    assert_eq!(findings, 0);
    assert!(
        cancelled.load(Ordering::SeqCst) >= 10,
        "headless --sanitize must hydrate cluster resources before running sanitizer"
    );
    assert!(out_path.exists());
}

// =========================================================================
// GUI-02: Strict CLI parser + fail-closed explicit --kubeconfig
// =========================================================================

#[test]
fn gui02_cli_parser_rejects_unknown_flags_missing_values_and_invalid_enums() {
    assert!(CliArgs::parse_from(["--snpshot", "out.json"]).is_err());
    assert!(CliArgs::parse_from(["--snapshot"]).is_err());
    assert!(CliArgs::parse_from(["--sanitize"]).is_err());
    assert!(CliArgs::parse_from(["--diff", "only-one.yaml"]).is_err());
    assert!(CliArgs::parse_from(["--theme", "neon-purple"]).is_err());
    assert!(CliArgs::parse_from(["--lang", "fr"]).is_err());
    assert!(CliArgs::parse_from(["--screenshot", "pulse"]).is_err());

    let help = CliArgs::parse_from(["--help"]).expect("--help succeeds");
    assert!(help.show_help);
    let help_short = CliArgs::parse_from(["-h"]).expect("-h succeeds");
    assert!(help_short.show_help);
    assert!(CliArgs::usage().contains("--kubeconfig"));
}

#[test]
fn gui02_explicit_missing_kubeconfig_fails_closed_without_demo() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_kc = dir.path().join("does-not-exist.kubeconfig");
    let snap_out = dir.path().join("snap.json");

    let cli = CliArgs {
        kubeconfig: Some(missing_kc.clone()),
        snapshot_out: Some(snap_out.clone()),
        demo: false,
        ..Default::default()
    };
    assert!(validate_explicit_kubeconfig(&cli).is_err());
    let err = execute_headless_cli(&cli).expect_err("must fail closed on missing --kubeconfig");
    assert!(
        err.to_string().contains("not found") || err.to_string().contains("kubeconfig"),
        "unexpected error: {err}"
    );
    assert!(!snap_out.exists(), "must not export fake mock snapshot");

    // Passing --demo explicitly still allows mock execution.
    let cli_demo = CliArgs {
        kubeconfig: Some(missing_kc),
        snapshot_out: Some(snap_out.clone()),
        demo: true,
        ..Default::default()
    };
    assert!(validate_explicit_kubeconfig(&cli_demo).is_ok());
    execute_headless_cli(&cli_demo).expect("--demo explicitly overrides missing kubeconfig");
    assert!(snap_out.exists());
}

// =========================================================================
// GUI-06: InspectorState::reset_for_key & secret zeroization
// =========================================================================

#[test]
fn gui06_inspector_reset_for_key_clears_stale_payloads_and_secrets() {
    let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
    let secret_key = make_key("dev", ResourceKindRef::pod(), Some("default"), "secret-a");
    gui.open_inspector_local(secret_key.clone(), InspectorTab::Secrets);
    gui.inspector.yaml = "kind: Secret\ndata:\n  token: abc\n".to_owned();
    gui.inspector.yaml_draft = "edited".to_owned();
    gui.inspector.yaml_editing = true;
    gui.inspector.raw_json = Some(serde_json::json!({"kind": "Secret"}));
    gui.inspector
        .decoded_secrets
        .insert("token".to_owned(), "super-secret-value".to_owned());
    gui.inspector.secrets_revealed = true;
    gui.inspector.sa_kubeconfig_yaml = Some("apiVersion: v1\nkind: Config".to_owned());
    gui.inspector.used_by.push(secret_key);

    // Switch to Deployment B: every stale field must be cleared before fetch completes.
    let deploy_key = make_key(
        "dev",
        ResourceKindRef::deployment(),
        Some("default"),
        "payments-api",
    );
    gui.open_inspector_local(deploy_key.clone(), InspectorTab::Form);

    assert_eq!(gui.inspector.key.as_ref(), Some(&deploy_key));
    assert!(gui.inspector.yaml.is_empty());
    assert!(gui.inspector.yaml_draft.is_empty());
    assert!(!gui.inspector.yaml_editing);
    assert!(gui.inspector.raw_json.is_none());
    assert!(gui.inspector.decoded_secrets.is_empty());
    assert!(gui.inspector.secret_rows.is_empty());
    assert!(!gui.inspector.secrets_revealed);
    assert!(gui.inspector.sa_kubeconfig_yaml.is_none());
    assert!(gui.inspector.used_by.is_empty());
}

// =========================================================================
// GUI-07: Cross-cluster & EgoMap isolation, PromQL cluster routing, 409 scope
// =========================================================================

#[test]
fn gui07_egomap_promql_audit_and_409_conflict_scoping() {
    let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
    let c_a = ClusterId::from("cluster-a");
    let c_b = ClusterId::from("cluster-b");
    gui.select_cluster_local(c_a.clone());

    // Seed full cluster topology on cluster-a
    let full_graph = TopologyGraph {
        cluster_id: c_a.clone(),
        layout: TopologyLayoutKind::Architecture,
        effective_layout: TopologyLayoutKind::Architecture,
        nodes: vec![
            make_topo_node(
                "n1",
                make_key(
                    "cluster-a",
                    ResourceKindRef::deployment(),
                    Some("default"),
                    "a",
                ),
            ),
            make_topo_node(
                "n2",
                make_key(
                    "cluster-a",
                    ResourceKindRef::service(),
                    Some("default"),
                    "b",
                ),
            ),
        ],
        ..Default::default()
    };
    gui.apply_core_event(CoreEvent::TopologyReady(full_graph));
    assert_eq!(gui.clusters[&c_a].topology.as_ref().unwrap().nodes.len(), 2);

    // EgoMap result for Inspector must NOT overwrite cs.topology!
    let key_a = make_key(
        "cluster-a",
        ResourceKindRef::pod(),
        Some("default"),
        "pod-1",
    );
    gui.open_inspector_local(key_a.clone(), InspectorTab::EgoMap);
    gui.pending_ego_map_key = Some(key_a.clone());
    let ego_graph = TopologyGraph {
        cluster_id: c_a.clone(),
        nodes: vec![make_topo_node("ego", key_a.clone())],
        ..Default::default()
    };
    gui.apply_core_event(CoreEvent::TopologyReady(ego_graph));
    assert_eq!(
        gui.clusters[&c_a].topology.as_ref().unwrap().nodes.len(),
        2,
        "full cluster topology must remain intact"
    );
    assert_eq!(
        gui.inspector.ego_graph.as_ref().unwrap().nodes.len(),
        1,
        "inspector ego_graph must receive the ego subgraph"
    );

    // PromQlQueryReady routes to originating cluster even after switching to cluster-b
    gui.pending_promql_cluster = Some(c_a.clone());
    gui.select_cluster_local(c_b.clone());
    gui.apply_core_event(CoreEvent::PromQlQueryReady(PromQlQueryResult {
        cluster_id: c_a.clone(),
        query: "up".to_owned(),
        ..Default::default()
    }));
    assert!(
        gui.clusters
            .get(&c_a)
            .and_then(|c| c.promql_result.as_ref())
            .is_some()
    );
    assert!(
        gui.clusters
            .get(&c_b)
            .and_then(|c| c.promql_result.as_ref())
            .is_none(),
        "PromQL result for cluster-a must not contaminate cluster-b"
    );

    // Unrelated 409 error when no ApplyYaml is pending must NOT hijack Inspector into Diff
    gui.inspector.open = true;
    gui.inspector.key = Some(key_a.clone());
    gui.inspector.tab = InspectorTab::Overview;
    gui.inspector.yaml_draft = "kind: Pod\n".to_owned();
    gui.pending_apply_yaml_key = None;
    gui.apply_core_event(CoreEvent::Error(AppError::new(
        ErrorKind::Conflict,
        "409 conflict from unrelated helm call",
    )));
    assert!(gui.inspector.conflict_merge.is_none());
    assert_eq!(gui.inspector.tab, InspectorTab::Overview);

    // Scoped ApplyYaml 409 error triggers conflict_merge AND schedules pending_conflict_refetch
    gui.pending_apply_yaml_key = Some(key_a.clone());
    gui.apply_core_event(CoreEvent::Error(AppError::new(
        ErrorKind::Conflict,
        "409 Conflict: resourceVersion mismatch",
    )));
    assert!(gui.inspector.conflict_merge.is_some());
    assert_eq!(gui.pending_conflict_refetch, Some(key_a));
    assert_eq!(gui.inspector.tab, InspectorTab::Diff);
}

// =========================================================================
// GUI-08 & GUI-09: Memory caps, cluster pruning, log 64 MiB budget, AI coalescing
// =========================================================================

#[test]
fn gui08_workspace_tabs_sync_selected_clusters_and_monotonic_ids() {
    let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
    let c1 = ClusterId::from("dev-1");
    let c2 = ClusterId::from("staging-2");
    gui.select_cluster_local(c1.clone());
    gui.sync_active_tab();

    gui.open_new_workspace_tab();
    let tab2_id = gui.active_tab_id.clone();
    gui.select_cluster_local(c2.clone());
    gui.sync_active_tab();

    // Selecting tab 1 must update BOTH active_cluster AND selected_clusters
    gui.select_workspace_tab("tab-1");
    assert_eq!(gui.active_cluster, Some(c1.clone()));
    assert_eq!(gui.selected_clusters, vec![c1.clone()]);

    // Selecting tab 2 and closing it must restore tab 1's active_cluster AND selected_clusters
    gui.select_workspace_tab(&tab2_id);
    assert_eq!(gui.selected_clusters, vec![c2]);
    gui.close_workspace_tab(&tab2_id);
    assert_eq!(gui.active_cluster, Some(c1.clone()));
    assert_eq!(gui.selected_clusters, vec![c1]);

    // Deleting tab 2 and opening a new tab must NEVER reuse tab2_id (`GUI-17`)
    gui.open_new_workspace_tab();
    assert_ne!(gui.active_tab_id, tab2_id);

    // Workspace tabs stay bounded at MAX_WORKSPACE_TABS (`GUI-09`)
    for _ in 0..(MAX_WORKSPACE_TABS + 10) {
        gui.open_new_workspace_tab();
    }
    assert_eq!(gui.workspace_tabs.len(), MAX_WORKSPACE_TABS);
}

#[test]
fn gui09_catalog_pruning_disconnect_cache_clear_timeline_log_bytes_and_ai_caps() {
    let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
    let c1 = ClusterId::from("dev-1");
    let c2 = ClusterId::from("old-2");
    gui.apply_core_event(CoreEvent::CatalogUpdated(vec![
        ClusterCatalogEntry {
            cluster_id: c1.clone(),
            context_name: "dev-1".to_owned(),
            is_current_context: true,
            ..Default::default()
        },
        ClusterCatalogEntry {
            cluster_id: c2.clone(),
            context_name: "old-2".to_owned(),
            ..Default::default()
        },
    ]));
    assert!(gui.clusters.contains_key(&c2));

    // Seed heavy cache on c1 then disconnect -> caches cleared
    gui.apply_core_event(CoreEvent::ResourceBatch {
        cluster_id: c1.clone(),
        kind: ResourceKindRef::pod(),
        is_reset: true,
        upserts: vec![ResourceRecord {
            key: make_key("dev-1", ResourceKindRef::pod(), Some("default"), "p1"),
            ..Default::default()
        }],
        deletes: Vec::new(),
    });
    assert!(!gui.clusters[&c1].resources_by_kind.is_empty());
    gui.apply_core_event(CoreEvent::ClusterStateChanged {
        cluster_id: c1.clone(),
        state: ClusterConnectionState::Disconnected,
        version: None,
    });
    assert!(gui.clusters[&c1].resources_by_kind.is_empty());

    // Prune removed cluster old-2 on CatalogUpdated
    gui.apply_core_event(CoreEvent::CatalogUpdated(vec![ClusterCatalogEntry {
        cluster_id: c1.clone(),
        context_name: "dev-1".to_owned(),
        is_current_context: true,
        ..Default::default()
    }]));
    assert!(!gui.clusters.contains_key(&c2));

    // Timeline cap & index rebuild
    let many_entries: Vec<ChangeTimelineEntry> = (0..(MAX_TIMELINE_ENTRIES + 250))
        .map(|i| ChangeTimelineEntry {
            id: format!("ev-{i}"),
            cluster_id: c1.clone(),
            namespace: Some("default".to_owned()),
            target_uid: None,
            target_name: format!("pod-{i}"),
            kind: ChangeTimelineKind::KubernetesEvent,
            timestamp_epoch_ms: 1_735_000_000_000 + i as i64,
            summary: "ok".to_owned(),
            detail: None,
            health: HealthLevel::Healthy,
        })
        .collect();
    gui.apply_core_event(CoreEvent::TimelineReady {
        cluster_id: c1.clone(),
        entries: many_entries,
    });
    assert_eq!(
        gui.clusters[&c1].timeline_entries.len(),
        MAX_TIMELINE_ENTRIES
    );
    assert_eq!(
        gui.clusters[&c1].timeline_uid_index.len(),
        MAX_TIMELINE_ENTRIES
    );

    // Log 64 MiB byte cap: push 20 lines of 4 MiB each (= 80 MiB raw + 80 MiB plain = 160 MiB)
    let big_payload = "x".repeat(4 * 1024 * 1024);
    for seq in 0..20u64 {
        gui.apply_core_event(CoreEvent::LogChunkReceived(LogChunk {
            stream_id: LogStreamId::new("logs:dev-1:big"),
            active_pod_count: 1,
            total_matching_pods: 1,
            notices: Vec::new(),
            terminated_pods: Vec::new(),
            lines: vec![LogLine {
                seq,
                timestamp_rfc3339: None,
                pod_name: "big".into(),
                container_name: "app".into(),
                pod_color_index: 0,
                raw_text: None,
                plain_text: big_payload.clone(),
                severity: LogSeverity::Info,
                is_json: false,
                pod_terminated: false,
                spans: Vec::new(),
                trace_id: None,
                span_id: None,
                json_level: None,
            }],
        }));
    }
    assert!(
        gui.logs.total_bytes <= MAX_LOG_RING_BYTES,
        "log ring total_bytes {} exceeded 64 MiB cap",
        gui.logs.total_bytes
    );
    assert!(gui.logs.lines.len() < 20);

    // AI TextDelta coalescing & caps
    for token in ["Hello", " ", "world", "!"] {
        gui.apply_core_event(CoreEvent::AiEvent(Box::new(AiEvent::TextDelta {
            session_id: clustivo_types::AiSessionId::new("s1"),
            text: token.to_owned(),
        })));
    }
    assert_eq!(gui.ai_messages.len(), 1);
    assert_eq!(
        gui.ai_messages[0],
        ("assistant".to_owned(), "Hello world!".to_owned())
    );

    for i in 0..(MAX_AI_MESSAGES + 30) {
        gui.push_ai_message("user", format!("msg-{i}"));
    }
    assert_eq!(gui.ai_messages.len(), MAX_AI_MESSAGES);

    for i in 0..(MAX_AI_TOOL_NOTICES + 20) {
        gui.apply_core_event(CoreEvent::AiEvent(Box::new(AiEvent::ToolCallNotice {
            session_id: clustivo_types::AiSessionId::new("s1"),
            tool_name: "get_pod".to_owned(),
            summary: format!("call-{i}"),
        })));
    }
    assert_eq!(gui.ai_tool_notices.len(), MAX_AI_TOOL_NOTICES);

    for i in 0..(MAX_AI_PENDING_PROPOSALS + 15) {
        gui.apply_core_event(CoreEvent::AiEvent(Box::new(AiEvent::ApprovalRequired(
            AiActionProposal {
                proposal_id: format!("prop-{i}"),
                title: "Scale".to_owned(),
                description: "Scale up".to_owned(),
                ..Default::default()
            },
        ))));
    }
    assert_eq!(gui.ai_pending_proposals.len(), MAX_AI_PENDING_PROPOSALS);

    // Stopped port-forwards capped at MAX_STOPPED_PORT_FORWARDS
    for i in 0..(MAX_STOPPED_PORT_FORWARDS + 15) {
        let id = PortForwardId::new(format!("pf:dev-1:default:svc-{i}"));
        gui.apply_core_event(CoreEvent::PortForwardUpdated(Box::new(PortForwardStatus {
            spec: PortForwardSpec {
                id,
                cluster_id: c1.clone(),
                namespace: "default".to_owned(),
                target: PortForwardTarget::Pod {
                    name: format!("pod-{i}"),
                    remote_port: 8080,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 8080,
                friendly_alias: None,
                auto_reconnect: false,
                allow_non_loopback: false,
            },
            bound_local_port: 8080,
            resolved_pod_name: None,
            state: PortForwardState::Stopped,
            active_connections: 0,
            total_connections: 0,
            failed_dials: 0,
            bytes_in: 0,
            bytes_out: 0,
            rx_bytes_per_sec: 0,
            tx_bytes_per_sec: 0,
            last_error: None,
            started_at_epoch_ms: 1_000 + i as i64,
        })));
    }
    assert_eq!(gui.port_forwards.len(), MAX_STOPPED_PORT_FORWARDS);

    // Minimized drawers capped at MAX_MINIMIZED_DRAWERS
    for i in 0..(MAX_MINIMIZED_DRAWERS + 5) {
        let k = make_key(
            "dev-1",
            ResourceKindRef::pod(),
            Some("default"),
            &format!("p-{i}"),
        );
        gui.open_inspector_local(k, InspectorTab::Overview);
        assert!(gui.minimize_inspector_to_dock());
    }
    assert_eq!(gui.minimized_drawers.len(), MAX_MINIMIZED_DRAWERS);
}

// =========================================================================
// GUI-13 & GUI-27: Localized sub-tabs / heatmap selectors & ellipsis parity
// =========================================================================

#[test]
fn gui13_and_gui27_localized_enum_labels_and_ellipsis_consistency() {
    for tab in SettingsSubTab::ALL {
        assert!(!tab.label_for(Language::En).is_empty());
        assert!(!tab.label_for(Language::Vi).is_empty());
    }
    assert_ne!(
        SettingsSubTab::Safety.label_for(Language::En),
        SettingsSubTab::Safety.label_for(Language::Vi)
    );
    for g in HeatmapGroupBy::ALL {
        assert!(!g.label_for(Language::En).is_empty());
        assert!(!g.label_for(Language::Vi).is_empty());
    }
    for c in HeatmapColorBy::ALL {
        assert!(!c.label_for(Language::En).is_empty());
        assert!(!c.label_for(Language::Vi).is_empty());
    }
    assert!(!tr(Language::En, "update.checking").contains("..."));
    assert!(tr(Language::En, "update.checking").contains('…'));
    assert!(tr(Language::Vi, "update.checking").contains('…'));
    assert_ne!(
        tr(Language::En, "update.updater_title"),
        tr(Language::Vi, "update.updater_title")
    );
}

// =========================================================================
// GUI-15: Cluster-scoped count_for_kind & node_cpu_bar / node_mem_bar / kind sort
// =========================================================================

#[test]
fn gui15_count_for_kind_preserves_cluster_scoped_and_node_bar_sorting() {
    let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
    let cid = ClusterId::from("dev");
    gui.select_cluster_local(cid.clone());
    gui.set_namespace_scope(NamespaceScope::Named("payments".to_owned()));

    let node_low = ResourceRecord {
        key: make_key("dev", ResourceKindRef::node(), None, "node-a"),
        cpu_usage_m: Some(500),
        cpu_limit_m: Some(4000),
        mem_usage_bytes: Some(2 * 1024 * 1024 * 1024),
        mem_limit_bytes: Some(8 * 1024 * 1024 * 1024),
        ..Default::default()
    };
    let node_high = ResourceRecord {
        key: make_key("dev", ResourceKindRef::node(), None, "node-b"),
        cpu_usage_m: Some(3600),
        cpu_limit_m: Some(4000),
        mem_usage_bytes: Some(7 * 1024 * 1024 * 1024),
        mem_limit_bytes: Some(8 * 1024 * 1024 * 1024),
        ..Default::default()
    };
    gui.apply_core_event(CoreEvent::ResourceBatch {
        cluster_id: cid,
        kind: ResourceKindRef::node(),
        is_reset: true,
        upserts: vec![node_low, node_high],
        deletes: Vec::new(),
    });

    // Cluster-scoped Node count must NOT be 0 under NamespaceScope::Named("payments")
    assert_eq!(gui.count_for_kind(&ResourceKindRef::node()), 2);

    // Sort descending by node_cpu_bar puts node-b (90%) before node-a (12.5%)
    gui.active_kind = ResourceKindRef::node();
    gui.sort_column = "node_cpu_bar".to_owned();
    gui.sort_dir = TableSortDir::Descending;
    let rows = gui.filtered_resources(1_735_000_000_000);
    assert_eq!(rows[0].record.key.name, "node-b");
    assert_eq!(rows[1].record.key.name, "node-a");

    // Sort ascending by node_mem_bar puts node-a (25%) before node-b (87.5%)
    gui.sort_column = "node_mem_bar".to_owned();
    gui.sort_dir = TableSortDir::Ascending;
    let rows_mem = gui.filtered_resources(1_735_000_000_000);
    assert_eq!(rows_mem[0].record.key.name, "node-a");
    assert_eq!(rows_mem[1].record.key.name, "node-b");

    // Sort descending by node_disk_bar puts higher disk utilization first (node-b 85% > node-a 40%)
    let gib = 1024_u64 * 1024 * 1024;
    gui.apply_core_event(CoreEvent::KubeletNodeStatsReady(Box::new(
        clustivo_types::KubeletNodeStats {
            cluster_id: ClusterId::from("dev"),
            node_name: "node-a".to_owned(),
            fs_used_bytes: 40 * gib,
            fs_capacity_bytes: 100 * gib,
            fs_available_bytes: 60 * gib,
            ..clustivo_types::KubeletNodeStats::default()
        },
    )));
    gui.apply_core_event(CoreEvent::KubeletNodeStatsReady(Box::new(
        clustivo_types::KubeletNodeStats {
            cluster_id: ClusterId::from("dev"),
            node_name: "node-b".to_owned(),
            fs_used_bytes: 85 * gib,
            fs_capacity_bytes: 100 * gib,
            fs_available_bytes: 15 * gib,
            ..clustivo_types::KubeletNodeStats::default()
        },
    )));
    gui.sort_column = "node_disk_bar".to_owned();
    gui.sort_dir = TableSortDir::Descending;
    let rows_disk = gui.filtered_resources(1_735_000_000_000);
    assert_eq!(rows_disk[0].record.key.name, "node-b");
    assert_eq!(rows_disk[1].record.key.name, "node-a");

    // Sort by "kind" in :all sweep mode
    gui.sweep_all.active = true;
    gui.sweep_all.result = Some(clustivo_types::SweepAllResult {
        records: vec![
            ResourceRecord {
                key: make_key("dev", ResourceKindRef::service(), Some("payments"), "z-svc"),
                ..Default::default()
            },
            ResourceRecord {
                key: make_key(
                    "dev",
                    ResourceKindRef::deployment(),
                    Some("payments"),
                    "a-dep",
                ),
                ..Default::default()
            },
        ],
        scanned_kinds: 2,
        truncated: false,
    });
    gui.sort_column = "kind".to_owned();
    gui.sort_dir = TableSortDir::Ascending;
    let sweep_rows = gui.filtered_resources(1_735_000_000_000);
    assert_eq!(sweep_rows[0].record.key.kind.kind, "Deployment");
    assert_eq!(sweep_rows[1].record.key.kind.kind, "Service");
}

// =========================================================================
// GUI-19: Form <-> YAML empty deletion, Ingress service_name & YAML escaping
// =========================================================================

#[test]
fn gui19_form_to_yaml_deletes_last_env_selector_persists_ingress_svc_and_escapes() {
    // 1. Removing last env var from Deployment rewrites `env: []`
    let deploy_yaml = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.25\n          env:\n            - name: OLD_VAR\n              value: \"123\"\n";
    let form_empty_env = StructuredResourceForm::Deployment {
        replicas: 2,
        container_name: "app".to_owned(),
        image: "nginx:1.25".to_owned(),
        container_port: "80".to_owned(),
        env_pairs: Vec::new(),
    };
    let updated_deploy = apply_form_to_yaml(deploy_yaml, &form_empty_env);
    assert!(!updated_deploy.contains("OLD_VAR"));
    assert!(updated_deploy.contains("env: []"));

    // 2. Removing last selector from Service rewrites `selector: {}`
    let svc_yaml = "apiVersion: v1\nkind: Service\nmetadata:\n  name: api\nspec:\n  type: ClusterIP\n  selector:\n    app: old\n  ports:\n    - port: 80\n      targetPort: 8080\n";
    let form_empty_sel = StructuredResourceForm::Service {
        service_type: "ClusterIP".to_owned(),
        port: "80".to_owned(),
        target_port: "8080".to_owned(),
        selector_pairs: Vec::new(),
    };
    let updated_svc = apply_form_to_yaml(svc_yaml, &form_empty_sel);
    assert!(!updated_svc.contains("app: old"));
    assert!(updated_svc.contains("selector: {}"));

    // 3. Ingress persists `service_name` into backend.service.name without clobbering metadata.name
    let ing_yaml = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: main-ing\nspec:\n  ingressClassName: nginx\n  rules:\n    - host: old.example.com\n      http:\n        paths:\n          - path: /\n            backend:\n              service:\n                name: old-svc\n                port:\n                  number: 80\n";
    let ing_form = StructuredResourceForm::Ingress {
        ingress_class: "traefik".to_owned(),
        host: "api.example.com".to_owned(),
        path: "/v2".to_owned(),
        service_name: "payments-v2".to_owned(),
        service_port: "8080".to_owned(),
    };
    let updated_ing = apply_form_to_yaml(ing_yaml, &ing_form);
    assert!(updated_ing.contains("name: main-ing"));
    assert!(updated_ing.contains("name: payments-v2"));
    assert!(!updated_ing.contains("old-svc"));
    let reparsed = parse_yaml_to_form(&updated_ing, "Ingress", None);
    if let StructuredResourceForm::Ingress { service_name, .. } = reparsed {
        assert_eq!(service_name, "payments-v2");
    } else {
        panic!("expected Ingress form");
    }

    // 4. Special characters (\, \n, #, {, [) are safely double-quoted without YAML injection
    let cm_form = StructuredResourceForm::ConfigMap {
        data_entries: vec![(
            "DANGEROUS".to_owned(),
            "line1\ninjected: true # comment \\ [a, b]".to_owned(),
        )],
    };
    let updated_cm = apply_form_to_yaml("", &cm_form);
    assert!(
        !updated_cm.contains("\ninjected: true"),
        "newline must be escaped inside quotes, never creating a new YAML key"
    );
    assert!(updated_cm.contains("\\n"));
    assert!(updated_cm.contains("\\\\"));
}

// =========================================================================
// GUI-24: RFC 3339 timezone offsets & checked arithmetic
// =========================================================================

#[test]
fn gui24_parse_log_timestamp_applies_rfc3339_offsets_and_rejects_overflow() {
    let utc = parse_log_timestamp_epoch_ms("2026-12-19T12:00:00.250Z").expect("UTC");
    let plus_7 = parse_log_timestamp_epoch_ms("2026-12-19T19:00:00.250+07:00").expect("+07:00");
    let minus_5 = parse_log_timestamp_epoch_ms("2026-12-19T07:00:00.250-05:00").expect("-05:00");
    assert_eq!(utc, plus_7, "+07:00 offset must convert accurately to UTC");
    assert_eq!(utc, minus_5, "-05:00 offset must convert accurately to UTC");

    // Overflowing / invalid timestamps must return None (never panic or wrap)
    assert!(parse_log_timestamp_epoch_ms("99999999999999-01-01T00:00:00Z").is_none());
    assert!(parse_log_timestamp_epoch_ms("2026-12-19T12:00:00+25:00").is_none());
    assert!(parse_log_timestamp_epoch_ms("2026-12-19T12:00:00+07:99").is_none());
}

// =========================================================================
// F-18: Headless Application Error Logs & Diagnostics state tests
//       (runs under BOTH default `rune-ui` and `--no-default-features`)
// =========================================================================

fn make_error_log(
    id: u64,
    ts: i64,
    severity: clustivo_types::AppErrorSeverity,
    source: clustivo_types::AppErrorSource,
    message: &str,
    detail: Option<&str>,
) -> clustivo_types::AppErrorLogEntry {
    clustivo_types::AppErrorLogEntry {
        id,
        timestamp_epoch_ms: ts,
        severity,
        source,
        target: "clustivo_k8s::watch".to_owned(),
        error_kind: None,
        error_code: Some("K8S_WATCH_403".to_owned()),
        os_errno: None,
        cluster_id: Some(ClusterId::from("prod-us-east")),
        message: message.to_owned(),
        detail: detail.map(str::to_owned),
        callsite: Some("crates/clustivo-k8s/src/watch.rs:42".to_owned()),
        thread_name: Some("tokio-worker".to_owned()),
        span_trace: vec!["watch_pods".to_owned()],
        session_id: Some("gui-100-abc123".to_owned()),
        app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        schema_version: Some(clustivo_platform::LATEST_SCHEMA_VERSION),
        origin: clustivo_types::AppErrorLogOrigin::Live,
        occurrence_count: 1,
        first_seen_epoch_ms: Some(ts),
        last_seen_epoch_ms: Some(ts),
    }
}

#[test]
fn f18_error_logs_burst_collapse_synthetic_ids_and_unread_badge() {
    use clustivo_gui::state::ActiveView;
    use clustivo_types::{AppErrorSeverity, AppErrorSource};

    let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
    assert_eq!(state.active_view, ActiveView::Workloads);
    assert_eq!(state.unread_error_count, 0);

    // 1. Synthetic ID uniqueness when id == 0 or colliding across sources
    state.push_app_error_log(make_error_log(
        0,
        1_750_000_000_000,
        AppErrorSeverity::Error,
        AppErrorSource::K8s,
        "watch forbidden on pods",
        Some("sample-1"),
    ));
    state.push_app_error_log(make_error_log(
        0,
        1_750_000_001_000,
        AppErrorSeverity::Warn,
        AppErrorSource::Helm,
        "helm release checksum mismatch",
        None,
    ));
    assert_eq!(state.app_error_logs.len(), 2);
    let ids: Vec<u64> = state.app_error_logs.iter().map(|e| e.id).collect();
    assert_ne!(ids[0], ids[1]);
    assert!(ids.iter().all(|id| (id & (1_u64 << 63)) != 0));
    // Only Error/Panic increments unread_error_count (Warn does not)
    assert_eq!(state.unread_error_count, 1);

    // 2. Burst collapse within 60s increments occurrence_count (x2, x3) and preserves first_seen
    state.push_app_error_log(make_error_log(
        0,
        1_750_000_015_000,
        AppErrorSeverity::Error,
        AppErrorSource::K8s,
        "watch forbidden on pods",
        Some("sample-2"),
    ));
    state.push_app_error_log(make_error_log(
        0,
        1_750_000_030_000,
        AppErrorSeverity::Error,
        AppErrorSource::K8s,
        "watch forbidden on pods",
        Some("sample-3"),
    ));
    let burst = state
        .app_error_logs
        .iter()
        .find(|e| e.message == "watch forbidden on pods")
        .expect("collapsed burst entry");
    assert_eq!(burst.occurrence_count, 3);
    assert_eq!(burst.first_seen_epoch_ms, Some(1_750_000_000_000));
    assert_eq!(burst.last_seen_epoch_ms, Some(1_750_000_030_000));
    assert_eq!(state.unread_error_count, 3);

    // 3. k9s `:errors` and `:errlog` route to ActiveView::ErrorLogs, reset unread_error_count,
    //    and return CoreCommand::ListAppErrorLogs
    let cmds = state.execute_k9s_command(":errors").expect(":errors");
    assert_eq!(state.active_view, ActiveView::ErrorLogs);
    assert_eq!(state.unread_error_count, 0);
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::ListAppErrorLogs { .. }))
    );

    // While on ErrorLogs view, new errors do NOT increment unread_error_count
    state.push_app_error_log(make_error_log(
        0,
        1_750_000_200_000,
        AppErrorSeverity::Panic,
        AppErrorSource::Panic,
        "panic in parser",
        None,
    ));
    assert_eq!(state.unread_error_count, 0);

    // `:errlog` and `:diagnostics` aliases also work
    state.active_view = ActiveView::Pulse;
    let cmds2 = state.execute_k9s_command(":errlog").expect(":errlog");
    assert_eq!(state.active_view, ActiveView::ErrorLogs);
    assert!(
        cmds2
            .iter()
            .any(|c| matches!(c, CoreCommand::ListAppErrorLogs { .. }))
    );
    state.active_view = ActiveView::Pulse;
    let _ = state
        .execute_k9s_command(":diagnostics")
        .expect(":diagnostics");
    assert_eq!(state.active_view, ActiveView::ErrorLogs);

    // 4. Workspace state JSON round-trip preserves ActiveView::ErrorLogs ("error_logs")
    state.sync_active_tab();
    let json = state.export_workspace_state_json();
    assert!(json.contains("\"error_logs\""));
    let mut restored = GuiState::new(PlatformProfile::default(), AppConfig::default());
    assert!(restored.restore_workspace_state_json(&json));
    assert_eq!(restored.workspace_tabs[0].view, ActiveView::ErrorLogs);
}

#[test]
fn f18_error_logs_clear_watermark_ring_drain_and_modal_gate() {
    use clustivo_types::{AppErrorSeverity, AppErrorSource};

    let mut state = GuiState::new(PlatformProfile::default(), AppConfig::default());
    let ring = clustivo_platform::DiagnosticRingBuffer::with_capacity(16);

    let _ = ring.record_entry(make_error_log(
        0,
        1_750_000_010_000,
        AppErrorSeverity::Error,
        AppErrorSource::K8s,
        "stale error before clear",
        None,
    ));
    assert!(state.drain_live_diagnostics_from(&ring));
    assert_eq!(state.app_error_logs.len(), 1);
    assert_eq!(state.unread_error_count, 1);

    // Detail modal marks has_any_modal_open() == true
    assert!(!state.has_any_modal_open());
    state.selected_app_error_id = Some(state.app_error_logs[0].id);
    state.app_error_detail_modal_open = true;
    assert!(state.has_any_modal_open());

    // ClearAppErrorLogs event sets watermark, clears list, closes detail modal & resets unread
    state.apply_core_event(CoreEvent::AppErrorLogsCleared {
        deleted_rows: 1,
        cleared_at_epoch_ms: 1_750_000_050_000,
    });
    assert!(state.app_error_logs.is_empty());
    assert_eq!(state.unread_error_count, 0);
    assert!(!state.app_error_detail_modal_open);
    assert!(!state.has_any_modal_open());
    assert_eq!(state.app_errors_cleared_after_ms, Some(1_750_000_050_000));

    // Older entries arriving via ring or AppErrorLogsLoaded are suppressed by watermark
    let _ = ring.record_entry(make_error_log(
        0,
        1_750_000_040_000,
        AppErrorSeverity::Error,
        AppErrorSource::K8s,
        "resurrected old error",
        None,
    ));
    assert!(!state.drain_live_diagnostics_from(&ring));
    assert!(state.app_error_logs.is_empty());

    state.apply_core_event(CoreEvent::AppErrorLogsLoaded {
        entries: vec![make_error_log(
            99,
            1_750_000_045_000,
            AppErrorSeverity::Error,
            AppErrorSource::Helm,
            "old sqlite entry",
            None,
        )],
        total_stored: 1,
        log_file_path: "/tmp/clustivo.log".to_owned(),
    });
    assert!(state.app_error_logs.is_empty());

    // Newer entries strictly after watermark ARE accepted
    let _ = ring.record_entry(make_error_log(
        0,
        1_750_000_060_000,
        AppErrorSeverity::Error,
        AppErrorSource::Terminal,
        "fresh post-clear error",
        None,
    ));
    assert!(state.drain_live_diagnostics_from(&ring));
    assert_eq!(state.app_error_logs.len(), 1);
    assert_eq!(state.app_error_logs[0].message, "fresh post-clear error");
}

// =========================================================================
// `rune-ui` feature tests: Host, Keyboard Capture, RBAC, Base64, Preview
// =========================================================================

#[cfg(feature = "rune-ui")]
mod rune_ui_tests {
    use super::*;
    use clustivo_gui::host::{
        apply_action_local, apply_action_local_with_io, encode_key_event_to_tty, handle_key_capture,
    };
    use clustivo_gui::preview::{build_mock_preview_state, validate_preview_scene};
    use clustivo_gui::state::{
        ActiveView, BottomDockTab, ConfirmActionKind, GuiAction, GuiToastLevel, TaskSlot,
    };
    use clustivo_gui::task_manager::SpawnPolicy;
    use clustivo_types::{
        ContainerFileContent, RbacEffectiveSummary, ResourceCategory, TerminalSessionId,
    };
    use rune::{Key, KeyEvent, Runtime};

    fn with_tx<F: FnOnce(&mut GuiState, &mut rune::Tx)>(state: GuiState, f: F) -> GuiState {
        let mut rt = Runtime::new(
            state,
            clustivo_gui::view_gui,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);
        let mut cell = Some(f);
        rt.update(move |st, tx| {
            if let Some(cb) = cell.take() {
                cb(st, tx);
            }
        });
        let mut extracted = GuiState::new(PlatformProfile::default(), AppConfig::default());
        rt.update(|st, _| {
            std::mem::swap(st, &mut extracted);
        });
        extracted
    }

    #[test]
    fn gui03_argo_sync_dialog_tracks_exact_clicked_object_key() {
        let mut state = build_mock_preview_state("helm_diff");
        let app2 = make_key(
            "prod-us-east",
            ResourceKindRef {
                group: "argoproj.io".to_owned(),
                version: "v1alpha1".to_owned(),
                kind: "Application".to_owned(),
                plural: "applications".to_owned(),
                namespaced: true,
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
            Some("argocd"),
            "checkout-app",
        );

        let app2_clone = app2.clone();
        state = with_tx(state, move |gui, tx| {
            let _ = apply_action_local(gui, tx, GuiAction::OpenArgoSyncDialogFor(app2_clone));
        });
        assert!(state.argo_sync_dialog_open);
        assert_eq!(state.argo_sync_target.as_ref(), Some(&app2));

        // Closing clears argo_sync_target
        state = with_tx(state, |gui, tx| {
            let _ = apply_action_local(gui, tx, GuiAction::CloseArgoSyncDialog);
        });
        assert!(!state.argo_sync_dialog_open);
        assert!(state.argo_sync_target.is_none());

        // Switching clusters clears argo_sync_target
        let app2_again = app2.clone();
        state = with_tx(state, move |gui, tx| {
            let _ = apply_action_local(gui, tx, GuiAction::OpenArgoSyncDialogFor(app2_again));
            let _ = apply_action_local(
                gui,
                tx,
                GuiAction::SelectCluster(ClusterId::from("staging-eu-west")),
            );
        });
        assert!(!state.argo_sync_dialog_open);
        assert!(state.argo_sync_target.is_none());
    }

    #[test]
    fn gui04_keyboard_capture_modal_guards_tty_esc_and_ctrl_shift_d() {
        let mut state = build_mock_preview_state("workloads");
        let key = make_key(
            "prod-us-east",
            ResourceKindRef::pod(),
            Some("default"),
            "web-1",
        );
        state.selected_key = Some(key.clone());
        state.inspector.open = false;

        // 1. Standard confirm_modal (no text input focused) still blocks bare single-key shortcuts ('y')
        state.confirm_modal = Some(clustivo_gui::state::ConfirmModalState {
            title: "Confirm".to_owned(),
            message: "Delete web-1?".to_owned(),
            action: ConfirmActionKind::DeleteResource {
                key: key.clone(),
                force: false,
            },
            requires_typed_name: None,
            typed_input: String::new(),
            is_production: false,
        });
        assert!(state.has_any_modal_open());

        let mut rt = Runtime::new(
            state,
            clustivo_gui::view_gui,
            (1280.0, 800.0),
            rune::Env::new(true, 1.0),
        );
        rt.frame(0.0);

        // 2. With no text input focused, confirm_modal blocks single-key 'y', and Esc dismisses it;
        // then Ctrl+Shift+D triggers Force Delete (force: true) and auto-focuses confirm-typed-name-input.
        rt.update(|gui, tx| {
            assert!(!tx.text_focused());
            let y_ev = KeyEvent::from(Key::Text("y".to_owned()));
            assert!(
                !handle_key_capture(gui, &y_ev, tx),
                "single-key 'y' must be blocked while confirm_modal is open"
            );
            assert!(!gui.inspector.open);

            let esc_ev = KeyEvent::from(Key::Escape);
            assert!(handle_key_capture(gui, &esc_ev, tx));
            assert!(gui.confirm_modal.is_none());

            // Ctrl+Shift+D triggers Force Delete (force: true)
            let mut force_del = KeyEvent::from(Key::Command('d'));
            force_del.mods.ctrl = true;
            force_del.mods.shift = true;
            gui.config.global_read_only = false;
            gui.config.cluster_overrides.clear();
            let dev_key = make_key(
                "dev-local",
                ResourceKindRef::pod(),
                Some("default"),
                "web-1",
            );
            gui.selected_key = Some(dev_key);
            assert!(handle_key_capture(gui, &force_del, tx));
            let modal = gui
                .confirm_modal
                .as_ref()
                .expect("force delete opens confirm modal");
            assert!(matches!(
                modal.action,
                ConfirmActionKind::DeleteResource { force: true, .. }
            ));
        });
        // Advance a frame so auto-focus on "confirm-typed-name-input" takes effect!
        rt.frame(0.0);

        // 3. While confirm-typed-name-input is auto-focused (`text_focused == true`),
        // Ctrl+Z (Undo) and Ctrl+B must NOT be hijacked (`GUI-04`).
        rt.update(|gui, tx| {
            assert!(
                tx.text_focused(),
                "opening typed confirm_modal must auto-focus confirm-typed-name-input"
            );
            let mut ctrl_z = KeyEvent::from(Key::Command('z'));
            ctrl_z.mods.ctrl = true;
            assert!(
                !handle_key_capture(gui, &ctrl_z, tx),
                "Ctrl+Z must pass through to focused text input for Undo"
            );
            assert!(!gui.error_zoom);

            let mut ctrl_b = KeyEvent::from(Key::Command('b'));
            ctrl_b.mods.ctrl = true;
            assert!(
                !handle_key_capture(gui, &ctrl_b, tx),
                "Ctrl+B must not hijack while text input is focused"
            );

            // Esc dismisses confirm_modal and blurs text focus
            let esc_ev = KeyEvent::from(Key::Escape);
            assert!(handle_key_capture(gui, &esc_ev, tx));
            assert!(gui.confirm_modal.is_none());
        });
        rt.frame(0.0);

        // 4. Esc cascade covers argo_sync_dialog_open, sidebar_flyout_group, filter_suggest_open,
        // and forwards Esc to active Terminal TTY instead of closing Inspector.
        rt.update(|gui, tx| {
            assert!(!tx.text_focused());
            let esc_ev = KeyEvent::from(Key::Escape);

            gui.argo_sync_dialog_open = true;
            assert!(handle_key_capture(gui, &esc_ev, tx));
            assert!(!gui.argo_sync_dialog_open);

            gui.sidebar_flyout_group = Some("workloads".to_owned());
            assert!(handle_key_capture(gui, &esc_ev, tx));
            assert!(gui.sidebar_flyout_group.is_none());

            gui.filter_suggest_open = true;
            assert!(handle_key_capture(gui, &esc_ev, tx));
            assert!(!gui.filter_suggest_open);

            // When Terminal is active & no modal/popover open, Esc forwards to TTY (does NOT close inspector!)
            gui.inspector.open = true;
            gui.bottom_dock_open = true;
            gui.bottom_dock_tab = BottomDockTab::Terminal;
            gui.terminal.raw_tty_mode = true;
            gui.terminal.active_session_id = Some(TerminalSessionId::new("exec:dev:web-1:app"));
            assert!(handle_key_capture(gui, &esc_ev, tx));
            assert!(
                gui.inspector.open,
                "Esc must pass to active TTY instead of closing inspector"
            );
        });
        assert!(rt.state.bottom_dock_open);
    }

    #[test]
    fn gui05_encode_key_event_to_tty_vietnamese_single_char_vs_paste() {
        for ch in ["ế", "đ", "ă", "ơ", "ư"] {
            let ev = KeyEvent::from(Key::Text(ch.to_owned()));
            let bytes = encode_key_event_to_tty(&ev).expect("encoded");
            assert_eq!(
                bytes,
                ch.as_bytes(),
                "single multi-byte Vietnamese char `{ch}` must NOT be wrapped in bracketed paste"
            );
        }

        let ime_ev = KeyEvent::from(Key::Text("tiếng Việt".to_owned()));
        let ime_bytes = encode_key_event_to_tty(&ime_ev).expect("encoded IME commit");
        assert_eq!(ime_bytes, "tiếng Việt".as_bytes());
        let paste_bytes = clustivo_gui::host::encode_bracketed_paste_tty("ls -la", true);
        assert_eq!(paste_bytes, b"\x1b[200~ls -la\x1b[201~");
    }

    #[test]
    fn gui08_k9s_commands_use_proper_task_slots_and_select_cluster_hydrates() {
        let state = build_mock_preview_state("workloads");
        let _ = with_tx(state, |gui, tx| {
            // 1. k9s `:deploy` must use ActiveTableWatch + ReplacePrevious (NOT CatalogWatch + AlwaysRun)
            let cmds = apply_action_local(gui, tx, GuiAction::ExecuteK9sCommand(":deploy".into()));
            let watch = cmds
                .iter()
                .find(|(_, _, c)| matches!(c, CoreCommand::WatchResourceKind { .. }))
                .expect("watch cmd");
            assert!(matches!(watch.0, TaskSlot::ActiveTableWatch(_)));
            assert_eq!(watch.1, SpawnPolicy::ReplacePrevious);

            // 2. SelectCluster on unconnected cluster queues full hydration (Connect + ControlPlane + RBAC + TLS + Metrics)
            let new_cid = ClusterId::from("unconnected-cluster");
            let hydrate_cmds = apply_action_local(gui, tx, GuiAction::SelectCluster(new_cid));
            assert!(
                hydrate_cmds
                    .iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::ConnectCluster { .. }))
            );
            assert!(
                hydrate_cmds
                    .iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::ProbeControlPlane { .. }))
            );
            assert!(
                hydrate_cmds
                    .iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::EvaluateRbac { .. }))
            );
            assert!(
                hydrate_cmds
                    .iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::InspectTlsCerts { .. }))
            );
            assert!(
                hydrate_cmds
                    .iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::PollMetrics { .. }))
            );
        });
    }

    #[test]
    fn gui10_rbac_and_safety_guard_gates_on_host_actions() {
        let mut state = build_mock_preview_state("workloads");
        let cid = ClusterId::from("dev-restricted");
        state.select_cluster_local(cid.clone());
        state.config.global_read_only = false;
        state.apply_core_event(CoreEvent::RbacPermissionsUpdated {
            cluster_id: cid.clone(),
            summary: RbacEffectiveSummary {
                is_cluster_admin: false,
                can_exec_pods: false,
                can_port_forward: false,
                can_read_secrets: true,
                can_mutate_workloads: false,
                ..Default::default()
            },
        });

        let key = make_key(
            "dev-restricted",
            ResourceKindRef::pod(),
            Some("default"),
            "p1",
        );
        state.open_inspector_local(key.clone(), InspectorTab::Overview);

        let _ = with_tx(state, move |gui, tx| {
            // StartQuickPortForward denied by RbacPerm::PortForward
            gui.widgets.pf_target_edit = rune::TextEdit::new("default/p1");
            let cmds = apply_action_local(gui, tx, GuiAction::StartQuickPortForward);
            assert!(cmds.is_empty());

            // LaunchSavedPortForward denied by RbacPerm::PortForward
            let pf_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::LaunchSavedPortForward(PortForwardSpec {
                    id: PortForwardId::new("pf:1"),
                    cluster_id: cid.clone(),
                    namespace: "default".to_owned(),
                    target: PortForwardTarget::Pod {
                        name: "p1".to_owned(),
                        remote_port: 8080,
                    },
                    local_host: "127.0.0.1".to_owned(),
                    local_port: 0,
                    friendly_alias: None,
                    auto_reconnect: false,
                    allow_non_loopback: false,
                }),
            );
            assert!(pf_cmds.is_empty());

            // ReadContainerFile denied by RbacPerm::ExecPods
            let file_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::ReadContainerFile {
                    path: "/etc/hosts".to_owned(),
                },
            );
            assert!(file_cmds.is_empty());

            // ToggleSecretEditMode denied when MutateWorkloads is false (even if ReadSecrets is true)
            let _ = apply_action_local(gui, tx, GuiAction::ToggleSecretEditMode);
            assert!(!gui.inspector.secret_edit_mode);

            // InsertYamlTemplate blocked in Read-Only mode
            gui.config.global_read_only = true;
            let _ = apply_action_local(
                gui,
                tx,
                GuiAction::InsertYamlTemplate("apiVersion: v1\nkind: Pod\n".to_owned()),
            );
            assert!(!gui.inspector.yaml_editing);

            // RunPluginAction & LaunchKubeshark blocked in Read-Only mode
            let plugin_cmds =
                apply_action_local(gui, tx, GuiAction::RunPluginAction("kubectl-neat".into()));
            assert!(plugin_cmds.is_empty());
            let ks_cmds = apply_action_local(gui, tx, GuiAction::LaunchKubeshark);
            assert!(ks_cmds.is_empty());
        });
    }

    #[test]
    fn gui11_toggle_log_prev_topology_ego_base64_download_and_namespace_refresh() {
        let mut state = build_mock_preview_state("topology");
        let pod_key = make_key(
            "prod-us-east",
            ResourceKindRef::pod(),
            Some("default"),
            "web-1",
        );
        state.logs.last_stream_key = Some(pod_key.clone());

        let _ = with_tx(state, move |gui, tx| {
            // 1. ToggleLogPrevious restarts StartLogStream with previous = true
            let log_cmds = apply_action_local(gui, tx, GuiAction::ToggleLogPrevious);
            assert!(gui.logs.previous);
            assert!(log_cmds.iter().any(|(_, _, c)| matches!(
                c,
                CoreCommand::StartLogStream(spec) if spec.previous
            )));

            // 2. SetTopologyEgoHops & SelectTopologyEgoCenter dispatch BuildTopology
            let ego_cmds = apply_action_local(gui, tx, GuiAction::SetTopologyEgoHops(2));
            assert!(
                ego_cmds
                    .iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::BuildTopology { ego_hops: 2, .. }))
            );
            let center_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::SelectTopologyEgoCenter(Some(pod_key.clone())),
            );
            assert!(center_cmds.iter().any(|(_, _, c)| matches!(
                c,
                CoreCommand::BuildTopology {
                    ego_center: Some(_),
                    ..
                }
            )));

            // 3. SelectNamespace while viewing Topology refreshes Topology with live bridging/ego settings
            gui.active_view = ActiveView::Topology;
            gui.topology_kind_bridging = true;
            let ns_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::SelectNamespace(NamespaceScope::Named("payments".to_owned())),
            );
            assert!(ns_cmds.iter().any(|(_, _, c)| matches!(
                c,
                CoreCommand::BuildTopology {
                    namespace: Some(ns),
                    hidden_kinds,
                    ..
                } if ns == "payments" && hidden_kinds.iter().any(|k| k == "ReplicaSet")
            )));

            // 4. DownloadContainerFile Base64-decodes binary payloads instead of exporting raw ASCII base64
            use base64::Engine as _;
            let binary_payload: Vec<u8> = vec![0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0x01];
            let encoded = base64::engine::general_purpose::STANDARD.encode(&binary_payload);
            gui.inspector.file_browser.preview = Some(ContainerFileContent {
                path: "/tmp/image.png".to_owned(),
                total_bytes: binary_payload.len() as u64,
                truncated: false,
                utf8_preview: None,
                bytes_base64: encoded,
            });
            let _ = apply_action_local(gui, tx, GuiAction::DownloadContainerFile);
            let last_toast = gui.toasts.last().expect("download toast");
            assert_eq!(last_toast.level, GuiToastLevel::Success);
            assert!(
                last_toast.message.contains("7 bytes"),
                "expected decoded 7-byte payload, got: {}",
                last_toast.message
            );
        });
    }

    #[test]
    fn gui16_ask_ai_uses_active_draft_and_fail_closed_redaction() {
        let mut state = build_mock_preview_state("workloads");
        let key = make_key("dev", ResourceKindRef::pod(), Some("default"), "my-secret");
        state.open_inspector_local(key, InspectorTab::Yaml);
        state.inspector.raw_json = Some(serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "stale-json-should-be-ignored" }
        }));
        state.inspector.yaml_editing = true;
        // Intentionally malformed YAML with a Secret password so format_resource_export errors
        // and MUST fall back to SafetyGuard::redact_yaml_secrets instead of unredacted raw_yaml.
        let malformed_secret_yaml = "apiVersion: v1\nkind: Secret\ndata:\n  password: SUPER_SECRET_PLAINTEXT_123\n  broken: [unclosed\n";
        state.widgets.yaml_editor_edit = rune::TextEdit::new(malformed_secret_yaml);

        let _ = with_tx(state, |gui, tx| {
            let _ = apply_action_local(gui, tx, GuiAction::AskAiAboutResource);
            let prompt = &gui.widgets.ai_prompt_edit.text;
            assert!(!prompt.contains("stale-json-should-be-ignored"));
            assert!(
                !prompt.contains("SUPER_SECRET_PLAINTEXT_123"),
                "AskAiAboutResource must NEVER leak unredacted secret values on parse error"
            );
            assert!(prompt.contains("[REDACTED]"));
        });
    }

    #[test]
    fn gui17_and_gui18_monotonic_proxy_ids_and_pricing_validation() {
        let state = build_mock_preview_state("settings_full");
        let _ = with_tx(state, |gui, tx| {
            let _ = apply_action_local(
                gui,
                tx,
                GuiAction::AddNetworkProxyProfile {
                    name: "p1".to_owned(),
                    url: "http://proxy1:8080".to_owned(),
                },
            );
            let _ = apply_action_local(
                gui,
                tx,
                GuiAction::AddNetworkProxyProfile {
                    name: "p2".to_owned(),
                    url: "http://proxy2:8080".to_owned(),
                },
            );
            let second_id = gui.config.network_profiles.last().unwrap().id.clone();
            // Delete the first profile and add a third — ID must never collide with second_id!
            gui.config.network_profiles.remove(0);
            let _ = apply_action_local(
                gui,
                tx,
                GuiAction::AddNetworkProxyProfile {
                    name: "p3".to_owned(),
                    url: "http://proxy3:8080".to_owned(),
                },
            );
            let third_id = gui.config.network_profiles.last().unwrap().id.clone();
            assert_ne!(third_id, second_id);

            // SavePricingSheet rejects negative, NaN, and infinity
            let orig_cpu = gui.config.pricing.cpu_per_core_hour_usd;
            for bad in ["-1.0", "NaN", "inf", "not-a-number"] {
                let _ = apply_action_local(
                    gui,
                    tx,
                    GuiAction::SavePricingSheet {
                        cpu: bad.to_owned(),
                        memory: "0.01".to_owned(),
                        gpu: "1.0".to_owned(),
                    },
                );
                assert_eq!(gui.config.pricing.cpu_per_core_hour_usd, orig_cpu);
                assert_eq!(gui.toasts.last().unwrap().level, GuiToastLevel::Error);
            }

            // Valid non-negative finite pricing succeeds
            let _ = apply_action_local(
                gui,
                tx,
                GuiAction::SavePricingSheet {
                    cpu: "0.05".to_owned(),
                    memory: "0.008".to_owned(),
                    gpu: "1.50".to_owned(),
                },
            );
            assert!((gui.config.pricing.cpu_per_core_hour_usd - 0.05).abs() < 1e-9);

            // Toast heights are evicted when toasts are dismissed (`GUI-09`)
            let tid = gui.toasts.last().unwrap().id;
            gui.widgets.toast_heights.insert(tid, 44.0);
            gui.dismiss_toast(tid);
            assert!(!gui.widgets.toast_heights.contains_key(&tid));

            // ImportWorkspacePreset with a .toml path offloads via PendingOsIo (never sync read on UI thread)
            let cmds = apply_action_local_with_io(
                gui,
                tx,
                GuiAction::ImportWorkspacePreset("/nonexistent/should-not-block.toml".to_owned()),
                true,
            );
            assert!(
                cmds.is_empty(),
                "path-based preset import should offload to PendingOsIo instead of reading synchronously"
            );
        });
    }

    #[test]
    fn gui26_validate_preview_scene_rejects_unknown_and_lists_valid_scenes() {
        assert!(validate_preview_scene("pulse").is_ok());
        assert!(validate_preview_scene("workloads").is_ok());
        assert!(validate_preview_scene("workloads-inspector").is_ok());
        assert!(validate_preview_scene("error_logs").is_ok());
        let err = validate_preview_scene("worklods").expect_err("typo must be rejected");
        assert!(err.contains("unknown screenshot scene"));
        assert!(err.contains("Valid scenes:"));
        assert!(err.contains("workloads"));
    }

    #[test]
    fn f18_error_logs_actions_keyboard_and_github_issue_dispatch() {
        use clustivo_types::DiagnosticExportFormat;

        let state = build_mock_preview_state("error_logs");
        let first_id = state
            .app_error_logs
            .first()
            .expect("seeded mock error logs")
            .id;

        let _ = with_tx(state, |gui, tx| {
            // Enter opens detail modal on selected entry
            assert!(!gui.app_error_detail_modal_open);
            let enter_ev = KeyEvent::from(Key::Enter);
            assert!(handle_key_capture(gui, &enter_ev, tx));
            assert!(gui.app_error_detail_modal_open);
            assert!(gui.has_any_modal_open());

            // Toggle raw detail expanded state
            let _ = apply_action_local(gui, tx, GuiAction::ToggleErrorLogRawDetail(first_id));
            assert!(gui.app_error_raw_detail_expanded.contains(&first_id));

            // Copy Bug Report produces redacted Markdown
            let _ = apply_action_local(gui, tx, GuiAction::CopyErrorBugReport);
            let copied = gui
                .last_clipboard_text
                .as_deref()
                .expect("bug report copied");
            assert!(copied.contains("## Clustivo Diagnostic Report"));

            // Open Prefilled GitHub Issue targets era-oss/clustivo
            let _ = apply_action_local(gui, tx, GuiAction::OpenPrefilledGithubIssue);
            let url = gui.last_opened_url.as_deref().expect("github issue url");
            assert!(url.starts_with("https://github.com/era-oss/clustivo/issues/new?title="));

            // Copy All Error Bug Reports builds bundle
            let _ = apply_action_local(gui, tx, GuiAction::CopyAllErrorBugReports);
            assert!(
                gui.last_clipboard_text
                    .as_deref()
                    .is_some_and(|b| b.contains("## Clustivo Diagnostic Bundle"))
            );

            // Export uses dedicated ErrorLogsExport slot (`T4-43`); OpenAppLogFile uses ErrorLogs
            let exp_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::ExportDiagnosticReport(DiagnosticExportFormat::Json),
            );
            assert!(exp_cmds.iter().any(|(slot, _, cmd)| {
                *slot == TaskSlot::ErrorLogsExport
                    && matches!(
                        cmd,
                        CoreCommand::ExportDiagnosticReport {
                            format: DiagnosticExportFormat::Json,
                            ..
                        }
                    )
            }));

            let open_cmds = apply_action_local(gui, tx, GuiAction::OpenAppLogFile);
            assert!(open_cmds.iter().any(|(slot, _, cmd)| {
                *slot == TaskSlot::ErrorLogs && matches!(cmd, CoreCommand::OpenAppLogFile)
            }));

            // Esc closes detail modal cleanly
            let esc_ev = KeyEvent::from(Key::Escape);
            assert!(handle_key_capture(gui, &esc_ev, tx));
            assert!(!gui.app_error_detail_modal_open);

            // ClearAppErrorLogs clears list, sets watermark, and enqueues ClearAppErrorLogs
            let clear_cmds = apply_action_local(gui, tx, GuiAction::ClearAppErrorLogs);
            assert!(gui.app_error_logs.is_empty());
            assert!(gui.app_errors_cleared_after_ms.is_some());
            assert!(clear_cmds.iter().any(|(slot, _, cmd)| {
                *slot == TaskSlot::ErrorLogs && matches!(cmd, CoreCommand::ClearAppErrorLogs { .. })
            }));
        });
    }

    #[test]
    fn wave_c1_t4_host_actions_trivy_policy_fleet_dirty_guard_logs_tty_and_operators() {
        use clustivo_gui::host::encode_key_event_to_tty_with_modes;
        use clustivo_gui::state::{DirtyYamlGuardAction, TrivyScanMode};
        use clustivo_types::NetworkTransport;

        let mut state = build_mock_preview_state("workloads");
        let pod_key = make_key(
            "prod-us-east",
            ResourceKindRef::pod(),
            Some("default"),
            "api-1",
        );
        state.selected_key = Some(pod_key.clone());

        let _ = with_tx(state, move |gui, tx| {
            // T4-03: Trivy scan defaults to `include_sbom: false` (CVE JSON)
            assert_eq!(gui.trivy_scan_mode, TrivyScanMode::CveOnly);
            let trivy_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::RunLocalTrivyScan {
                    target_image: Some("nginx:1.27".to_owned()),
                },
            );
            assert!(trivy_cmds.iter().any(|(_, _, cmd)| matches!(
                cmd,
                CoreCommand::RunTrivyScan {
                    include_sbom: false,
                    ..
                }
            )));

            // T4-04: Policy pack uses `"builtin-pss-restricted"`
            let pol_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::SetSecuritySubTab(clustivo_gui::state::SecuritySubTab::PolicySarif),
            );
            assert!(pol_cmds.iter().any(|(_, _, cmd)| matches!(
                cmd,
                CoreCommand::RunCustomPolicyPack { pack_id, .. }
                    if pack_id == "builtin-pss-restricted"
            )));

            // T4-07: `socks5h://` classified as Socks5 transport
            let _ = apply_action_local(
                gui,
                tx,
                GuiAction::AddNetworkProxyProfile {
                    name: "bastion".to_owned(),
                    url: "socks5h://127.0.0.1:1080".to_owned(),
                },
            );
            assert!(matches!(
                gui.config.network_profiles.last().map(|p| &p.transport),
                Some(NetworkTransport::Socks5 { url, .. }) if url == "socks5h://127.0.0.1:1080"
            ));

            // T4-08: RefreshFleet scopes strictly to connected clusters on FleetRefresh(cid) + RunSanitizer
            let fleet_cmds = apply_action_local(gui, tx, GuiAction::RefreshFleet);
            assert!(fleet_cmds.iter().any(|(slot, _, cmd)| {
                matches!(slot, TaskSlot::FleetRefresh(_))
                    && matches!(cmd, CoreCommand::RunSanitizer { .. })
            }));

            // T4-20: Dirty YAML close triggers inline guard instead of silently closing
            gui.open_inspector_local(pod_key.clone(), InspectorTab::Yaml);
            gui.inspector.yaml = "kind: Pod\n".to_owned();
            gui.inspector.yaml_draft = "kind: Pod\n# edited\n".to_owned();
            gui.inspector.yaml_editing = true;
            let _ = apply_action_local(gui, tx, GuiAction::CloseInspector);
            assert!(gui.inspector.open, "dirty YAML must hold inspector open");
            assert_eq!(
                gui.inspector.dirty_yaml_guard,
                Some(DirtyYamlGuardAction::CloseInspector)
            );
            let _ = apply_action_local(gui, tx, GuiAction::ConfirmDiscardDirtyYaml);
            assert!(!gui.inspector.open);

            // T4-25: ToggleLogFollow does NOT emit StopLogStream
            gui.logs.follow = true;
            gui.logs.active_stream_id = Some(LogStreamId::new("logs:prod:api"));
            let follow_cmds = apply_action_local(gui, tx, GuiAction::ToggleLogFollow);
            assert!(!gui.logs.follow);
            assert!(
                !follow_cmds
                    .iter()
                    .any(|(_, _, c)| matches!(c, CoreCommand::StopLogStream { .. }))
            );

            // T4-27: DECCKM app_cursor, Shift+Tab, and bracketed-paste sanitization
            let up_app = encode_key_event_to_tty_with_modes(&KeyEvent::from(Key::Up), false, true)
                .expect("up");
            assert_eq!(up_app, b"\x1bOA");
            let mut stab = KeyEvent::from(Key::Tab);
            stab.mods.shift = true;
            assert_eq!(
                encode_key_event_to_tty_with_modes(&stab, false, false),
                Some(b"\x1b[Z".to_vec())
            );
            let encoded = clustivo_gui::host::encode_bracketed_paste_tty("ok\x1b[201~evil", true);
            assert_eq!(encoded, b"\x1b[200~okevil\x1b[201~");

            // T4-28: OpenLocalShell allocates distinct multi-tab local:{cid}:N IDs
            let sh1 = apply_action_local(gui, tx, GuiAction::OpenLocalShell);
            let sh2 = apply_action_local(gui, tx, GuiAction::OpenLocalShell);
            assert_ne!(sh1, sh2);

            // T4-19: cert-manager renew emits ApplyYaml annotation instead of RolloutRestart
            let cert_key = make_key(
                "dev-local",
                ResourceKindRef {
                    group: "cert-manager.io".to_owned(),
                    version: "v1".to_owned(),
                    kind: "Certificate".to_owned(),
                    plural: "certificates".to_owned(),
                    namespaced: true,
                    short_names: Vec::new(),
                    category: ResourceCategory::Custom,
                },
                Some("default"),
                "tls-cert",
            );
            gui.config.global_read_only = false;
            gui.config.cluster_overrides.clear();
            let op_cmds = apply_action_local(
                gui,
                tx,
                GuiAction::RunOperatorQuickAction {
                    key: cert_key,
                    action: "renew".to_owned(),
                },
            );
            let emitted_direct = op_cmds.iter().any(|(_, _, c)| matches!(
                c,
                CoreCommand::ApplyYaml { yaml, .. } if yaml.contains("cert-manager.io/renew-requested-at")
            ));
            let queued_confirm = gui.confirm_modal.as_ref().is_some_and(|m| matches!(
                &m.action,
                ConfirmActionKind::ApplyYaml { yaml, .. } if yaml.contains("cert-manager.io/renew-requested-at")
            ));
            assert!(
                emitted_direct || queued_confirm,
                "cert-manager renew must construct ApplyYaml with cert-manager.io/renew-requested-at annotation"
            );
        });
    }
}

// =========================================================================
// Wave C1: Headless F-19, F-20, F-23 & Track 4 State / CLI / k9s Tests
// (runs under BOTH default `rune-ui` and `--no-default-features`)
// =========================================================================

#[test]
fn wave_c1_cli_daemon_and_web_server_flags_parse_and_validate() {
    use clustivo_gui::cli::{DaemonSubcommand, build_web_server_config};

    let daemon_fg = CliArgs::parse_from([
        "--daemon",
        "--daemon-socket",
        "/tmp/clustivo-test.sock",
        "--idle-timeout",
        "120",
    ])
    .expect("parse --daemon");
    assert!(daemon_fg.run_daemon);
    assert_eq!(daemon_fg.daemon_idle_timeout, Some(120));

    let daemon_status = CliArgs::parse_from(["daemon", "status", "--json"]).expect("daemon status");
    assert_eq!(
        daemon_status.daemon_subcommand,
        Some(DaemonSubcommand::Status)
    );
    assert!(daemon_status.json_output);

    let daemon_stop = CliArgs::parse_from(["daemon", "stop", "--force"]).expect("daemon stop");
    assert_eq!(daemon_stop.daemon_subcommand, Some(DaemonSubcommand::Stop));
    assert!(daemon_stop.force);

    let daemon_restart = CliArgs::parse_from(["daemon", "restart"]).expect("daemon restart");
    assert_eq!(
        daemon_restart.daemon_subcommand,
        Some(DaemonSubcommand::Restart)
    );

    let web_cli = CliArgs::parse_from([
        "--web-server",
        "--bind",
        "127.0.0.1:9090",
        "--web-oidc-header",
        "X-Auth-User",
        "--web-trusted-proxy-cidr",
        "127.0.0.1/32",
        "--web-public-host",
        "console.internal",
        "--web-read-only",
    ])
    .expect("parse --web-server");
    assert!(web_cli.web_server);
    let web_cfg = build_web_server_config(&web_cli).expect("valid loopback web config");
    assert_eq!(web_cfg.bind_address, "127.0.0.1:9090");
    assert!(web_cfg.read_only);
    assert_eq!(web_cfg.oidc_user_header.as_deref(), Some("X-Auth-User"));

    // Fail-closed remote bind without authentication
    let unsafe_remote =
        CliArgs::parse_from(["--web-server", "--bind", "0.0.0.0:8787", "--allow-remote"])
            .expect("parse unsafe remote");
    assert!(
        build_web_server_config(&unsafe_remote).is_err(),
        "--allow-remote without auth must fail closed"
    );
}

#[test]
fn wave_c1_f19_f20_f23_views_k9s_aliases_events_and_break_glass() {
    use clustivo_core::daemon::DaemonPushPayload;
    use clustivo_gui::state::{
        ActiveView, build_rightsizing_patch_yaml, derive_workload_name_from_raw_json,
        export_jsonpath_csv_safe, format_utc_hms, merge_helm_schema_field_into_yaml,
    };
    use clustivo_types::{
        AttackPathReport, BreakGlassDuration, BreakGlassUnlockState, DaemonStatusInfo,
        FederationReport, JsonPathQueryResult, JsonPathQueryRow, OptimizationPlan,
        OrphanSweepReport, PipelineHubReport, PolicyReportSummary, PvcDiskUsageRow,
        RightsizingRecommendation, RuntimeSecurityReport, TeamSyncStatusReport, WebServerState,
        YamlBlameReport,
    };

    // 1. All 49 ActiveView variants round-trip via slug & have non-empty EN+VI labels
    assert_eq!(ActiveView::ALL.len(), 49);
    for view in ActiveView::ALL {
        let slug = view.as_slug();
        assert_eq!(
            ActiveView::from_slug(slug),
            Some(view),
            "slug round-trip failed for {view:?} ({slug})"
        );
        assert!(!view.localized_label(Language::En).is_empty());
        assert!(!view.localized_label(Language::Vi).is_empty());
    }

    let mut gui = GuiState::new(PlatformProfile::default(), AppConfig::default());
    assert!(
        gui.inspector.export_neat_yaml,
        "T4-51 neat export default true"
    );
    let cid = ClusterId::from("prod-us-east");
    gui.select_cluster_local(cid.clone());

    // 2. All 16 new F-20 & F-23 k9s aliases route to exact views/modals & CoreCommands
    let alias_views = [
        (":kor", ActiveView::Orphans),
        (":orphans", ActiveView::Orphans),
        (":policies", ActiveView::PolicyReports),
        (":attackpaths", ActiveView::AttackPaths),
        (":dfpv", ActiveView::PvcDisk),
        (":pipelines", ActiveView::Pipelines),
        (":tekton", ActiveView::Pipelines),
        (":workflows", ActiveView::Pipelines),
        (":runtime-sec", ActiveView::RuntimeSecurity),
        (":falco", ActiveView::RuntimeSecurity),
        (":tetragon", ActiveView::RuntimeSecurity),
        (":federation", ActiveView::Federation),
        (":karmada", ActiveView::Federation),
        (":ocm", ActiveView::Federation),
        (":rancher-fleet", ActiveView::Federation),
        (":gitops-pr", ActiveView::GitOpsPr),
        (":optimize", ActiveView::GitOpsPr),
        (":templates-preview", ActiveView::TemplatesPreview),
        (":kustomize", ActiveView::TemplatesPreview),
        (":helm-preview", ActiveView::TemplatesPreview),
        (":sync", ActiveView::TeamSync),
        (":spaces", ActiveView::TeamSync),
        (":local-clusters", ActiveView::LocalClusters),
        (":capi", ActiveView::LocalClusters),
        (":hubble", ActiveView::Topology),
        (":flows", ActiveView::Topology),
        (":wasm", ActiveView::Settings),
        (":extensions", ActiveView::Settings),
    ];
    for (cmd, expected_view) in alias_views {
        let _ = gui.execute_k9s_command(cmd).expect(cmd);
        assert_eq!(gui.active_view, expected_view, "alias `{cmd}` mismatch");
    }

    let find_cmds = gui.execute_k9s_command(":find nginx").expect(":find");
    assert!(gui.global_search.open);
    assert!(
        find_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::GlobalSearchAcrossClusters(_)))
    );
    let _ = gui.execute_k9s_command(":intercept").expect(":intercept");
    assert!(gui.traffic_intercept_modal.open);

    let pod_key = make_key(
        "prod-us-east",
        ResourceKindRef::pod(),
        Some("default"),
        "web-1",
    );
    gui.selected_key = Some(pod_key.clone());
    let blame_cmds = gui.execute_k9s_command(":blame").expect(":blame");
    assert!(gui.inspector.blame_enabled);
    assert!(
        blame_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::ComputeYamlBlame { .. }))
    );

    // 3. F-19 Pub/Sub & F-20/F-23 CoreEvents populate state cleanly
    assert!(
        gui.apply_daemon_push_payload(DaemonPushPayload::DaemonStatus(DaemonStatusInfo {
            running: true,
            pid: Some(4242),
            ..Default::default()
        }))
    );
    assert!(gui.daemon_status.running);
    assert_eq!(gui.daemon_status.pid, Some(4242));

    assert!(
        gui.apply_daemon_push_payload(DaemonPushPayload::WebServerStatus(WebServerState {
            running: true,
            bind_address: "127.0.0.1:8787".to_owned(),
            ..Default::default()
        }))
    );
    assert!(gui.web_server_state.running);

    gui.inspector.open = true;
    gui.inspector.key = Some(pod_key.clone());
    gui.apply_core_event(CoreEvent::YamlBlameReady(Box::new(YamlBlameReport {
        key: pod_key.clone(),
        ..Default::default()
    })));
    assert!(gui.inspector.blame_report.is_some());

    gui.apply_core_event(CoreEvent::OrphanedResourcesReady(OrphanSweepReport {
        cluster_id: cid.clone(),
        ..Default::default()
    }));
    assert!(gui.clusters[&cid].orphan_report.is_some());

    gui.apply_core_event(CoreEvent::PolicyReportsReady(PolicyReportSummary {
        cluster_id: cid.clone(),
        pass_count: 10,
        ..Default::default()
    }));
    assert_eq!(
        gui.clusters[&cid]
            .policy_reports
            .as_ref()
            .unwrap()
            .pass_count,
        10
    );

    gui.apply_core_event(CoreEvent::AttackPathsReady(AttackPathReport {
        cluster_id: cid.clone(),
        ..Default::default()
    }));
    assert!(gui.clusters[&cid].attack_paths.is_some());

    gui.apply_core_event(CoreEvent::PvcDiskUsageReady(vec![PvcDiskUsageRow {
        pvc_key: pod_key.clone(),
        capacity_bytes: 1024,
        ..Default::default()
    }]));
    assert_eq!(gui.clusters[&cid].pvc_disk_usage.len(), 1);

    gui.apply_core_event(CoreEvent::PipelinesReady(PipelineHubReport {
        cluster_id: cid.clone(),
        ..Default::default()
    }));
    assert!(gui.clusters[&cid].pipelines.is_some());

    gui.apply_core_event(CoreEvent::RuntimeSecurityReady(Box::new(
        RuntimeSecurityReport {
            cluster_id: cid.clone(),
            ..Default::default()
        },
    )));
    assert!(gui.clusters[&cid].runtime_security.is_some());

    gui.apply_core_event(CoreEvent::FederationReady(FederationReport {
        hub_cluster_id: cid.clone(),
        ..Default::default()
    }));
    assert!(gui.clusters[&cid].federation.is_some());

    gui.apply_core_event(CoreEvent::OptimizationPlanReady(OptimizationPlan {
        cluster_id: cid.clone(),
        ..Default::default()
    }));
    assert!(gui.clusters[&cid].optimization_plan.is_some());

    gui.apply_core_event(CoreEvent::TeamSyncStatusUpdated(TeamSyncStatusReport {
        space_id: "team-a".to_owned(),
        revision: 3,
        action: "pulled".to_owned(),
        ..Default::default()
    }));
    assert_eq!(gui.team_sync_status.as_ref().unwrap().revision, 3);

    // 4. F-20.8 Break-Glass: unlocks per-cluster Prod RO but NEVER bypasses `global_read_only`
    gui.reference_now_ms = Some(1_000_000);
    gui.config.global_read_only = false;
    assert!(
        gui.is_read_only(Some(&cid)),
        "Prod cluster starts read-only"
    );
    gui.apply_core_event(CoreEvent::BreakGlassStateUpdated(vec![
        BreakGlassUnlockState {
            cluster_id: cid.clone(),
            cluster_name: "prod-us-east".to_owned(),
            unlocked_at_epoch_ms: 1_000_000,
            expires_at_epoch_ms: 1_900_000,
            duration: BreakGlassDuration::Minutes15,
            reason: Some("INC-42".to_owned()),
        },
    ]));
    assert!(
        !gui.is_read_only(Some(&cid)),
        "Break-Glass temporarily unlocks Prod"
    );
    gui.config.global_read_only = true;
    assert!(
        gui.is_read_only(Some(&cid)),
        "Break-Glass MUST NEVER bypass global_read_only"
    );
    gui.config.global_read_only = false;
    assert!(gui.prune_expired_break_glass(2_000_000));
    assert!(
        gui.is_read_only(Some(&cid)),
        "Expired Break-Glass relocks Prod"
    );

    // 5. Track 4 pure helpers: T4-21, T4-23, T4-26, T4-31, T4-32, T4-39, T4-45, T4-48, T4-49
    gui.inspector.yaml = "kind: Pod\nmetadata:\n  name: live\n".to_owned();
    gui.apply_core_event(CoreEvent::DryRunResult {
        cluster_id: cid.clone(),
        ok: true,
        diff_left: String::new(),
        diff_right: "kind: Pod\nmetadata:\n  name: dry\n".to_owned(),
        warnings: Vec::new(),
        error: None,
    });
    assert_eq!(
        gui.inspector.diff_left, gui.inspector.yaml,
        "T4-21 fallback"
    );

    let deploy_with_init = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  replicas: 1\n  template:\n    spec:\n      initContainers:\n        - name: init\n          image: busybox:1.36\n      containers:\n        - name: app\n          image: nginx:1.25\n";
    let patched = apply_form_to_yaml(
        deploy_with_init,
        &StructuredResourceForm::Deployment {
            replicas: 3,
            container_name: "app".to_owned(),
            image: "nginx:1.27".to_owned(),
            container_port: "8080".to_owned(),
            env_pairs: Vec::new(),
        },
    );
    assert!(
        patched.contains("image: busybox:1.36"),
        "T4-23 initContainer untouched"
    );
    assert!(
        patched.contains("image: nginx:1.27"),
        "T4-23 main container updated"
    );

    let owner_json = serde_json::json!({
        "metadata": { "ownerReferences": [{ "kind": "ReplicaSet", "name": "payments-api-7b9d4f5c9b" }] }
    });
    assert_eq!(
        derive_workload_name_from_raw_json(&pod_key, Some(&owner_json)),
        "payments-api",
        "T4-26 ReplicaSet hash stripped"
    );

    let immutable_patch = build_rightsizing_patch_yaml(&RightsizingRecommendation {
        namespace: "batch".to_owned(),
        pod_name: "nightly-job-abc".to_owned(),
        suggested_cpu_request_m: 250,
        suggested_mem_request_bytes: 256 * 1024 * 1024,
        patch_yaml: None,
        ..Default::default()
    });
    assert!(
        immutable_patch.starts_with("# Immutable workload"),
        "T4-31 no fake Deployment"
    );

    assert_eq!(
        format_utc_hms(3_661_000),
        "01:01:01 UTC",
        "T4-32 UTC format"
    );

    let merged_helm = merge_helm_schema_field_into_yaml(
        "replicaCount: 1\nimage:\n  repository: nginx\n  tag: \"1.25\"\n",
        "image.tag",
        "1.27",
    );
    assert!(
        merged_helm.contains("repository: nginx"),
        "T4-39 sibling preserved"
    );
    assert!(merged_helm.contains("tag: \"1.27\"") || merged_helm.contains("tag: 1.27"));

    let jp_csv = export_jsonpath_csv_safe(&JsonPathQueryResult {
        expression: "$.metadata.name".to_owned(),
        rows: vec![JsonPathQueryRow {
            key: pod_key,
            values: vec!["=CMD('calc')".to_owned()],
        }],
        matched_count: 1,
    });
    assert!(
        jp_csv.contains("'=CMD('calc')"),
        "T4-45 CSV formula neutralized"
    );

    gui.toggle_namespace_in_multi_scope("payments");
    assert_eq!(
        gui.namespace_scope,
        NamespaceScope::Named("payments".to_owned())
    );
    gui.toggle_namespace_in_multi_scope("checkout");
    assert_eq!(
        gui.namespace_scope,
        NamespaceScope::Multiple(vec!["checkout".to_owned(), "payments".to_owned()])
    );

    gui.split_pane_open = true;
    gui.bottom_dock_open = true;
    gui.bottom_dock_height = 310.0;
    let ws_json = gui.export_workspace_state_json();
    let mut restored = GuiState::new(PlatformProfile::default(), AppConfig::default());
    assert!(restored.restore_workspace_state_json(&ws_json));
    assert!(restored.split_pane_open, "T4-49 split_pane persisted");
    assert!(restored.bottom_dock_open, "T4-49 bottom_dock persisted");
    assert_eq!(
        restored.namespace_scope, gui.namespace_scope,
        "T4-49 ns_scope persisted"
    );
}

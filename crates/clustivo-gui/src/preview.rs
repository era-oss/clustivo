//! Deterministic `MockCoreBackend`-hydrated 11-scene preview catalog, headless `Runtime`
//! layout audit helpers, and pure-CPU `CpuPainter` PNG screenshot renderer.

use std::path::Path;

use clustivo_core::{CoreBackend, MockCoreBackend, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
use clustivo_types::{
    ChangeTimelineEntry, ChangeTimelineKind, ClusterId, CoreCommand, CoreEvent, HealthLevel,
    Language, LogLine, LogSeverity, LogSpan, LogStreamId, PortForwardId, PortForwardSpec,
    PortForwardState, PortForwardStatus, PortForwardTarget, ResourceKindRef, TerminalSessionId,
    TerminalSize, TerminalTarget, ThemeKind, TopologyLayoutKind,
};
use rune::{Env, Runtime};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::host::view_gui;
use crate::state::{
    ActiveView, BottomDockTab, GuiState, HelmDetailTab, HelmDiffTarget, HelmSubTab, InspectorTab,
    PaletteMode, now_epoch_ms,
};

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
        id: "pulse",
        title: "Cluster Pulse + Control Plane Health Strip + Charts (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "workloads",
        title: "Workloads & Pods Table + Right Inspector Drawer (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "inspector_diff",
        title: "Inspector Drawer YAML DiffView (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "palette",
        title: "k9s Command Palette Overlay (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "topology",
        title: "4-Layout Resource Map + Kind Bridging (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "node_topology",
        title: "Node Topology (Region -> Zone -> Node Donuts + Pod Squares)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "xray",
        title: "XRay OwnerReferences Hierarchy Tree (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "helm_diff",
        title: "Helm v3 Releases + Revision DiffView + Dock Logs/Terminal (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "sanitizer",
        title: "Popeye Cluster Sanitizer Score & Findings (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "capacity",
        title: "kube-capacity Stacked Bars & FinOps Rightsizing (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "reachability_rbac_timeline",
        title: "Network Reachability Matrix + Policy Drawer (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "rbac",
        title: "RBAC Subject Tree & Who Can Explorer (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "timeline",
        title: "Collision-Compacted Change & Event Timeline (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "logs_dock",
        title: "Stern Multi-Pod Streaming Logs Dock (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "terminal_dock",
        title: "Embedded ANSI Terminal Cell-Grid Dock (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "port_forward_dock",
        title: "Resilient Port-Forward Manager Dock (Dark)",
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
        id: "catalog",
        title: "Cluster Catalog + Local Dev Badges + App Projects (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "fleet",
        title: "Multi-Cluster Fleet Overview Health Cards (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "catalog_fleet",
        title: "Cluster Catalog & Fleet Split Overview (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "updater_inspector",
        title: "F-17 Auto-Update Banner/Modal + Inspector Drawer (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "promql",
        title: "PromQL Explorer, Charts, Alerts & Kubelet Stats (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "heatmap",
        title: "High-Density Pod/Node Tile Heatmap (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "upgrade",
        title: "Offline Upgrade Readiness & API-Deprecation Scanner (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "security",
        title: "Security Center: Trivy, Cloud IAM & Policy/SARIF (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "ai_panel",
        title: "Opt-In Ask First AI Panel w/ Diff Approval Gate (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "traces",
        title: "Local OTLP Receiver & Trace Waterfall UI (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "dns_probe",
        title: "Live DNS & Connectivity Prober Matrix (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "auth_health",
        title: "Multi-Cluster Kubeconfig Auth Health & Expiry Hygiene (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "settings_full",
        title: "Tabbed Settings Workbench (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "settings_updates",
        title: "Settings Updates (InstallOrigin, Cooldown & Modal) (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "settings_ecosystem",
        title: "Settings Plugins, Presets & Real WASM Extensions (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "topology_traffic",
        title: "Topology Map w/ Hubble/Istio Traffic Overlay Badges (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "helm_catalog",
        title: "Helm Repo Browser & README Viewer (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "gitops_fleet",
        title: "Multi-Cluster GitOps Fleet Matrix (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "narrow-960",
        title: "Narrow Viewport Check (960x620)",
        viewport: (960.0, 620.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "error_logs",
        title: "Application Error & Diagnostic Logs (Broomie-Grade F-18)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "crossplane",
        title: "Crossplane Composition / Claim / XR / Function DAG (Dark)",
        viewport: (1280.0, 800.0),
        dark: true,
    },
    PreviewSceneMeta {
        id: "what_if",
        title: "Pre-Flight What-If 6-Dimension Impact Card (Dark)",
        viewport: (1280.0, 800.0),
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
        let (tx, mut rx) = mpsc::channel(2048);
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
                hidden_kinds: vec!["ReplicaSet".to_owned()],
                ego_center: None,
                ego_hops: 1,
            },
            CoreCommand::BuildXRayTree {
                cluster_id: prod.clone(),
                namespace: None,
                root: None,
            },
            CoreCommand::ComputeCapacityMatrix {
                cluster_ids: vec![prod.clone()],
            },
            CoreCommand::BuildRbacSubjectTree {
                cluster_id: prod.clone(),
            },
            CoreCommand::ComputeReachability {
                cluster_id: prod.clone(),
                namespace: "payments".to_owned(),
            },
            CoreCommand::ListHelmReleases {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::ListLocalDevClusters,
            CoreCommand::ListAppProjects,
            CoreCommand::ListYamlTemplates {
                cluster_id: Some(prod.clone()),
            },
            CoreCommand::InspectTlsCerts {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::LoadAuditHistory {
                cluster_id: None,
                limit: 50,
            },
            CoreCommand::LoadSavedPortForwards,
            CoreCommand::BuildNodeTopology {
                cluster_id: prod.clone(),
            },
            CoreCommand::BuildChangeTimeline {
                cluster_id: prod.clone(),
                namespace: None,
                since_epoch_ms: None,
            },
            CoreCommand::PollMetrics {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::RunPromQlQuery(clustivo_types::PromQlQuerySpec {
                cluster_id: prod.clone(),
                query: "sum(rate(container_cpu_usage_seconds_total[5m])) by (namespace)".to_owned(),
                kind: clustivo_types::PromQlQueryKind::Range,
                start_epoch_ms: None,
                end_epoch_ms: None,
                step_secs: Some(60),
            }),
            CoreCommand::ListPrometheusAlerts {
                cluster_id: prod.clone(),
            },
            CoreCommand::FetchKubeletNodeStats {
                cluster_id: prod.clone(),
                node_name: "ip-10-0-12-41.ec2.internal".to_owned(),
            },
            CoreCommand::RunUpgradeReadinessScan {
                cluster_id: prod.clone(),
                target_version: "1.34".to_owned(),
            },
            CoreCommand::ListSecurityReports {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::AnalyzeCloudIam {
                cluster_id: prod.clone(),
            },
            CoreCommand::RunCustomPolicyPack {
                cluster_id: prod.clone(),
                pack_id: "default-guardrails".to_owned(),
            },
            CoreCommand::ComputeRightsizing {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::FetchOpenCostAllocation {
                cluster_id: prod.clone(),
                window: "7d".to_owned(),
            },
            CoreCommand::HelmListRepos,
            CoreCommand::HelmSearchCharts {
                query: "nginx".to_owned(),
                repo: None,
            },
            CoreCommand::BuildGitOpsFleetMatrix {
                cluster_ids: vec![prod.clone(), staging.clone()],
            },
            CoreCommand::ListAppErrorLogs {
                filter: clustivo_types::AppErrorLogFilter::default(),
            },
            CoreCommand::ListSshConfigHosts,
            CoreCommand::DiscoverCloudClusters {
                provider: clustivo_types::CloudProviderKind::AwsEks,
                region: None,
            },
            CoreCommand::ListAiAgents,
            CoreCommand::ListWasmExtensions,
            CoreCommand::FetchTrafficOverlay {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::McpServerStatus,
            CoreCommand::SaveConfigSnapshot {
                cluster_id: prod.clone(),
                label: "baseline".to_owned(),
            },
            CoreCommand::SaveConfigSnapshot {
                cluster_id: prod.clone(),
                label: "post-rollout".to_owned(),
            },
            CoreCommand::ListConfigSnapshots {
                cluster_id: prod.clone(),
            },
            CoreCommand::InspectCrossplane {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::RunWhatIfSimulation(clustivo_core::default_what_if_preview_request(
                prod.clone(),
            )),
            CoreCommand::GetOtlpTracesReport,
            CoreCommand::RunDnsProbeStatic {
                cluster_id: prod.clone(),
                namespace: None,
            },
            CoreCommand::InspectAuthHealth {
                kubeconfig_paths: Vec::new(),
            },
            CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new(format!("local:{prod}")),
                target: TerminalTarget::LocalContextShell {
                    cluster_id: prod.clone(),
                    namespace: Some("payments".to_owned()),
                    shell: None,
                },
                size: TerminalSize {
                    cols: 100,
                    rows: 14,
                },
            },
            CoreCommand::TerminalInput {
                session_id: TerminalSessionId::new(format!("local:{prod}")),
                data: b"help\n".to_vec(),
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

    let prod = ClusterId::from(PROD_CLUSTER_ID);

    // Fetch Helm release detail + revision diff for the release with the highest revision > 1
    let helm_target = state.clusters.get(&prod).and_then(|c| {
        c.helm_releases
            .iter()
            .filter(|r| r.revision > 1)
            .max_by_key(|r| r.revision)
            .or_else(|| c.helm_releases.first())
            .map(|r| (r.namespace.clone(), r.name.clone(), r.revision))
    });
    if let Some((ns, name, rev)) = helm_target {
        let helm_events: Vec<CoreEvent> = rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(32);
            let cancel = CancellationToken::new();
            drop(
                backend
                    .execute(
                        CoreCommand::InspectHelmRelease {
                            cluster_id: prod.clone(),
                            namespace: ns.clone(),
                            name: name.clone(),
                            revision: rev,
                        },
                        tx.clone(),
                        cancel.clone(),
                    )
                    .await,
            );
            if rev > 1 {
                drop(
                    backend
                        .execute(
                            CoreCommand::DiffHelmRevisions {
                                cluster_id: prod.clone(),
                                namespace: ns.clone(),
                                name: name.clone(),
                                from_rev: rev - 1,
                                to_rev: rev,
                            },
                            tx.clone(),
                            cancel,
                        )
                        .await,
                );
            }
            drop(tx);
            let mut out = Vec::new();
            while let Some(ev) = rx.recv().await {
                out.push(ev);
            }
            out
        });
        for ev in helm_events {
            state.apply_core_event(ev);
        }
    }

    // Seed sample Stern multi-pod logs so Logs dock looks crisp in previews
    state.logs.active_stream_id = Some(LogStreamId::new("logs:preview"));
    state.logs.target_label = "payments/checkout-api".to_owned();
    state.logs.active_pod_count = 3;
    state.logs.total_matching_pods = 3;
    state.logs.lines.push_back(LogLine {
        seq: 1,
        timestamp_rfc3339: Some("2026-12-20T01:12:04Z".to_owned()),
        pod_name: "checkout-api-7f9d4".to_owned(),
        container_name: "app".to_owned(),
        pod_color_index: 0,
        raw_text: "INFO listening on :8080 (tls=enabled)".to_owned(),
        plain_text: "INFO listening on :8080 (tls=enabled)".to_owned(),
        severity: LogSeverity::Info,
        is_json: false,
        pod_terminated: false,
        spans: vec![
            LogSpan {
                start: 0,
                end: 4,
                fg_rgb: Some([56, 189, 248]),
                bg_rgb: None,
                bold: true,
                dim: false,
            },
            LogSpan {
                start: 4,
                end: 37,
                fg_rgb: None,
                bg_rgb: None,
                bold: false,
                dim: false,
            },
        ],
    });
    state.logs.lines.push_back(LogLine {
        seq: 2,
        timestamp_rfc3339: Some("2026-12-20T01:12:06Z".to_owned()),
        pod_name: "checkout-api-b2c18".to_owned(),
        container_name: "app".to_owned(),
        pod_color_index: 1,
        raw_text: "WARN upstream latency 412ms (budget 250ms)".to_owned(),
        plain_text: "WARN upstream latency 412ms (budget 250ms)".to_owned(),
        severity: LogSeverity::Warn,
        is_json: false,
        pod_terminated: false,
        spans: Vec::new(),
    });
    state.logs.lines.push_back(LogLine {
        seq: 3,
        timestamp_rfc3339: Some("2026-12-20T01:12:09Z".to_owned()),
        pod_name: "checkout-api-b2c18".to_owned(),
        container_name: "app".to_owned(),
        pod_color_index: 1,
        raw_text: "ERROR payment-db connection refused (retry 3/5)".to_owned(),
        plain_text: "ERROR payment-db connection refused (retry 3/5)".to_owned(),
        severity: LogSeverity::Error,
        is_json: false,
        pod_terminated: false,
        spans: Vec::new(),
    });

    // Seed sample active Port-Forward tunnel
    let pf_id = PortForwardId::new("pf:preview-checkout");
    state.port_forwards.insert(
        pf_id.clone(),
        PortForwardStatus {
            spec: PortForwardSpec {
                id: pf_id,
                cluster_id: prod.clone(),
                namespace: "payments".to_owned(),
                target: PortForwardTarget::Service {
                    name: "checkout-api".to_owned(),
                    service_port: 8080,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 18080,
                friendly_alias: Some("checkout".to_owned()),
                auto_reconnect: true,
                allow_non_loopback: false,
            },
            state: PortForwardState::Active,
            bound_local_port: 18080,
            active_connections: 4,
            bytes_in: 2_418_392,
            bytes_out: 418_204,
            resolved_pod_name: Some("checkout-api-7f9d4".to_owned()),
            started_at_epoch_ms: PREVIEW_NOW_MS - 300_000,
        },
    );

    // Seed sample Timeline entries if events weren't watched
    if let Some(cs) = state.clusters.get_mut(&prod)
        && cs.timeline_entries.is_empty()
    {
        cs.timeline_entries = vec![
            ChangeTimelineEntry {
                id: "tl-1".to_owned(),
                cluster_id: prod.clone(),
                namespace: Some("payments".to_owned()),
                target_uid: None,
                target_name: "checkout-api".to_owned(),
                kind: ChangeTimelineKind::Rollout,
                timestamp_epoch_ms: PREVIEW_NOW_MS - 120_000,
                summary: "Deployment updated image checkout-api:v2.4.1 -> v2.4.2".to_owned(),
                detail: Some("ReplicaSet checkout-api-7f9d4 scaled 0 -> 3".to_owned()),
                health: HealthLevel::Healthy,
            },
            ChangeTimelineEntry {
                id: "tl-2".to_owned(),
                cluster_id: prod.clone(),
                namespace: Some("payments".to_owned()),
                target_uid: None,
                target_name: "checkout-api-b2c18".to_owned(),
                kind: ChangeTimelineKind::KubernetesEvent,
                timestamp_epoch_ms: PREVIEW_NOW_MS - 45_000,
                summary: "Back-off restarting failed container app".to_owned(),
                detail: Some("Last exit code 137 (OOMKilled)".to_owned()),
                health: HealthLevel::Error,
            },
            ChangeTimelineEntry {
                id: "tl-3".to_owned(),
                cluster_id: prod.clone(),
                namespace: Some("payments".to_owned()),
                target_uid: None,
                target_name: "checkout-api-b2c18".to_owned(),
                kind: ChangeTimelineKind::KubernetesEvent,
                timestamp_epoch_ms: PREVIEW_NOW_MS - 30_000,
                summary: "Back-off restarting failed container app".to_owned(),
                detail: Some("Repeated crash loop event (compacted)".to_owned()),
                health: HealthLevel::Error,
            },
            ChangeTimelineEntry {
                id: "tl-4".to_owned(),
                cluster_id: prod.clone(),
                namespace: Some("ingress".to_owned()),
                target_uid: None,
                target_name: "ingress-nginx".to_owned(),
                kind: ChangeTimelineKind::HelmRevision,
                timestamp_epoch_ms: PREVIEW_NOW_MS - 600_000,
                summary: "Helm upgrade ingress-nginx rev 2 deployed".to_owned(),
                detail: Some("Chart ingress-nginx-4.11.3".to_owned()),
                health: HealthLevel::Healthy,
            },
        ];
    }

    // Fetch full YAML & triage for the first failing deployment so inspector is populated
    state.select_cluster_local(prod.clone());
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
        // Pre-populate a clean inspector YAML diff preview
        let left_yaml = state.inspector.yaml.clone();
        let right_yaml = left_yaml.replace("replicas: 3", "replicas: 4");
        state.inspector.diff_title = "Dry-Run SSA Preview".to_owned();
        state.inspector.diff_left_label = "Live".to_owned();
        state.inspector.diff_right_label = "Edited".to_owned();
        state.inspector.diff_left = left_yaml.clone();
        state.inspector.diff_right = right_yaml.clone();
        let file_diff =
            rune_kit::diff::FileDiff::from_texts("deployment.yaml", &left_yaml, &right_yaml);
        state.widgets.yaml_diff.set_files(vec![file_diff]);
    }

    // Seed sample AI Ask First proposal so AI panel preview showcases the human Diff Approval gate
    if state.ai_pending_proposals.is_empty() {
        state.ai_tool_notices.push((
            "get_pod_events".to_owned(),
            "Found 3 OOMKilled events (exit 137) on checkout-api-b2c18".to_owned(),
        ));
        state.ai_messages.push((
            "user".to_owned(),
            "Why is checkout-api restarting in prod payments?".to_owned(),
        ));
        state.ai_messages.push((
            "assistant".to_owned(),
            "Container app hit its 256Mi memory limit during traffic bursts (exit code 137). Raising the limit to 512Mi with a 256Mi request will prevent OOMKills."
                .to_owned(),
        ));
        state
            .ai_pending_proposals
            .push(clustivo_types::AiActionProposal {
                proposal_id: "prop-oom-fix-1".to_owned(),
                session_id: clustivo_types::AiSessionId::new("preview"),
                cluster_id: prod.clone(),
                title: "Raise checkout-api memory limit to 512Mi".to_owned(),
                description:
                    "Secret-redacted strategic-merge patch ready for review. Nothing is applied until you click Approve & Execute."
                        .to_owned(),
                command_preview: "kubectl patch deploy/checkout-api -n payments".to_owned(),
                redacted_diff_before: "resources:\n  requests:\n    memory: 128Mi\n  limits:\n    memory: 256Mi\n".to_owned(),
                redacted_diff_after: "resources:\n  requests:\n    memory: 256Mi\n  limits:\n    memory: 512Mi\n".to_owned(),
                risk_tier: "Medium Risk (Prod)".to_owned(),
            });
    }

    state.toasts.clear();
    state.status_message = "Demo mode — 3 clusters loaded (MockCoreBackend)".to_owned();
    state
}

/// Builds a hydrated mock preview state and applies `scene_id`.
/// Returns `true` if `scene_id` matches a registered scene in [`PREVIEW_SCENES`] or a known alias.
#[must_use]
pub fn is_known_preview_scene(scene_id: &str) -> bool {
    PREVIEW_SCENES.iter().any(|s| s.id == scene_id)
        || matches!(
            scene_id,
            "pulse-dark" | "workloads-inspector" | "default" | "command-palette" | "reachability"
        )
}

/// Validates a `--screenshot <scene>` identifier against [`PREVIEW_SCENES`] (`GUI-26`).
pub fn validate_preview_scene(scene_id: &str) -> Result<(), String> {
    if is_known_preview_scene(scene_id) {
        return Ok(());
    }
    let valid: Vec<&str> = PREVIEW_SCENES.iter().map(|s| s.id).collect();
    Err(format!(
        "unknown screenshot scene `{scene_id}`.\nValid scenes: {}",
        valid.join(", ")
    ))
}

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
    state.bottom_dock_open = false;
    state.split_pane_open = false;
    state.update_modal_open = false;
    state.app_error_detail_modal_open = false;
    state.inspector.open = false;
    state.widgets.inspector_pane.set_open(false);

    match scene_id {
        "catalog" => {
            state.active_view = ActiveView::Catalog;
        }
        "fleet" => {
            state.active_view = ActiveView::Fleet;
        }
        "catalog_fleet" => {
            state.active_view = ActiveView::Catalog;
            state.split_pane_open = true;
            state.split_secondary_view = ActiveView::Fleet;
        }
        "updater_inspector" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::deployment();
            state.inspector.open = true;
            state.inspector.tab = InspectorTab::Overview;
            state.widgets.inspector_pane.set_open(true);
            state.update_state = clustivo_types::UpdateState::Available(Box::new(
                clustivo_types::UpdateReleaseInfo {
                    current_version: env!("CARGO_PKG_VERSION").to_owned(),
                    latest_version: "0.2.0".to_owned(),
                    update_available: true,
                    channel: clustivo_types::UpdateChannel::Stable,
                    release_url: "https://github.com/era-oss/clustivo/releases/tag/v0.2.0"
                        .to_owned(),
                    asset_name: Some("clustivo-v0.2.0-x86_64-unknown-linux-gnu.tar.xz".to_owned()),
                    asset_size: Some(18_432_000),
                    notes_excerpt: Some(
                        "## Highlights in v0.2.0\n\n- **F-17 Fail-Closed Auto-Updater**: Ed25519 Minisign + SHA-256 verification and pure-Rust crash-rollback trampoline\n- **Cluster Catalog & Fleet Overview**: Local dev cluster badges (`k3d`, `kind`, `OrbStack`), Application Projects, and multi-cluster health cards\n- **Inspector & Terminal Upgrades**: Embedded Ego Map, In-Place Secret Edit, OpenAPI v3 side-by-side docs, 36 YAML templates, and raw VT100 TTY forwarding"
                            .to_owned(),
                    ),
                    ..Default::default()
                },
            ));
            state.update_modal_open = true;
        }
        "pulse" | "pulse-dark" => {
            state.active_view = ActiveView::Pulse;
        }
        "workloads" | "workloads-inspector" | "default" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::deployment();
            state.inspector.open = true;
            state.inspector.tab = InspectorTab::Overview;
            state.widgets.inspector_pane.set_open(true);
        }
        "inspector_diff" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::deployment();
            state.inspector.open = true;
            state.inspector.tab = InspectorTab::Diff;
            state.widgets.inspector_pane.set_open(true);
        }
        "palette" | "command-palette" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::pod();
            state.palette_mode = Some(PaletteMode::K9sCommand);
            state.palette_query = ":".to_owned();
            state.widgets.palette_edit = rune::TextEdit::new(":");
        }
        "topology" => {
            state.active_view = ActiveView::Topology;
            state.topology_layout = TopologyLayoutKind::Architecture;
            state.topology_kind_bridging = true;
            state.topology_blast_radius = true;
        }
        "node_topology" => {
            state.active_view = ActiveView::NodeTopology;
        }
        "xray" => {
            state.active_view = ActiveView::XRay;
        }
        "helm_diff" => {
            state.active_view = ActiveView::Helm;
            state.helm_sub_tab = HelmSubTab::Releases;
            state.helm_detail_tab = HelmDetailTab::Diff;
            state.helm_diff_target = HelmDiffTarget::Manifest;
            state.bottom_dock_open = true;
            state.bottom_dock_height = 220.0;
            state.bottom_dock_tab = BottomDockTab::Logs;
        }
        "sanitizer" => {
            state.active_view = ActiveView::Sanitizer;
        }
        "capacity" => {
            state.active_view = ActiveView::Capacity;
        }
        "reachability_rbac_timeline" | "reachability" => {
            state.active_view = ActiveView::Reachability;
        }
        "rbac" => {
            state.active_view = ActiveView::Rbac;
        }
        "timeline" => {
            state.active_view = ActiveView::Timeline;
        }
        "logs_dock" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::pod();
            state.bottom_dock_open = true;
            state.bottom_dock_tab = BottomDockTab::Logs;
        }
        "terminal_dock" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::pod();
            state.bottom_dock_open = true;
            state.bottom_dock_tab = BottomDockTab::Terminal;
        }
        "port_forward_dock" => {
            state.active_view = ActiveView::Workloads;
            state.active_kind = ResourceKindRef::service();
            state.bottom_dock_open = true;
            state.bottom_dock_tab = BottomDockTab::PortForwards;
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
        }
        "promql" => {
            state.active_view = ActiveView::PromQl;
            state.promql_sub_tab = crate::state::PromQlSubTab::Explorer;
        }
        "heatmap" => {
            state.active_view = ActiveView::Heatmap;
            state.heatmap_group_by = crate::state::HeatmapGroupBy::Node;
            state.heatmap_color_by = crate::state::HeatmapColorBy::Status;
        }
        "upgrade" => {
            state.active_view = ActiveView::Upgrade;
            state.upgrade_target_version = "1.34".to_owned();
        }
        "security" => {
            state.active_view = ActiveView::Security;
            state.security_sub_tab = crate::state::SecuritySubTab::Reports;
        }
        "ai_panel" => {
            state.active_view = ActiveView::AiPanel;
        }
        "settings_full" => {
            state.active_view = ActiveView::Settings;
            state.settings_sub_tab = crate::state::SettingsSubTab::Network;
        }
        "settings_updates" => {
            state.active_view = ActiveView::Settings;
            state.settings_sub_tab = crate::state::SettingsSubTab::Updates;
            let info = clustivo_types::UpdateReleaseInfo {
                current_version: env!("CARGO_PKG_VERSION").to_owned(),
                latest_version: "0.2.0".to_owned(),
                update_available: true,
                channel: clustivo_types::UpdateChannel::Stable,
                release_url: "https://github.com/era-oss/clustivo/releases/tag/v0.2.0".to_owned(),
                asset_name: Some("clustivo-v0.2.0-x86_64-unknown-linux-gnu.tar.xz".to_owned()),
                asset_size: Some(18_432_000),
                checked_at_epoch_ms: Some(PREVIEW_NOW_MS - 180_000),
                next_check_at_epoch_ms: Some(PREVIEW_NOW_MS + 42_000_000),
                ..Default::default()
            };
            state.update_state = clustivo_types::UpdateState::Available(Box::new(info));
            state.update_status = clustivo_types::UpdateStatusSnapshot::from_state_and_origin(
                state.update_state.clone(),
                clustivo_types::InstallOrigin::MacAppBundle {
                    bundle_path: "/Applications/Clustivo.app".to_owned(),
                    exe_name: "clustivo".to_owned(),
                },
                None,
            );
        }
        "settings_ecosystem" => {
            state.active_view = ActiveView::Settings;
            state.settings_sub_tab = crate::state::SettingsSubTab::Ecosystem;
        }
        "topology_traffic" => {
            state.active_view = ActiveView::Topology;
            state.topology_layout = TopologyLayoutKind::Architecture;
            state.topology_kind_bridging = true;
            state.topology_traffic_overlay = true;
            if let Some(cs) = state.active_cluster_state()
                && let Some(graph) = cs.topology.as_ref()
            {
                let mut edges_to_add = Vec::new();
                for edge in &graph.edges {
                    let from_n = graph.nodes.iter().find(|n| n.id == edge.from);
                    let to_n = graph.nodes.iter().find(|n| n.id == edge.to);
                    if let (Some(fn_node), Some(tn_node)) = (from_n, to_n) {
                        let already = crate::state::match_traffic_edge(
                            &cs.traffic_edges,
                            &fn_node.key.name,
                            fn_node.key.namespace.as_deref(),
                            &tn_node.key.name,
                            tn_node.key.namespace.as_deref(),
                        )
                        .is_some();
                        if !already && edges_to_add.len() < 3 {
                            let is_err = edges_to_add.len() == 1;
                            edges_to_add.push(clustivo_types::TrafficEdgeMetric {
                                source_workload: fn_node.key.name.clone(),
                                target_workload: tn_node.key.name.clone(),
                                source_namespace: fn_node.key.namespace.clone(),
                                target_namespace: tn_node.key.namespace.clone(),
                                requests_per_sec: if is_err { 34.7 } else { 142.5 },
                                error_rate_percent: if is_err { 2.8 } else { 0.3 },
                                p95_latency_ms: Some(if is_err { 64.0 } else { 18.4 }),
                                protocol: "http".to_owned(),
                                source: clustivo_types::TrafficOverlaySource::Istio,
                            });
                        }
                    }
                }
                let active_id = state.active_cluster.clone();
                if let Some(cid) = active_id
                    && let Some(cs_mut) = state.clusters.get_mut(&cid)
                {
                    cs_mut.traffic_edges.extend(edges_to_add);
                }
            }
        }
        "helm_catalog" => {
            state.active_view = ActiveView::Helm;
            state.helm_sub_tab = HelmSubTab::Catalog;
        }
        "gitops_fleet" => {
            state.active_view = ActiveView::Helm;
            state.helm_sub_tab = HelmSubTab::FleetMatrix;
        }
        "error_logs" => {
            state.active_view = ActiveView::ErrorLogs;
            state.mark_app_errors_read();
            if let Some(first_id) = state.app_error_logs.first().map(|e| e.id) {
                state.selected_app_error_id = Some(first_id);
            }
        }
        "crossplane" => {
            state.active_view = ActiveView::Crossplane;
            state.crossplane_sub_tab = crate::state::CrossplaneSubTab::Dag;
            state.crossplane_selected_node_id =
                Some("claim:payments/PostgreSQLInstance/orders-db".to_owned());
        }
        "what_if" => {
            state.active_view = ActiveView::WhatIf;
            state.what_if_ui.action_mode = crate::state::WhatIfActionMode::Apply;
        }
        "traces" => {
            state.active_view = ActiveView::Traces;
        }
        "dns_probe" => {
            state.active_view = ActiveView::DnsProbe;
        }
        "auth_health" => {
            state.active_view = ActiveView::AuthHealth;
        }
        _ => {
            state.active_view = ActiveView::Workloads;
        }
    }
    state.sync_active_tab();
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

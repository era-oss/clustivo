//! Layer 0 pure DTOs, identifiers, Kubernetes `Quantity` math, Property Filter DSL, and
//! `CoreCommand`/`CoreEvent` contracts for Clustivo.
//!
//! This crate has zero async runtime, zero I/O, and zero UI dependencies.

pub mod command;
pub mod config;
pub mod daemon;
pub mod ecosystem;
pub mod error;
pub mod error_logs;
pub mod filter;
pub mod helm;
pub mod identity;
pub mod intelligence;
pub mod logs;
pub mod metrics;
pub mod ops;
pub mod portforward;
pub mod quantity;
pub mod resource;
pub mod sanitizer;
pub mod terminal;
pub mod topology;
pub mod update;

pub use command::{CoreCommand, CoreEvent, RedactedSecret};
pub use config::{
    AiConfig, AiProviderKind, AliasRule, AppConfig, ClusterEnvironment, ClusterUserSettings,
    ExternalLinkKind, ExternalLinkTemplate, ExternalPrometheusConfig, KeymapBinding, KeymapEntry,
    KubeBinaryOverride, Language, LocalPricingConfig, McpConfig, NetworkProfile, NetworkTransport,
    OsKind, PlatformProfile, PrometheusAuthKind, PrometheusConfig, SidebarPersona, ThemeKind,
};
pub use daemon::{DaemonClientKind, DaemonStatusInfo};
pub use ecosystem::{
    AiActionProposal, AiAgentInfo, AiEvent, AiSessionId, CloudProviderKind, DiscoveredCloudCluster,
    McpServerState, PluginActionDef, PluginExecutionResult, PluginScope, SshConfigHost,
    SshConfigHostSource, WasmExtensionSummary, WorkspacePresetBundle,
};
pub use error::{AppError, ErrorKind};
pub use error_logs::{
    AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin, AppErrorSessionFilter,
    AppErrorSeverity, AppErrorSource, DEFAULT_ERROR_LOG_LIMIT, DiagnosticBreadcrumb,
    DiagnosticBreadcrumbKind, DiagnosticBundleSummary, DiagnosticExportFormat,
};
pub use filter::{ColumnFilterExpr, FilterOp, FilterParseError, FilterToken, parse_duration_secs};
pub use helm::{
    ArgoSyncOptions, GitOpsAppSummary, GitOpsFleetCell, GitOpsFleetMatrix, GitOpsTool,
    HelmChartReadme, HelmChartSearchHit, HelmDiffLine, HelmDiffLineKind, HelmHookSummary,
    HelmInstallSpec, HelmReleaseDetail, HelmReleaseSummary, HelmRepoEntry, HelmRevisionDiff,
    HelmStorageDriver, HelmTemplateDryRunResult, HelmUpgradeSpec,
};
pub use identity::{
    ClusterId, NamespaceScope, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
pub use intelligence::{
    CloudIamBinding, CloudIamProvider, CloudIamReport, OpenApiFieldDoc, OpenApiSchemaDoc,
    OperatorKind, OperatorMicroViewSummary, OperatorResourceRow, PolicyEvaluationReport,
    PolicyPack, PolicyRule, PolicyRuleKind, PolicyViolation, SecurityReportKind,
    SecurityReportSummary, SecuritySeverity, TlsCertInfo, TlsCertStatus, UpgradeFinding,
    UpgradeReadinessReport, UpgradeSeverity, VulnerabilityItem, WebhookAuditEntry,
    WebhookAuditReport, WebhookKind, WebhookRiskLevel, WebhookRuleSummary, YamlTemplateCategory,
    YamlTemplateEntry,
};
pub use logs::{
    LogChunk, LogLine, LogSeverity, LogSpan, LogStreamId, LogStreamSpec, LogStreamStatus, LogTarget,
};
pub use metrics::{
    CapacityRow, CapacityRowLevel, ControlPlaneComponent, ControlPlaneComponentStatus,
    ControlPlaneHealth, KubeletNodeStats, KubeletVolumeStat, MetricPoint, MetricUnit,
    MetricsSeries, MetricsSourceKind, OpenCostAllocation, PromQlQueryKind, PromQlQueryResult,
    PromQlQuerySpec, PrometheusAlert, PrometheusAlertState, RightsizingKind,
    RightsizingRecommendation, SavedPromQlSnippet,
};
pub use ops::{
    AppProject, AppProjectSelector, AuditHistoryItem, ConfigSnapshotDiff, ConfigSnapshotDiffEntry,
    ConfigSnapshotMeta, ContainerFileContent, ContainerFileEntry, DrainOptions, DrainPdbRisk,
    DrainReport, EphemeralContainerSpec, ExportFormat, HttpBenchmarkResult, HttpBenchmarkSpec,
    JsonPathQueryResult, JsonPathQueryRow, LocalDevClusterInfo, LocalDevClusterKind,
    LocalDriftEntry, LocalDriftStatus, LocalManifestSourceKind, NodeTaintLabelPatch, NodeTaintSpec,
    SecretPatchEntry, SnapshotChangeKind, SweepAllFilter, SweepAllResult,
};
pub use portforward::{
    PortForwardId, PortForwardSpec, PortForwardState, PortForwardStatus, PortForwardTarget,
};
pub use quantity::{CpuMillicores, MemoryBytes, Quantity, QuantityParseError};
pub use resource::{
    ClusterCatalogEntry, ClusterConnectionState, ClusterSnapshot, DerivedPodHealth, HealthLevel,
    PodStateBreakdown, RbacEffectiveSummary, ResourceColumnValue, ResourceRecord,
    WorkloadDerivedStatus,
};
pub use sanitizer::{
    PodTriageCard, PodTriageCause, SanitizerFinding, SanitizerReport, SanitizerSeverity,
};
pub use terminal::{
    TerminalSessionId, TerminalSize, TerminalTarget, VtCell, VtCellFlags, VtColor, VtCursor,
    VtGridSnapshot,
};
pub use topology::{
    ChangeTimelineEntry, ChangeTimelineKind, NodePodSummary, NodeTopology, NodeTopologyCard,
    RbacBindingEntry, RbacRuleEntry, RbacSubjectKind, RbacSubjectNode, RbacSubjectTree,
    ReachabilityCell, ReachabilityMatrix, ReachabilityVerdict, RegionTopologyGroup, ResourceRatio,
    TopologyEdge, TopologyGraph, TopologyGroupBox, TopologyLayoutKind, TopologyNode,
    TopologyRelationKind, TrafficEdgeMetric, TrafficOverlaySource, XRayTreeNode, ZoneTopologyGroup,
};
pub use update::{
    CLUSTIVO_BUNDLE_ID, CLUSTIVO_NO_UPDATE_CHECK_ENV, DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
    DEFAULT_UPDATE_REPO, InstallOrigin, ReleaseAsset, RollbackState, UpdateChannel,
    UpdateHandoffManifest, UpdateProgress, UpdateReleaseInfo, UpdateSettings, UpdateStage,
    UpdateState, UpdateStatusSnapshot,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_command_mutation_and_target_classification() {
        let cid = ClusterId::from("prod-1");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("default".to_owned()),
            name: "web".to_owned(),
            uid: ResourceUid::from("uid-web"),
        };

        let scale = CoreCommand::ScaleWorkload {
            key: key.clone(),
            replicas: 3,
        };
        assert!(scale.is_cluster_mutation());
        assert_eq!(scale.target_cluster_id(), Some(&cid));

        let dry_run = CoreCommand::DryRunApplyYaml {
            cluster_id: cid.clone(),
            yaml: "kind: ConfigMap".to_owned(),
        };
        assert!(!dry_run.is_cluster_mutation());
        assert_eq!(dry_run.target_cluster_id(), Some(&cid));

        // Drain dry-run preview vs live drain
        let drain_preview = CoreCommand::DrainNode {
            cluster_id: cid.clone(),
            node_name: "node-1".to_owned(),
            options: DrainOptions {
                dry_run: true,
                ..DrainOptions::default()
            },
            confirmation_name: None,
        };
        assert!(!drain_preview.is_cluster_mutation());
        assert_eq!(drain_preview.target_cluster_id(), Some(&cid));

        let drain_live = CoreCommand::DrainNode {
            cluster_id: cid.clone(),
            node_name: "node-1".to_owned(),
            options: DrainOptions::default(),
            confirmation_name: Some("node-1".to_owned()),
        };
        assert!(drain_live.is_cluster_mutation());

        // Helm install dry-run vs live
        let helm_dry = CoreCommand::HelmInstall(HelmInstallSpec {
            cluster_id: cid.clone(),
            namespace: "default".to_owned(),
            release_name: "redis".to_owned(),
            chart_ref: "bitnami/redis".to_owned(),
            dry_run: true,
            ..HelmInstallSpec::default()
        });
        assert!(!helm_dry.is_cluster_mutation());
        assert_eq!(helm_dry.target_cluster_id(), Some(&cid));

        let helm_live = CoreCommand::HelmInstall(HelmInstallSpec {
            cluster_id: cid.clone(),
            namespace: "default".to_owned(),
            release_name: "redis".to_owned(),
            chart_ref: "bitnami/redis".to_owned(),
            dry_run: false,
            ..HelmInstallSpec::default()
        });
        assert!(helm_live.is_cluster_mutation());

        // Additional Round 1 mutations
        for cmd in [
            CoreCommand::CordonNode {
                cluster_id: cid.clone(),
                node_name: "node-1".to_owned(),
            },
            CoreCommand::UncordonNode {
                cluster_id: cid.clone(),
                node_name: "node-1".to_owned(),
            },
            CoreCommand::RolloutPause { key: key.clone() },
            CoreCommand::RolloutResume { key: key.clone() },
            CoreCommand::RolloutRollback {
                key: key.clone(),
                to_revision: Some(2),
            },
            CoreCommand::TriggerCronJob { key: key.clone() },
            CoreCommand::SuspendJobOrCronJob {
                key: key.clone(),
                suspend: true,
            },
            CoreCommand::EvictPod {
                key: key.clone(),
                grace_period_seconds: Some(30),
            },
            CoreCommand::ResizePvc {
                key: key.clone(),
                new_size: "50Gi".to_owned(),
            },
            CoreCommand::SetDefaultIngressClass { key: key.clone() },
            CoreCommand::PatchSecretData {
                key: key.clone(),
                entries: vec![SecretPatchEntry {
                    key: "API_KEY".to_owned(),
                    value_utf8: Some("v2".to_owned()),
                    value_base64: None,
                    delete: false,
                }],
            },
            CoreCommand::GitOpsReconcile {
                key: key.clone(),
                tool: GitOpsTool::FluxKustomization,
            },
            CoreCommand::GitOpsSuspend {
                key: key.clone(),
                tool: GitOpsTool::FluxHelmRelease,
                suspend: true,
            },
        ] {
            assert!(cmd.is_cluster_mutation(), "expected mutation: {cmd:?}");
            assert_eq!(cmd.target_cluster_id(), Some(&cid));
        }

        // Read-only commands
        for cmd in [
            CoreCommand::BuildChangeTimeline {
                cluster_id: cid.clone(),
                namespace: None,
                since_epoch_ms: None,
            },
            CoreCommand::BuildNodeTopology {
                cluster_id: cid.clone(),
            },
            CoreCommand::RunUpgradeReadinessScan {
                cluster_id: cid.clone(),
                target_version: "1.34".to_owned(),
            },
            CoreCommand::InspectTlsCerts {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::ListSshConfigHosts,
            CoreCommand::McpServerStatus,
        ] {
            assert!(!cmd.is_cluster_mutation(), "expected read-only: {cmd:?}");
        }
    }

    #[test]
    fn app_config_serde_round_trip_and_legacy_backcompat() {
        let cfg = AppConfig::default();
        let json = serde_json::to_string(&cfg).expect("serialize config");
        let decoded: AppConfig = serde_json::from_str(&json).expect("deserialize config");
        assert_eq!(cfg, decoded);
        assert_eq!(decoded.aliases.get("po").map(String::as_str), Some("pods"));

        // Minimal legacy JSON with none of the Round 1 fields must deserialize cleanly.
        let legacy = r#"{"theme":"k9s_dense","global_read_only":true}"#;
        let parsed: AppConfig = serde_json::from_str(legacy).expect("legacy config deserialize");
        assert_eq!(parsed.theme, ThemeKind::K9sDense);
        assert!(parsed.global_read_only);
        assert_eq!(parsed.persona, SidebarPersona::Operator);
        assert!(!parsed.ai_config.enabled);
        assert!(parsed.ai_config.redact_secrets);
        assert!(parsed.ai_config.require_diff_approval);
        assert!(!parsed.mcp_config.enabled);
        assert!(parsed.mcp_config.read_only);
        assert_eq!(parsed.mcp_config.bind_address, "127.0.0.1");
        assert!(!parsed.tray_enabled);
        assert!(parsed.daemon_enabled);
        assert!(parsed.daemon_keep_alive_on_close);
        assert!(parsed.custom_label_columns.is_empty());
        assert!(parsed.external_links.is_empty());
        assert!(parsed.app_projects.is_empty());
        assert!((parsed.pricing.hours_per_month - 730.0).abs() < f64::EPSILON);
    }

    #[test]
    fn round1_command_and_event_json_round_trip() {
        let cid = ClusterId::from("staging-1");
        let cmd = CoreCommand::SendAiPrompt {
            session_id: AiSessionId::new("ai-1"),
            agent_id: "claude-code".to_owned(),
            cluster_id: Some(cid.clone()),
            context_key: None,
            prompt: "Why is checkout-api crashing?".to_owned(),
        };
        let cmd_json = serde_json::to_string(&cmd).expect("serialize cmd");
        let cmd_back: CoreCommand = serde_json::from_str(&cmd_json).expect("deserialize cmd");
        assert_eq!(cmd, cmd_back);

        let evt = CoreEvent::AiEvent(AiEvent::ApprovalRequired(AiActionProposal {
            proposal_id: "prop-1".to_owned(),
            session_id: AiSessionId::new("ai-1"),
            cluster_id: cid,
            title: "Scale deployment".to_owned(),
            description: "Scale checkout-api to 3 replicas".to_owned(),
            command_preview: "kubectl scale deploy/checkout-api --replicas=3".to_owned(),
            redacted_diff_before: "replicas: 1".to_owned(),
            redacted_diff_after: "replicas: 3".to_owned(),
            risk_tier: "standard".to_owned(),
        }));
        let evt_json = serde_json::to_string(&evt).expect("serialize evt");
        let evt_back: CoreEvent = serde_json::from_str(&evt_json).expect("deserialize evt");
        assert_eq!(evt, evt_back);
    }

    #[test]
    fn derived_pod_health_compact_label_formats_worst_and_others() {
        let health = DerivedPodHealth {
            worst_state: "CrashLoopBackOff".to_owned(),
            worst_count: 2,
            other_problem_count: 1,
            ready_pods: 1,
            total_pods: 4,
            total_restarts: 12,
            breakdown: Vec::new(),
        };
        assert_eq!(health.compact_label(), "CrashLoopBackOff (2) +1");
    }

    #[test]
    fn round2_commands_events_and_dtos_round_trip_and_classify() {
        let cid = ClusterId::from("prod-eu");

        let commands = [
            CoreCommand::ListWasmExtensions,
            CoreCommand::SaveKeymaps {
                bindings: vec![KeymapBinding {
                    action: "open_palette".to_owned(),
                    chord: "ctrl+k".to_owned(),
                }],
            },
            CoreCommand::LoadKeymaps,
            CoreCommand::FetchTrafficOverlay {
                cluster_id: cid.clone(),
                namespace: Some("payments".to_owned()),
            },
            CoreCommand::DiffLocalManifests {
                cluster_id: cid.clone(),
                local_path: "./overlays/prod".to_owned(),
                namespace: Some("payments".to_owned()),
            },
            CoreCommand::InspectWebhooks {
                cluster_id: cid.clone(),
            },
            CoreCommand::InspectOperators {
                cluster_id: cid.clone(),
            },
            CoreCommand::CancelUpdate,
            CoreCommand::SaveUiWorkspaceState {
                cluster_id: cid.clone(),
                state_json: r#"{"tabs":["pods"],"col_widths":{"name":240}}"#.to_owned(),
            },
            CoreCommand::LoadUiWorkspaceState {
                cluster_id: cid.clone(),
            },
        ];

        for cmd in &commands {
            assert!(!cmd.is_cluster_mutation(), "expected read-only: {cmd:?}");
            let json = serde_json::to_string(cmd).expect("serialize r2 command");
            let back: CoreCommand = serde_json::from_str(&json).expect("deserialize r2 command");
            assert_eq!(cmd, &back);
        }

        assert_eq!(commands[0].target_cluster_id(), None);
        assert_eq!(commands[3].target_cluster_id(), Some(&cid));
        assert_eq!(commands[4].target_cluster_id(), Some(&cid));
        assert_eq!(commands[5].target_cluster_id(), Some(&cid));
        assert_eq!(commands[6].target_cluster_id(), Some(&cid));
        assert_eq!(commands[7].target_cluster_id(), None);
        assert_eq!(commands[8].target_cluster_id(), Some(&cid));
        assert_eq!(commands[9].target_cluster_id(), Some(&cid));

        assert!(ExportFormat::NeatYaml.strips_managed_fields());
        assert!(ExportFormat::NeatYaml.strips_neat_fields());
        assert!(!ExportFormat::CleanYaml.strips_neat_fields());
        assert!(!ExportFormat::RawYaml.strips_managed_fields());
        assert_eq!(ExportFormat::Json.file_extension(), "json");
        assert_eq!(ExportFormat::NeatYaml.file_extension(), "yaml");

        assert_eq!(OperatorKind::ALL.len(), 8);
        for op in OperatorKind::ALL {
            assert!(!op.display_name().is_empty());
            assert!(!op.primary_api_group().is_empty());
        }

        let events = [
            CoreEvent::WasmExtensionsListed {
                extensions: vec![WasmExtensionSummary {
                    id: "cost-guard".to_owned(),
                    name: "Cost Guard".to_owned(),
                    version: "0.1.0".to_owned(),
                    abi_version: 1,
                    description: "Checks missing requests".to_owned(),
                    author: Some("era-oss".to_owned()),
                    capabilities: vec!["read_resources".to_owned()],
                    entrypoint_wasm: "cost_guard.wasm".to_owned(),
                    wasm_bytes: 1024,
                    valid: true,
                    error: None,
                }],
            },
            CoreEvent::KeymapsLoaded {
                bindings: vec![KeymapBinding {
                    action: "error_zoom".to_owned(),
                    chord: "ctrl+z".to_owned(),
                }],
            },
            CoreEvent::TrafficOverlayReady {
                cluster_id: cid.clone(),
                edges: vec![TrafficEdgeMetric {
                    source_workload: "gateway".to_owned(),
                    target_workload: "checkout".to_owned(),
                    source_namespace: Some("edge".to_owned()),
                    target_namespace: Some("payments".to_owned()),
                    requests_per_sec: 142.5,
                    error_rate_percent: 0.4,
                    p95_latency_ms: Some(18.2),
                    protocol: "HTTP".to_owned(),
                    source: TrafficOverlaySource::Hubble,
                }],
            },
            CoreEvent::LocalDriftDiffReady {
                cluster_id: cid.clone(),
                entries: vec![LocalDriftEntry {
                    api_version: "apps/v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    namespace: Some("payments".to_owned()),
                    name: "checkout".to_owned(),
                    status: LocalDriftStatus::Drifted,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "overlays/prod/kustomization.yaml".to_owned(),
                    local_yaml: "replicas: 4".to_owned(),
                    live_yaml: Some("replicas: 2".to_owned()),
                    summary: "spec.replicas differs (local 4 vs live 2)".to_owned(),
                }],
            },
            CoreEvent::WebhooksReady {
                cluster_id: cid.clone(),
                report: WebhookAuditReport {
                    cluster_id: cid.clone(),
                    entries: vec![WebhookAuditEntry {
                        config_name: "kyverno-resource-validating-webhook-cfg".to_owned(),
                        webhook_name: "validate.kyverno.svc-fail".to_owned(),
                        kind: WebhookKind::ValidatingWebhookConfiguration,
                        failure_policy: "Fail".to_owned(),
                        timeout_seconds: Some(10),
                        service_namespace: Some("kyverno".to_owned()),
                        service_name: Some("kyverno-svc".to_owned()),
                        service_port: Some(443),
                        service_exists: true,
                        ready_endpoints: 0,
                        rules: vec![WebhookRuleSummary {
                            api_groups: vec!["*".to_owned()],
                            api_versions: vec!["*".to_owned()],
                            resources: vec!["pods".to_owned()],
                            operations: vec!["CREATE".to_owned()],
                        }],
                        risk: WebhookRiskLevel::Critical,
                        finding: "failurePolicy: Fail with 0 ready endpoints".to_owned(),
                        remediation: "Restore kyverno-svc pods or set failurePolicy: Ignore"
                            .to_owned(),
                    }],
                    critical_count: 1,
                    warning_count: 0,
                    scanned_at_epoch_ms: 1_750_000_000,
                },
            },
            CoreEvent::OperatorsReady {
                cluster_id: cid.clone(),
                summaries: vec![OperatorMicroViewSummary {
                    operator: OperatorKind::CertManager,
                    display_name: OperatorKind::CertManager.display_name().to_owned(),
                    detected_crds: vec!["certificates.cert-manager.io".to_owned()],
                    total_resources: 3,
                    healthy_count: 2,
                    unhealthy_count: 1,
                    health: HealthLevel::Warning,
                    summary: "2/3 Certificates Ready".to_owned(),
                    rows: Vec::new(),
                }],
            },
            CoreEvent::UiWorkspaceStateLoaded {
                cluster_id: cid.clone(),
                state_json: Some(r#"{"active_ns":"payments"}"#.to_owned()),
            },
            CoreEvent::UpdateStatusSnapshot(Box::new(UpdateStatusSnapshot::from_state_and_origin(
                UpdateState::UpToDate {
                    current_version: "0.1.0".to_owned(),
                    checked_at_epoch_ms: Some(1_750_000_000),
                    from_cache: true,
                },
                InstallOrigin::MacAppBundle {
                    bundle_path: "/Applications/Clustivo.app".to_owned(),
                    exe_name: "clustivo".to_owned(),
                },
                Some("Signed with local certificate".to_owned()),
            ))),
        ];

        for evt in &events {
            let json = serde_json::to_string(evt).expect("serialize r2 event");
            let back: CoreEvent = serde_json::from_str(&json).expect("deserialize r2 event");
            assert_eq!(evt, &back);
        }

        // Legacy minimal UpdateStatusSnapshot JSON must deserialize cleanly via serde defaults.
        let minimal_snap: UpdateStatusSnapshot =
            serde_json::from_str("{}").expect("empty update snapshot json");
        assert_eq!(minimal_snap.state, UpdateState::Idle);
        assert_eq!(minimal_snap.last_checked_epoch_ms, None);
        assert_eq!(minimal_snap.next_check_epoch_ms, None);
        assert_eq!(minimal_snap.signing_warning, None);
    }

    #[test]
    fn debug_format_redacts_secret_command_event_and_cert_fields() {
        let cid = ClusterId::from("prod-payments");
        let key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("payments".to_owned()),
            name: "stripe-creds".to_owned(),
            uid: ResourceUid::from("uid-sec-1"),
        };

        let prom_secret = "prom-super-secret-token-98765";
        let prom_cmd = CoreCommand::ConfigureExternalPrometheus {
            cluster_id: cid.clone(),
            config: ExternalPrometheusConfig::default(),
            secret_token: Some(RedactedSecret::new(prom_secret)),
        };
        let prom_dbg = format!("{prom_cmd:?}");
        assert!(
            !prom_dbg.contains(prom_secret),
            "ConfigureExternalPrometheus Debug leaked secret: {prom_dbg}"
        );
        assert!(prom_dbg.contains("[REDACTED]"));

        let mut decoded_keys = std::collections::BTreeMap::new();
        decoded_keys.insert("password".to_owned(), "hunter2-plaintext-secret".to_owned());
        decoded_keys.insert("tls.key".to_owned(), "PRIVATE_KEY_MATERIAL_ABC".to_owned());
        let revealed_evt = CoreEvent::SecretRevealed {
            key: key.clone(),
            decoded_keys,
        };
        let revealed_dbg = format!("{revealed_evt:?}");
        assert!(!revealed_dbg.contains("hunter2-plaintext-secret"));
        assert!(!revealed_dbg.contains("PRIVATE_KEY_MATERIAL_ABC"));
        assert!(revealed_dbg.contains("[REDACTED]"));

        let sa_token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.sa-secret-payload";
        let sa_evt = CoreEvent::ServiceAccountKubeconfigExported {
            cluster_id: cid,
            namespace: "payments".to_owned(),
            service_account: "deployer".to_owned(),
            kubeconfig_yaml: format!("users:\n- user:\n    token: {sa_token}\n"),
        };
        let sa_dbg = format!("{sa_evt:?}");
        assert!(!sa_dbg.contains(sa_token));
        assert!(sa_dbg.contains("[REDACTED]"));

        let patch_entry = SecretPatchEntry {
            key: "db_pass".to_owned(),
            value_utf8: Some("utf8-super-secret".to_owned()),
            value_base64: Some("YmFzZTY0LXNlY3JldA==".to_owned()),
            delete: false,
        };
        let patch_dbg = format!("{patch_entry:?}");
        assert!(!patch_dbg.contains("utf8-super-secret"));
        assert!(!patch_dbg.contains("YmFzZTY0LXNlY3JldA=="));
        assert!(patch_dbg.contains("[REDACTED]"));

        let patch_cmd = CoreCommand::PatchSecretData {
            key,
            entries: vec![patch_entry],
        };
        let patch_cmd_dbg = format!("{patch_cmd:?}");
        assert!(!patch_cmd_dbg.contains("utf8-super-secret"));
        assert!(!patch_cmd_dbg.contains("YmFzZTY0LXNlY3JldA=="));

        let mcp_cfg = McpConfig {
            auth_token: Some(RedactedSecret::new("mcp-bearer-secret-42")),
            ..McpConfig::default()
        };
        let mcp_dbg = format!("{mcp_cfg:?}");
        assert!(!mcp_dbg.contains("mcp-bearer-secret-42"));
        assert!(mcp_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn app_config_prod_name_heuristic_and_inferred_override_preserves_read_only_lock() {
        assert!(AppConfig::is_production_cluster_name("prod-us-east-1"));
        assert!(AppConfig::is_production_cluster_name("eks/production/core"));
        assert!(AppConfig::is_production_cluster_name("gke_prd_eu"));
        assert!(AppConfig::is_production_cluster_name("live:payments"));
        assert!(!AppConfig::is_production_cluster_name("dev-local"));
        assert!(!AppConfig::is_production_cluster_name("staging-eu"));
        assert!(!AppConfig::is_production_cluster_name("reproduce-bug"));

        let mut cfg = AppConfig::default();
        let prod_id = ClusterId::from("prod-payments");
        let dev_id = ClusterId::from("dev-sandbox");

        // Unconfigured prod cluster infers production + read_only.
        assert!(cfg.is_cluster_production(&prod_id));
        assert!(cfg.is_cluster_read_only(&prod_id));
        assert!(!cfg.is_cluster_production(&dev_id));
        assert!(!cfg.is_cluster_read_only(&dev_id));

        // Mutating an unrelated setting via cluster_override_or_inferred_mut preserves prod lock.
        cfg.cluster_override_or_inferred_mut(&prod_id)
            .ca_bundle_path = Some("/etc/ssl/corp.pem".to_owned());
        let prod_ov = cfg.cluster_overrides.get(&prod_id).unwrap();
        assert_eq!(prod_ov.environment, ClusterEnvironment::Production);
        assert!(prod_ov.read_only);
        assert!(cfg.is_cluster_production(&prod_id));
        assert!(cfg.is_cluster_read_only(&prod_id));

        // Dev cluster remains writable + Development.
        cfg.cluster_override_or_inferred_mut(&dev_id)
            .network_profile_id = Some("corp-proxy".to_owned());
        let dev_ov = cfg.cluster_overrides.get(&dev_id).unwrap();
        assert_eq!(dev_ov.environment, ClusterEnvironment::Development);
        assert!(!dev_ov.read_only);
    }

    #[test]
    fn sec01_sec06_sec07_mutation_classification_and_new_security_fields_serde_defaults() {
        let cid = ClusterId::from("prod-eu");

        for cmd in [
            CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new("dbg-1"),
                target: TerminalTarget::NodeDebugShell {
                    cluster_id: cid.clone(),
                    node_name: "node-1".to_owned(),
                    image: "busybox".to_owned(),
                    confirmation_name: None,
                },
                size: TerminalSize::default(),
            },
            CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new("exec-1"),
                target: TerminalTarget::PodExec {
                    cluster_id: cid.clone(),
                    namespace: "default".to_owned(),
                    pod: "api-0".to_owned(),
                    container: "api".to_owned(),
                    command: vec!["/bin/sh".to_owned()],
                },
                size: TerminalSize::default(),
            },
            CoreCommand::OpenTerminal {
                session_id: TerminalSessionId::new("attach-1"),
                target: TerminalTarget::PodAttach {
                    cluster_id: cid.clone(),
                    namespace: "default".to_owned(),
                    pod: "api-0".to_owned(),
                    container: "api".to_owned(),
                },
                size: TerminalSize::default(),
            },
            CoreCommand::AttachPod {
                session_id: TerminalSessionId::new("attach-2"),
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                pod: "api-0".to_owned(),
                container: "api".to_owned(),
                size: TerminalSize::default(),
            },
            CoreCommand::ExportServiceAccountKubeconfig {
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                service_account: "deployer".to_owned(),
                expiration_seconds: 3600,
            },
            CoreCommand::RunPluginAction {
                plugin_id: "restart".to_owned(),
                cluster_id: Some(cid.clone()),
                target: None,
                container: None,
                confirmation_name: None,
            },
        ] {
            assert!(cmd.is_cluster_mutation(), "expected mutation: {cmd:?}");
            assert_eq!(cmd.target_cluster_id(), Some(&cid));
        }

        // LocalContextShell stays non-mutation.
        let local_shell = CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("local-1"),
            target: TerminalTarget::LocalContextShell {
                cluster_id: cid.clone(),
                namespace: None,
                shell: None,
            },
            size: TerminalSize::default(),
        };
        assert!(!local_shell.is_cluster_mutation());
        assert_eq!(local_shell.target_cluster_id(), Some(&cid));

        // Legacy JSON without new security fields deserializes safely with fail-closed defaults.
        let legacy_pf: PortForwardSpec = serde_json::from_str(
            r#"{"id":"pf-1","cluster_id":"dev","namespace":"default","target":{"kind":"pod","name":"web","remote_port":80},"local_host":"127.0.0.1","local_port":8080,"friendly_alias":null,"auto_reconnect":true}"#,
        )
        .unwrap();
        assert!(!legacy_pf.allow_non_loopback);

        let legacy_mcp: McpConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy_mcp.allow_cluster_scoped);
        assert!(legacy_mcp.allowed_kinds.is_empty());
        assert!(legacy_mcp.denied_kinds.is_empty());
        assert!(legacy_mcp.auth_token.is_none());

        let legacy_prom: ExternalPrometheusConfig =
            serde_json::from_str(r#"{"external_url":"https://prom.example.com"}"#).unwrap();
        assert!(!legacy_prom.allow_insecure_http);

        let legacy_ai: AiConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy_ai.allow_insecure_http);

        let legacy_plugin: PluginActionDef =
            serde_json::from_str(r#"{"id":"p1","name":"P1","command":"kubectl"}"#).unwrap();
        assert!(!legacy_plugin.read_only_safe);
    }

    #[test]
    fn error_log_commands_and_events_serde_round_trip_and_non_mutating() {
        let entry = AppErrorLogEntry {
            id: 42,
            timestamp_epoch_ms: 1_750_000_000_000,
            severity: AppErrorSeverity::Error,
            source: AppErrorSource::K8s,
            target: "clustivo_k8s::watch".to_owned(),
            error_kind: Some(ErrorKind::Forbidden),
            error_code: Some("K8S_WATCH_403".to_owned()),
            os_errno: None,
            cluster_id: Some(ClusterId::from("prod-us-east")),
            message: "RBAC forbidden watching secrets".to_owned(),
            detail: Some("HTTP 403".to_owned()),
            callsite: Some("crates/clustivo-k8s/src/watch.rs:120".to_owned()),
            thread_name: Some("tokio-runtime-worker".to_owned()),
            span_trace: vec!["watch_pods".to_owned()],
            session_id: Some("gui-1234-abcdef".to_owned()),
            app_version: Some("0.1.0".to_owned()),
            schema_version: Some(3),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 3,
            first_seen_epoch_ms: Some(1_750_000_000_000),
            last_seen_epoch_ms: Some(1_750_000_020_000),
        };

        let commands = [
            CoreCommand::ListAppErrorLogs {
                filter: AppErrorLogFilter::default(),
            },
            CoreCommand::RecordAppErrorLog {
                entry: entry.clone(),
            },
            CoreCommand::ClearAppErrorLogs {
                cleared_before_epoch_ms: Some(1_750_000_050_000),
            },
            CoreCommand::ExportDiagnosticReport {
                filter: AppErrorLogFilter {
                    min_severity: Some(AppErrorSeverity::Warn),
                    ..AppErrorLogFilter::default()
                },
                format: DiagnosticExportFormat::Markdown,
                output_path: None,
                active_view: Some("error_logs".to_owned()),
                breadcrumbs: vec![DiagnosticBreadcrumb {
                    timestamp_epoch_ms: 1_750_000_000_000,
                    kind: DiagnosticBreadcrumbKind::Nav,
                    summary: "Opened Error Logs".to_owned(),
                }],
            },
            CoreCommand::OpenAppLogFile,
        ];

        for cmd in &commands {
            assert!(
                !cmd.is_cluster_mutation(),
                "error log command must never be a cluster mutation: {cmd:?}"
            );
            let json = serde_json::to_string(cmd).expect("serialize error log cmd");
            let back: CoreCommand = serde_json::from_str(&json).expect("deserialize error log cmd");
            assert_eq!(cmd, &back);
        }

        let events = [
            CoreEvent::AppErrorLogsLoaded {
                entries: vec![entry.clone()],
                total_stored: 1,
                log_file_path: "/tmp/clustivo.log".to_owned(),
            },
            CoreEvent::AppErrorLogRecorded(entry),
            CoreEvent::AppErrorLogsCleared {
                deleted_rows: 5,
                cleared_at_epoch_ms: 1_750_000_100_000,
            },
            CoreEvent::DiagnosticReportExported(DiagnosticBundleSummary {
                saved_path: "/tmp/reports/diagnostic-report.md".to_owned(),
                format: DiagnosticExportFormat::Markdown,
                entry_count: 1,
                bytes_written: 512,
                redacted_lines: 2,
                generated_at_epoch_ms: 1_750_000_100_000,
                preview: "## Clustivo Diagnostic Report".to_owned(),
            }),
        ];

        for evt in &events {
            let json = serde_json::to_string(evt).expect("serialize error log evt");
            let back: CoreEvent = serde_json::from_str(&json).expect("deserialize error log evt");
            assert_eq!(evt, &back);
            assert!(!format!("{evt:?}").is_empty());
        }
    }
}

#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Comprehensive Wave B2 integration suite covering:
//! - Exhaustive `SafetyGuard` mutation invariant (`is_cluster_mutation() == true` => `Some(MutationAction)`)
//! - `F-20.8` Break-Glass Production Unlock: unlock/revoke/auto-relock, dual SQLite audit trail,
//!   and strict invariants (NEVER bypasses `global_read_only` or Production confirmation gates)
//! - `F-20.2` Orphan Sweeper backup-before-delete + Prod confirmation + SQLite audit
//! - `F-20.5` In-place Pod vertical resize dry-run preview, Prod gate, `resizePolicy`, & VAC update
//! - `F-23.6` Traffic Intercept Read-Only block, `--steal` warning & high-risk gate, Prod confirm
//! - Remaining Track 3 fixes (`T3-08`, `T3-13`, `T3-20`, `T3-22`, `T3-34`, `T3-36`, `DaemonTopicSet(u16)`)
//! - Complete offline `MockCoreBackend` execution of ALL 16 `F-20` + ALL 32 `F-23` commands
//! - Live `RealCoreBackend` + `FakeKubeServer` E2E verification for `F-20` & `F-23` subsystems

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use clustivo_core::daemon::{
    DaemonEventBus, DaemonPushPayload, DaemonTopic, DaemonTopicSet, is_retained_topic,
};
use clustivo_core::{
    BreakGlassStore, CoreBackend, DEV_CLUSTER_ID, MockCoreBackend, MutationAction, PROD_CLUSTER_ID,
    RealCoreBackend, SafetyGuard, encode_wasm_with_abi_v1_descriptor,
};
use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_platform::{LocalStore, MockKeychainBackend, StandardPaths, save_config_atomic};
use clustivo_types::{
    AppConfig, AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin, AppErrorSeverity,
    AppErrorSource, AppProject, ArgoSyncOptions, BreakGlassDuration, ClusterEnvironment, ClusterId,
    ClusterSnapshot, ClusterUserSettings, ClusterWorkspaceDef, ContainerResizePolicy, CoreCommand,
    CoreEvent, DiagnosticExportFormat, DrainOptions, EphemeralContainerSpec, ErrorKind,
    ExternalPrometheusConfig, GitForgeCliKind, GitOpsPrRequest, GitOpsTool, GlobalSearchQuery,
    HealthLevel, HelmInstallSpec, HelmUpgradeSpec, HttpBenchmarkSpec, HubbleStreamFilter,
    LocalClusterActionKind, LocalClusterActionSpec, LocalClusterProvider, LogStreamId,
    LogStreamSpec, LogTarget, NodeTaintLabelPatch, ObjectKey, PodContainerResizeSpec,
    PortForwardId, PortForwardSpec, PortForwardTarget, PromQlQuerySpec, RedactedSecret,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, RuntimeAlertCategory,
    RuntimeSecurityAlert, RuntimeSecuritySource, SecretPatchEntry, SecuritySeverity,
    SweepAllFilter, SyncConflictResolution, TeamSyncBackendKind, TeamSyncConfig,
    TemplatePreviewRequest, TerminalSessionId, TerminalSize, TerminalTarget, TopologyLayoutKind,
    TrafficInterceptMode, TrafficInterceptSpec, TrafficInterceptTool, UpdateSettings,
    WasmExtensionInstallSpec, WasmHostDispatchRequest, WebAuthMode, WebServerConfig,
    WebServerState,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn run_cmd(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> (Result<(), clustivo_types::AppError>, Vec<CoreEvent>) {
    let (tx, mut rx) = mpsc::channel(128);
    let res = backend.execute(cmd, tx, CancellationToken::new()).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    (res, events)
}

fn sample_key(cluster: &str, kind: ResourceKindRef, ns: Option<&str>, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind,
        namespace: ns.map(str::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::from(format!("uid-{name}")),
    }
}

fn sample_intercept_spec(
    cluster: &str,
    mode: TrafficInterceptMode,
    confirm: Option<&str>,
) -> TrafficInterceptSpec {
    TrafficInterceptSpec {
        tool: TrafficInterceptTool::MirrorD,
        mode,
        target: sample_key(
            cluster,
            ResourceKindRef::deployment(),
            Some("default"),
            "payments-api",
        ),
        container: Some("api".to_owned()),
        local_port: Some(8080),
        remote_port: Some(8080),
        http_header_filter: Some("X-Canary: true".to_owned()),
        http_path_filter: Some("/v1/pay".to_owned()),
        queue_split_filters: BTreeMap::new(),
        exclude_env_vars: Vec::new(),
        local_command: vec!["echo".to_owned(), "intercept-ok".to_owned()],
        bpf_filter: None,
        pcap_output_filename: None,
        confirmation_name: confirm.map(str::to_owned),
    }
}

#[test]
fn safety_guard_exhaustive_mutation_invariant_and_apply_yaml_prompt() {
    let dev = ClusterId::from("dev-cluster");
    let pod_key = sample_key(
        "dev-cluster",
        ResourceKindRef::pod(),
        Some("default"),
        "web-0",
    );
    let deploy_key = sample_key(
        "dev-cluster",
        ResourceKindRef::deployment(),
        Some("default"),
        "web",
    );
    let pvc_key = sample_key(
        "dev-cluster",
        ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "PersistentVolumeClaim".to_owned(),
            plural: "persistentvolumeclaims".to_owned(),
            namespaced: true,
            short_names: vec!["pvc".to_owned()],
            category: ResourceCategory::Storage,
        },
        Some("default"),
        "data-0",
    );

    let all_commands: Vec<CoreCommand> = vec![
        CoreCommand::ReloadKubeconfigs,
        CoreCommand::ConnectCluster {
            cluster_id: dev.clone(),
        },
        CoreCommand::DisconnectCluster {
            cluster_id: dev.clone(),
        },
        CoreCommand::ReauthCluster {
            cluster_id: dev.clone(),
        },
        CoreCommand::ProbeControlPlane {
            cluster_id: dev.clone(),
        },
        CoreCommand::EvaluateRbac {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![dev.clone()],
            kind: ResourceKindRef::pod(),
            namespace: None,
            namespaces: Vec::new(),
        },
        CoreCommand::UnwatchResourceKind {
            cluster_id: dev.clone(),
            kind: ResourceKindRef::pod(),
        },
        CoreCommand::FetchResourceFull {
            key: pod_key.clone(),
            strip_managed_fields: true,
        },
        CoreCommand::DiffResources {
            left: Box::new(pod_key.clone()),
            right: Box::new(pod_key.clone()),
            strip_volatile: true,
        },
        CoreCommand::SweepAllResources {
            filter: SweepAllFilter::default(),
        },
        CoreCommand::RunJsonPathQuery {
            cluster_id: dev.clone(),
            kind: ResourceKindRef::pod(),
            namespace: None,
            expression: "$.metadata.name".to_owned(),
        },
        CoreCommand::DryRunApplyYaml {
            cluster_id: dev.clone(),
            yaml: String::new(),
        },
        CoreCommand::ApplyYaml {
            cluster_id: dev.clone(),
            yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n".to_owned(),
            force_conflicts: false,
            confirmation_name: None,
        },
        CoreCommand::ApplyYaml {
            cluster_id: dev.clone(),
            yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n".to_owned(),
            force_conflicts: true,
            confirmation_name: None,
        },
        CoreCommand::ScaleWorkload {
            key: deploy_key.clone(),
            replicas: 2,
        },
        CoreCommand::RolloutRestart {
            key: deploy_key.clone(),
        },
        CoreCommand::RolloutPause {
            key: deploy_key.clone(),
        },
        CoreCommand::RolloutResume {
            key: deploy_key.clone(),
        },
        CoreCommand::RolloutRollback {
            key: deploy_key.clone(),
            to_revision: Some(1),
        },
        CoreCommand::TriggerCronJob {
            key: deploy_key.clone(),
        },
        CoreCommand::SuspendJobOrCronJob {
            key: deploy_key.clone(),
            suspend: true,
        },
        CoreCommand::EvictPod {
            key: pod_key.clone(),
            grace_period_seconds: None,
        },
        CoreCommand::ResizePvc {
            key: pvc_key.clone(),
            new_size: "20Gi".to_owned(),
        },
        CoreCommand::SetDefaultIngressClass {
            key: deploy_key.clone(),
        },
        CoreCommand::PatchSecretData {
            key: pod_key.clone(),
            entries: vec![SecretPatchEntry {
                key: "k".to_owned(),
                value_utf8: Some("v".to_owned()),
                value_base64: None,
                delete: false,
            }],
        },
        CoreCommand::DeleteResource {
            key: pod_key.clone(),
            force: false,
            confirmation_name: None,
        },
        CoreCommand::DeleteResource {
            key: pod_key.clone(),
            force: true,
            confirmation_name: None,
        },
        CoreCommand::ForceFinalize {
            key: pod_key.clone(),
            confirmation_name: None,
        },
        CoreCommand::RevealSecret {
            key: pod_key.clone(),
        },
        CoreCommand::CordonNode {
            cluster_id: dev.clone(),
            node_name: "node-1".to_owned(),
        },
        CoreCommand::UncordonNode {
            cluster_id: dev.clone(),
            node_name: "node-1".to_owned(),
        },
        CoreCommand::DrainNode {
            cluster_id: dev.clone(),
            node_name: "node-1".to_owned(),
            options: DrainOptions {
                dry_run: true,
                ..DrainOptions::default()
            },
            confirmation_name: None,
        },
        CoreCommand::DrainNode {
            cluster_id: dev.clone(),
            node_name: "node-1".to_owned(),
            options: DrainOptions {
                dry_run: false,
                ..DrainOptions::default()
            },
            confirmation_name: None,
        },
        CoreCommand::PatchNodeTaintsLabels {
            cluster_id: dev.clone(),
            node_name: "node-1".to_owned(),
            patch: NodeTaintLabelPatch::default(),
        },
        CoreCommand::StartLogStream(Box::new(LogStreamSpec {
            stream_id: LogStreamId::new("l1"),
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            target: LogTarget::Pod {
                name: "web-0".to_owned(),
                container: None,
            },
            follow: false,
            previous: false,
            timestamps: false,
            tail_lines: Some(10),
            since_seconds: None,
            max_concurrent_streams: 4,
            include_init_containers: false,
            watch_rollout: true,
            additional_namespaces: Vec::new(),
            additional_cluster_ids: Vec::new(),
        })),
        CoreCommand::StopLogStream {
            stream_id: LogStreamId::new("l1"),
        },
        CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("t1"),
            target: TerminalTarget::LocalContextShell {
                cluster_id: dev.clone(),
                namespace: None,
                shell: None,
            },
            size: TerminalSize::default(),
        },
        CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("t2"),
            target: TerminalTarget::PodExec {
                cluster_id: dev.clone(),
                namespace: "default".to_owned(),
                pod: "web-0".to_owned(),
                container: "web".to_owned(),
                command: vec!["sh".to_owned()],
            },
            size: TerminalSize::default(),
        },
        CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("t3"),
            target: TerminalTarget::PodAttach {
                cluster_id: dev.clone(),
                namespace: "default".to_owned(),
                pod: "web-0".to_owned(),
                container: "web".to_owned(),
            },
            size: TerminalSize::default(),
        },
        CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("t4"),
            target: TerminalTarget::NodeDebugShell {
                cluster_id: dev.clone(),
                node_name: "node-1".to_owned(),
                image: "busybox".to_owned(),
                confirmation_name: None,
            },
            size: TerminalSize::default(),
        },
        CoreCommand::AttachPod {
            session_id: TerminalSessionId::new("t5"),
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            pod: "web-0".to_owned(),
            container: "web".to_owned(),
            size: TerminalSize::default(),
        },
        CoreCommand::AttachEphemeralContainer {
            key: pod_key.clone(),
            spec: EphemeralContainerSpec {
                name: "dbg".to_owned(),
                image: "busybox".to_owned(),
                target_container: None,
                command: vec!["sh".to_owned()],
            },
        },
        CoreCommand::ListContainerFiles {
            key: pod_key.clone(),
            container: "web".to_owned(),
            path: "/".to_owned(),
        },
        CoreCommand::ReadContainerFile {
            key: pod_key.clone(),
            container: "web".to_owned(),
            path: "/etc/hosts".to_owned(),
            max_bytes: 1024,
        },
        CoreCommand::TerminalInput {
            session_id: TerminalSessionId::new("t1"),
            data: vec![b'\n'],
        },
        CoreCommand::TerminalResize {
            session_id: TerminalSessionId::new("t1"),
            size: TerminalSize::default(),
        },
        CoreCommand::CloseTerminal {
            session_id: TerminalSessionId::new("t1"),
        },
        CoreCommand::StartPortForward(PortForwardSpec {
            id: PortForwardId::new("pf1"),
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            target: PortForwardTarget::Pod {
                name: "web-0".to_owned(),
                remote_port: 8080,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        }),
        CoreCommand::StopPortForward {
            id: PortForwardId::new("pf1"),
        },
        CoreCommand::SavePortForwardPreset(PortForwardSpec {
            id: PortForwardId::new("pf1"),
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            target: PortForwardTarget::Pod {
                name: "web-0".to_owned(),
                remote_port: 8080,
            },
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            friendly_alias: None,
            auto_reconnect: false,
            allow_non_loopback: false,
        }),
        CoreCommand::LoadSavedPortForwards,
        CoreCommand::RunHttpBenchmark(HttpBenchmarkSpec {
            port_forward_id: PortForwardId::new("pf-1"),
            path: "/healthz".to_owned(),
            method: "GET".to_owned(),
            headers: BTreeMap::new(),
            concurrency: 1,
            total_requests: 1,
            timeout_ms: 1000,
            ..HttpBenchmarkSpec::default()
        }),
        CoreCommand::BuildChangeTimeline {
            cluster_id: dev.clone(),
            namespace: None,
            since_epoch_ms: None,
        },
        CoreCommand::BuildNodeTopology {
            cluster_id: dev.clone(),
        },
        CoreCommand::LoadAuditHistory {
            cluster_id: None,
            limit: 10,
        },
        CoreCommand::SaveConfigSnapshot {
            cluster_id: dev.clone(),
            label: "s1".to_owned(),
        },
        CoreCommand::ListConfigSnapshots {
            cluster_id: dev.clone(),
        },
        CoreCommand::DiffConfigSnapshots {
            left_id: "a".to_owned(),
            right_id: "b".to_owned(),
        },
        CoreCommand::SaveAppProject(AppProject::default()),
        CoreCommand::ListAppProjects,
        CoreCommand::DeleteAppProject {
            project_id: "p1".to_owned(),
        },
        CoreCommand::ListHelmReleases {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::InspectHelmRelease {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            name: "rel".to_owned(),
            revision: 1,
        },
        CoreCommand::DiffHelmRevisions {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            name: "rel".to_owned(),
            from_rev: 1,
            to_rev: 2,
        },
        CoreCommand::HelmListRepos,
        CoreCommand::HelmAddRepo {
            name: "bitnami".to_owned(),
            url: "https://charts.bitnami.com/bitnami".to_owned(),
        },
        CoreCommand::HelmUpdateRepos,
        CoreCommand::HelmSearchCharts {
            query: "nginx".to_owned(),
            repo: None,
        },
        CoreCommand::HelmFetchChartReadme {
            chart_ref: "bitnami/nginx".to_owned(),
            version: None,
        },
        CoreCommand::HelmInstall(HelmInstallSpec {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "rel".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            version: None,
            values_yaml: String::new(),
            create_namespace: false,
            dry_run: true,
        }),
        CoreCommand::HelmInstall(HelmInstallSpec {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "rel".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            version: None,
            values_yaml: String::new(),
            create_namespace: false,
            dry_run: false,
        }),
        CoreCommand::HelmUpgrade(HelmUpgradeSpec {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "rel".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            version: None,
            values_yaml: String::new(),
            atomic: false,
            dry_run: true,
        }),
        CoreCommand::HelmUpgrade(HelmUpgradeSpec {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "rel".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            version: None,
            values_yaml: String::new(),
            atomic: false,
            dry_run: false,
        }),
        CoreCommand::HelmRollback {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "rel".to_owned(),
            revision: 1,
        },
        CoreCommand::HelmUninstall {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            release_name: "rel".to_owned(),
            keep_history: false,
            confirmation_name: None,
        },
        CoreCommand::HelmTemplateDryRun {
            release_name: "rel".to_owned(),
            namespace: "default".to_owned(),
            chart_ref: "bitnami/nginx".to_owned(),
            values_yaml: String::new(),
        },
        CoreCommand::GitOpsSync {
            key: deploy_key.clone(),
            options: ArgoSyncOptions {
                dry_run: true,
                ..ArgoSyncOptions::default()
            },
        },
        CoreCommand::GitOpsSync {
            key: deploy_key.clone(),
            options: ArgoSyncOptions {
                dry_run: false,
                ..ArgoSyncOptions::default()
            },
        },
        CoreCommand::GitOpsReconcile {
            key: deploy_key.clone(),
            tool: GitOpsTool::FluxKustomization,
        },
        CoreCommand::GitOpsSuspend {
            key: deploy_key.clone(),
            tool: GitOpsTool::FluxKustomization,
            suspend: true,
        },
        CoreCommand::BuildGitOpsFleetMatrix {
            cluster_ids: vec![dev.clone()],
        },
        CoreCommand::RunSanitizer {
            cluster_id: dev.clone(),
        },
        CoreCommand::BuildTopology {
            cluster_id: dev.clone(),
            namespace: None,
            layout: TopologyLayoutKind::Architecture,
            hidden_kinds: Vec::new(),
            ego_center: None,
            ego_hops: 1,
        },
        CoreCommand::BuildXRayTree {
            cluster_id: dev.clone(),
            namespace: None,
            root: None,
        },
        CoreCommand::ComputeCapacityMatrix {
            cluster_ids: vec![dev.clone()],
        },
        CoreCommand::ComputeReachability {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
        },
        CoreCommand::BuildRbacSubjectTree {
            cluster_id: dev.clone(),
        },
        CoreCommand::PollMetrics {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::RunPromQlQuery(PromQlQuerySpec {
            cluster_id: dev.clone(),
            query: "up".to_owned(),
            kind: Default::default(),
            start_epoch_ms: None,
            end_epoch_ms: None,
            step_secs: None,
        }),
        CoreCommand::ListPrometheusAlerts {
            cluster_id: dev.clone(),
        },
        CoreCommand::FetchKubeletNodeStats {
            cluster_id: dev.clone(),
            node_name: "node-1".to_owned(),
        },
        CoreCommand::ConfigureExternalPrometheus {
            cluster_id: dev.clone(),
            config: Box::new(ExternalPrometheusConfig::default()),
            secret_token: None,
        },
        CoreCommand::RunUpgradeReadinessScan {
            cluster_id: dev.clone(),
            target_version: "1.35".to_owned(),
        },
        CoreCommand::InspectTlsCerts {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::AnalyzeCloudIam {
            cluster_id: dev.clone(),
        },
        CoreCommand::ExportServiceAccountKubeconfig {
            cluster_id: dev.clone(),
            namespace: "default".to_owned(),
            service_account: "default".to_owned(),
            expiration_seconds: 3600,
        },
        CoreCommand::RunTrivyScan {
            cluster_id: dev.clone(),
            target_image: Some("nginx:latest".to_owned()),
            manifest_yaml: None,
            include_sbom: false,
            skip_cve: false,
        },
        CoreCommand::ListSecurityReports {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::RunCustomPolicyPack {
            cluster_id: dev.clone(),
            pack_id: "default-guardrails".to_owned(),
        },
        CoreCommand::ExportSarif {
            cluster_id: dev.clone(),
            pack_id: Some("default-guardrails".to_owned()),
        },
        CoreCommand::FetchOpenApiSchema {
            cluster_id: dev.clone(),
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
        },
        CoreCommand::ListYamlTemplates {
            cluster_id: Some(dev.clone()),
        },
        CoreCommand::ComputeRightsizing {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::FetchOpenCostAllocation {
            cluster_id: dev.clone(),
            window: "24h".to_owned(),
        },
        CoreCommand::RunPluginAction {
            plugin_id: "kubectl-neat".to_owned(),
            cluster_id: Some(dev.clone()),
            target: Some(pod_key.clone()),
            container: None,
            confirmation_name: None,
        },
        CoreCommand::DeleteOrphanedResources {
            cluster_id: dev.clone(),
            keys: vec![pod_key.clone()],
            confirmation_name: None,
        },
        CoreCommand::ResizePodInPlace {
            key: pod_key.clone(),
            container_resizes: vec![PodContainerResizeSpec {
                container_name: "web".to_owned(),
                cpu_request: Some("250m".to_owned()),
                cpu_limit: Some("500m".to_owned()),
                memory_request: Some("256Mi".to_owned()),
                memory_limit: Some("512Mi".to_owned()),
                cpu_restart_policy: ContainerResizePolicy::NotRequired,
                memory_restart_policy: ContainerResizePolicy::NotRequired,
            }],
            confirmation_name: None,
        },
        CoreCommand::UpdatePvcVolumeAttributesClass {
            key: pvc_key.clone(),
            class_name: "ebs.csi.aws.com-gp3-high".to_owned(),
            confirmation_name: None,
        },
        CoreCommand::LaunchTrafficIntercept {
            session_id: TerminalSessionId::new("ic-1"),
            spec: Box::new(sample_intercept_spec(
                "dev-cluster",
                TrafficInterceptMode::Mirror,
                None,
            )),
            size: TerminalSize::default(),
        },
        CoreCommand::LaunchTrafficIntercept {
            session_id: TerminalSessionId::new("ic-2"),
            spec: Box::new(sample_intercept_spec(
                "dev-cluster",
                TrafficInterceptMode::Steal,
                None,
            )),
            size: TerminalSize::default(),
        },
        CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
            provider: LocalClusterProvider::K3d,
            action: LocalClusterActionKind::Create,
            cluster_name: "local-dev".to_owned(),
            ..LocalClusterActionSpec::default()
        }),
        CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
            provider: LocalClusterProvider::VCluster,
            action: LocalClusterActionKind::Create,
            cluster_name: "vc-team".to_owned(),
            host_cluster_id: Some(dev.clone()),
            host_namespace: Some("vcluster".to_owned()),
            ..LocalClusterActionSpec::default()
        }),
        CoreCommand::ComputeYamlBlame {
            key: pod_key.clone(),
        },
        CoreCommand::ScanOrphanedResources {
            cluster_id: dev.clone(),
            namespace: None,
            include_kinds: Vec::new(),
        },
        CoreCommand::InspectPolicyReports {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::AnalyzeAttackPaths {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::PreviewResizePodInPlace {
            key: pod_key.clone(),
            container_resizes: Vec::new(),
        },
        CoreCommand::ComputePodStartupWaterfall {
            key: pod_key.clone(),
        },
        CoreCommand::BuildIncidents {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::ComputePvcDiskUsage {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::SaveClusterWorkspace(ClusterWorkspaceDef::default()),
        CoreCommand::DeleteClusterWorkspace {
            workspace_id: "ws-1".to_owned(),
        },
        CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery::default()),
        CoreCommand::UnlockClusterTemporarily {
            cluster_id: dev.clone(),
            confirmation_name: "dev-cluster".to_owned(),
            duration: BreakGlassDuration::Minutes15,
            reason: None,
        },
        CoreCommand::RelockCluster {
            cluster_id: dev.clone(),
        },
        CoreCommand::ConfigureTeamSync {
            config: Box::new(TeamSyncConfig::default()),
            passphrase: None,
            backend_secret: None,
        },
        CoreCommand::ListTeamSyncSpaces,
        CoreCommand::PreviewTeamSyncDiff {
            space_id: "team".to_owned(),
        },
        CoreCommand::PullTeamSyncSpace {
            space_id: "team".to_owned(),
            allow_import_plugins: false,
        },
        CoreCommand::PushTeamSyncSpace {
            space_id: "team".to_owned(),
            force: false,
        },
        CoreCommand::ResolveTeamSyncConflict {
            space_id: "team".to_owned(),
            resolution: SyncConflictResolution::AcceptRemote,
        },
        CoreCommand::StartWebServer(Box::default()),
        CoreCommand::StopWebServer,
        CoreCommand::GetWebServerStatus,
        CoreCommand::FetchHubbleL7Flows(HubbleStreamFilter {
            cluster_id: dev.clone(),
            ..HubbleStreamFilter::default()
        }),
        CoreCommand::StartHubbleFlowStream(HubbleStreamFilter {
            cluster_id: dev.clone(),
            ..HubbleStreamFilter::default()
        }),
        CoreCommand::StopHubbleFlowStream {
            cluster_id: dev.clone(),
        },
        CoreCommand::BuildOptimizationPlan {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::CreateGitOpsPr(Box::default()),
        CoreCommand::ProbeLocalClusterProviders,
        CoreCommand::InspectClusterApi {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::ProbeTrafficInterceptTools,
        CoreCommand::PreviewTrafficIntercept(Box::new(sample_intercept_spec(
            "dev-cluster",
            TrafficInterceptMode::Mirror,
            None,
        ))),
        CoreCommand::InspectPipelines {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::InspectRuntimeSecurity {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::StartRuntimeSecurityStream {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::StopRuntimeSecurityStream {
            cluster_id: dev.clone(),
        },
        CoreCommand::StartFalcoWebhookReceiver {
            port: 0,
            auth_token: None,
            cluster_id: None,
        },
        CoreCommand::StopFalcoWebhookReceiver,
        CoreCommand::InspectFederation {
            cluster_id: dev.clone(),
            namespace: None,
        },
        CoreCommand::RenderTemplatePreview(TemplatePreviewRequest::default()),
        CoreCommand::InstallWasmExtension(WasmExtensionInstallSpec::default()),
        CoreCommand::SetWasmExtensionEnabled {
            extension_id: "ext".to_owned(),
            enabled: true,
        },
        CoreCommand::RemoveWasmExtension {
            extension_id: "ext".to_owned(),
        },
        CoreCommand::DispatchWasmExtensionReadOnly(WasmHostDispatchRequest::default()),
        CoreCommand::CheckForUpdates { force: false },
        CoreCommand::SetUpdateSettings {
            settings: UpdateSettings::default(),
        },
        CoreCommand::ListAppErrorLogs {
            filter: AppErrorLogFilter::default(),
        },
        CoreCommand::RecordAppErrorLog {
            entry: Box::new(AppErrorLogEntry {
                id: 0,
                timestamp_epoch_ms: 0,
                severity: AppErrorSeverity::Error,
                source: AppErrorSource::Core,
                target: "clustivo_core::test".to_owned(),
                error_kind: None,
                error_code: None,
                os_errno: None,
                cluster_id: None,
                message: "sample".to_owned(),
                detail: None,
                callsite: None,
                thread_name: None,
                span_trace: Vec::new(),
                session_id: None,
                app_version: None,
                schema_version: None,
                origin: AppErrorLogOrigin::Live,
                occurrence_count: 1,
                first_seen_epoch_ms: None,
                last_seen_epoch_ms: None,
            }),
        },
        CoreCommand::ExportDiagnosticReport {
            filter: AppErrorLogFilter::default(),
            format: DiagnosticExportFormat::Markdown,
            output_path: None,
            active_view: None,
            breadcrumbs: Vec::new(),
        },
    ];

    let mut mutating_count = 0usize;
    for cmd in &all_commands {
        let mapped = MutationAction::from_command(cmd);
        if cmd.is_cluster_mutation() {
            mutating_count += 1;
            assert!(
                mapped.is_some(),
                "INVARIANT VIOLATION: mutating command `{cmd:?}` mapped to None in MutationAction::from_command!"
            );
        } else {
            assert!(
                mapped.is_none(),
                "INVARIANT VIOLATION: non-mutating command `{cmd:?}` mapped to `{mapped:?}`!"
            );
        }
    }
    assert!(
        mutating_count >= 25,
        "expected exhaustive mutation coverage, saw {mutating_count}"
    );

    // T3-09: ApplyYaml(force_conflicts: true) prefers YAML metadata.name in confirmation prompt.
    let prod = ClusterId::from("prod-us-east");
    let mut cfg = AppConfig::default();
    cfg.cluster_overrides.insert(
        prod.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    let err = SafetyGuard::check_command(
        &CoreCommand::ApplyYaml {
            cluster_id: prod.clone(),
            yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: critical-cm\n".to_owned(),
            force_conflicts: true,
            confirmation_name: None,
        },
        &cfg,
    )
    .expect_err("force apply in Prod must demand confirmation");
    assert_eq!(err.kind, ErrorKind::ConfirmationRequired);
    assert!(
        err.message.contains("critical-cm"),
        "expected prompt to prefer YAML object name `critical-cm`, got: {}",
        err.message
    );
    assert!(
        SafetyGuard::check_command(
            &CoreCommand::ApplyYaml {
                cluster_id: prod,
                yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: critical-cm\n"
                    .to_owned(),
                force_conflicts: true,
                confirmation_name: Some("critical-cm".to_owned()),
            },
            &cfg,
        )
        .is_ok()
    );
}

#[test]
fn break_glass_invariants_expiry_and_never_bypasses_global_ro_or_prod_confirm() {
    let prod_a = ClusterId::from("prod-a");
    let prod_b = ClusterId::from("prod-b");
    let mut cfg = AppConfig::default();
    cfg.cluster_overrides.insert(
        prod_a.clone(),
        ClusterUserSettings {
            display_name: Some("Production A".to_owned()),
            environment: ClusterEnvironment::Production,
            read_only: true,
            ..ClusterUserSettings::default()
        },
    );
    cfg.cluster_overrides.insert(
        prod_b.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: true,
            ..ClusterUserSettings::default()
        },
    );

    let bg = BreakGlassStore::new();
    let t0 = 1_766_000_000_000i64;

    // 1. Global Read-Only hard-blocks Break-Glass unlock!
    let mut global_ro_cfg = cfg.clone();
    global_ro_cfg.global_read_only = true;
    let err = bg
        .unlock(
            &prod_a,
            "Production A",
            "Production A",
            BreakGlassDuration::Minutes5,
            Some("incident".to_owned()),
            &global_ro_cfg,
            t0,
        )
        .expect_err("global_read_only must block break-glass unlock");
    assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);

    // 2. Wrong typed confirmation is rejected.
    let err = bg
        .unlock(
            &prod_a,
            "Production A",
            "wrong-name",
            BreakGlassDuration::Minutes15,
            None,
            &cfg,
            t0,
        )
        .expect_err("wrong confirmation must fail");
    assert_eq!(err.kind, ErrorKind::ConfirmationRequired);

    // 3. Valid typed confirmation unlocks prod-a for 5m without affecting prod-b.
    let state = bg
        .unlock(
            &prod_a,
            "Production A",
            "Production A",
            BreakGlassDuration::Minutes5,
            Some("hotfix rollout".to_owned()),
            &cfg,
            t0,
        )
        .expect("break-glass unlock succeeds");
    assert_eq!(state.expires_at_epoch_ms, t0 + 300_000);
    assert!(!SafetyGuard::is_effective_read_only_with_break_glass(
        &prod_a,
        &cfg,
        &bg,
        t0 + 1_000
    ));
    assert!(SafetyGuard::is_effective_read_only_with_break_glass(
        &prod_b,
        &cfg,
        &bg,
        t0 + 1_000
    ));

    // 4. CRITICAL INVARIANT: Enabling `global_read_only` STILL blocks even while unlocked!
    assert!(SafetyGuard::is_effective_read_only_with_break_glass(
        &prod_a,
        &global_ro_cfg,
        &bg,
        t0 + 1_000
    ));
    let scale_cmd = CoreCommand::ScaleWorkload {
        key: sample_key(
            "prod-a",
            ResourceKindRef::deployment(),
            Some("default"),
            "api",
        ),
        replicas: 4,
    };
    let blocked =
        SafetyGuard::check_command_with_break_glass(&scale_cmd, &global_ro_cfg, &bg, t0 + 1_000)
            .expect_err("global_read_only must never be bypassed by break-glass");
    assert_eq!(blocked.kind, ErrorKind::ReadOnlyBlocked);

    // 5. Standard mutation succeeds on unlocked prod-a when global_read_only == false.
    assert!(SafetyGuard::check_command_with_break_glass(&scale_cmd, &cfg, &bg, t0 + 1_000).is_ok());

    // 6. CRITICAL INVARIANT: Production typed-confirmation gates STILL apply during Break-Glass!
    let resize_unconfirmed = CoreCommand::ResizePodInPlace {
        key: sample_key("prod-a", ResourceKindRef::pod(), Some("default"), "api-0"),
        container_resizes: Vec::new(),
        confirmation_name: None,
    };
    let err =
        SafetyGuard::check_command_with_break_glass(&resize_unconfirmed, &cfg, &bg, t0 + 1_000)
            .expect_err("Prod ResizePodInPlace must still require typed pod confirmation");
    assert_eq!(err.kind, ErrorKind::ConfirmationRequired);

    let resize_confirmed = CoreCommand::ResizePodInPlace {
        key: sample_key("prod-a", ResourceKindRef::pod(), Some("default"), "api-0"),
        container_resizes: Vec::new(),
        confirmation_name: Some("api-0".to_owned()),
    };
    assert!(
        SafetyGuard::check_command_with_break_glass(&resize_confirmed, &cfg, &bg, t0 + 1_000)
            .is_ok()
    );

    // 7. After expiry, prod-a automatically re-locks and prune_expired returns it!
    assert!(SafetyGuard::is_effective_read_only_with_break_glass(
        &prod_a,
        &cfg,
        &bg,
        t0 + 300_000
    ));
    let expired_blocked =
        SafetyGuard::check_command_with_break_glass(&scale_cmd, &cfg, &bg, t0 + 300_000)
            .expect_err("expired break-glass must re-lock");
    assert_eq!(expired_blocked.kind, ErrorKind::ReadOnlyBlocked);
    let pruned = bg.prune_expired(t0 + 300_000);
    assert_eq!(pruned.len(), 1);
    assert_eq!(pruned[0].cluster_id, prod_a);
    assert!(bg.active_states(t0 + 300_000).is_empty());
}

#[test]
fn f23_6_traffic_intercept_read_only_block_steal_warning_and_prod_confirm() {
    let dev = ClusterId::from("dev-cluster");
    let prod = ClusterId::from("prod-cluster");
    let mut cfg = AppConfig::default();
    cfg.cluster_overrides.insert(
        dev.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    cfg.cluster_overrides.insert(
        prod.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );

    // Preview `--steal` emits high-risk warning.
    let steal_spec = sample_intercept_spec("dev-cluster", TrafficInterceptMode::Steal, None);
    let preview = clustivo_core::preview_traffic_intercept(&steal_spec, None).unwrap();
    assert!(
        preview.warnings.iter().any(|w| w.contains("--steal")),
        "expected --steal high-risk warning, got {:?}",
        preview.warnings
    );

    // Dev Mirror allowed without confirmation; Dev Steal requires typed target name confirmation!
    let dev_mirror = CoreCommand::LaunchTrafficIntercept {
        session_id: TerminalSessionId::new("ic-dev-mirror"),
        spec: Box::new(sample_intercept_spec(
            "dev-cluster",
            TrafficInterceptMode::Mirror,
            None,
        )),
        size: TerminalSize::default(),
    };
    assert!(SafetyGuard::check_command(&dev_mirror, &cfg).is_ok());

    let dev_steal_unconfirmed = CoreCommand::LaunchTrafficIntercept {
        session_id: TerminalSessionId::new("ic-dev-steal"),
        spec: Box::new(steal_spec),
        size: TerminalSize::default(),
    };
    let err = SafetyGuard::check_command(&dev_steal_unconfirmed, &cfg)
        .expect_err("steal mode must require typed confirmation even outside Production");
    assert_eq!(err.kind, ErrorKind::ConfirmationRequired);

    let dev_steal_confirmed = CoreCommand::LaunchTrafficIntercept {
        session_id: TerminalSessionId::new("ic-dev-steal"),
        spec: Box::new(sample_intercept_spec(
            "dev-cluster",
            TrafficInterceptMode::Steal,
            Some("payments-api"),
        )),
        size: TerminalSize::default(),
    };
    assert!(SafetyGuard::check_command(&dev_steal_confirmed, &cfg).is_ok());

    // Prod Mirror requires typed target confirmation; Read-Only blocks unconditionally.
    let prod_mirror_unconfirmed = CoreCommand::LaunchTrafficIntercept {
        session_id: TerminalSessionId::new("ic-prod-mirror"),
        spec: Box::new(sample_intercept_spec(
            "prod-cluster",
            TrafficInterceptMode::Mirror,
            None,
        )),
        size: TerminalSize::default(),
    };
    assert_eq!(
        SafetyGuard::check_command(&prod_mirror_unconfirmed, &cfg)
            .unwrap_err()
            .kind,
        ErrorKind::ConfirmationRequired
    );

    cfg.global_read_only = true;
    assert_eq!(
        SafetyGuard::check_command(&dev_steal_confirmed, &cfg)
            .unwrap_err()
            .kind,
        ErrorKind::ReadOnlyBlocked
    );
}

#[test]
fn daemon_topic_set_u16_and_t3_36_unified_diff_audit_redaction() {
    // DaemonTopicSet(u16) round-trip + WebServerStatus (retained) vs RuntimeSecurity (non-retained).
    assert_eq!(DaemonTopic::ALL.len(), 9);
    assert!(is_retained_topic(DaemonTopic::WebServerStatus));
    assert!(!is_retained_topic(DaemonTopic::RuntimeSecurity));

    let set =
        DaemonTopicSet::from_topics(&[DaemonTopic::WebServerStatus, DaemonTopic::RuntimeSecurity]);
    assert!(set.bits() > u16::from(u8::MAX));
    let wire = serde_json::to_string(&set).unwrap();
    let decoded: DaemonTopicSet = serde_json::from_str(&wire).unwrap();
    assert_eq!(decoded, set);

    let bus = DaemonEventBus::new(16);
    bus.observe_core_event(&CoreEvent::WebServerStatusUpdated(WebServerState {
        running: true,
        bind_address: "127.0.0.1:8787".to_owned(),
        read_only: true,
        ..WebServerState::default()
    }));
    bus.observe_core_event(&CoreEvent::RuntimeSecurityAlertsBatch {
        cluster_id: ClusterId::from("prod"),
        alerts: vec![RuntimeSecurityAlert {
            id: "a1".to_owned(),
            cluster_id: ClusterId::from("prod"),
            source: RuntimeSecuritySource::FalcoPodLogs,
            category: RuntimeAlertCategory::UnexpectedShell,
            severity: SecuritySeverity::Critical,
            rule_name: "Terminal shell in container".to_owned(),
            message: "bash spawned".to_owned(),
            timestamp_epoch_ms: 1_766_000_000_000,
            occurrence_count: 1,
            ..RuntimeSecurityAlert::default()
        }],
    });
    let retained = bus.retained_for(DaemonTopicSet::all());
    assert!(
        retained
            .iter()
            .any(|(_, p)| matches!(p.as_ref(), DaemonPushPayload::WebServerStatus(_))),
        "WebServerStatus must be retained"
    );
    assert!(
        retained
            .iter()
            .all(|(_, p)| !matches!(p.as_ref(), DaemonPushPayload::RuntimeSecurityAlerts { .. })),
        "RuntimeSecurityAlerts must NOT be retained"
    );

    // T3-36: Unified diff audit must redact secrets in both before & after!
    let store = LocalStore::open_in_memory().unwrap();
    let apply_cmd = CoreCommand::ApplyYaml {
        cluster_id: ClusterId::from("dev"),
        yaml: "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\ndata:\n  password: bmV3LXNlY3JldA==\n".to_owned(),
        force_conflicts: false,
        confirmation_name: None,
    };
    let before = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\ndata:\n  password: b2xkLXNlY3JldA==\n";
    let after = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-creds\nmetadata_extra: changed\ndata:\n  password: bmV3LXNlY3JldA==\n";
    SafetyGuard::record_mutation_audit_with_diff(
        &store,
        &apply_cmd,
        "Applied Secret/db-creds",
        Some(before),
        Some(after),
        1_766_000_000_000,
    )
    .unwrap();
    let entries = store.list_audit_entries(None, 10).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].diff_summary.contains("b2xkLXNlY3JldA=="));
    assert!(!entries[0].diff_summary.contains("bmV3LXNlY3JldA=="));
    assert!(entries[0].diff_summary.contains("metadata_extra"));
}

#[tokio::test]
async fn mock_core_backend_executes_all_f20_and_f23_commands_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let backend = MockCoreBackend::new().with_paths(paths.clone());
    let dev = ClusterId::from(DEV_CLUSTER_ID);
    let prod = ClusterId::from(PROD_CLUSTER_ID);

    // Resolve a real seeded Pod + container + PVC from dev cluster via WatchResourceKind.
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![dev.clone()],
            kind: ResourceKindRef::pod(),
            namespace: None,
            namespaces: Vec::new(),
        },
    )
    .await;
    assert!(res.is_ok(), "WatchResourceKind Pod failed: {res:?}");
    let pod_rec = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::ResourceBatch { upserts, .. } => upserts.first().cloned(),
            _ => None,
        })
        .expect("dev cluster must have at least one seeded Pod");
    let pod_key = pod_rec.key.clone();
    let pod_container = pod_rec
        .summary_json
        .as_ref()
        .and_then(|j| j.pointer("/spec/containers/0/name"))
        .and_then(|v| v.as_str())
        .unwrap_or("app")
        .to_owned();
    let pvc_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "PersistentVolumeClaim".to_owned(),
        plural: "persistentvolumeclaims".to_owned(),
        namespaced: true,
        short_names: vec!["pvc".to_owned()],
        category: ResourceCategory::Storage,
    };
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![dev.clone()],
            kind: pvc_kind,
            namespace: None,
            namespaces: Vec::new(),
        },
    )
    .await;
    assert!(res.is_ok(), "WatchResourceKind PVC failed: {res:?}");
    let pvc_key = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::ResourceBatch { upserts, .. } => upserts.first().map(|r| r.key.clone()),
            _ => None,
        })
        .expect("dev cluster must have at least one seeded PVC");

    // --- F-20.1 ComputeYamlBlame ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::ComputeYamlBlame {
            key: pod_key.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "ComputeYamlBlame failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::YamlBlameReady(r) if !r.lines.is_empty()))
    );

    // --- F-20.2 ScanOrphanedResources + DeleteOrphanedResources (backup-before-delete!) ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::ScanOrphanedResources {
            cluster_id: dev.clone(),
            namespace: None,
            include_kinds: Vec::new(),
        },
    )
    .await;
    assert!(res.is_ok(), "ScanOrphanedResources failed: {res:?}");
    let orphan_keys: Vec<ObjectKey> = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::OrphanedResourcesReady(r) => Some(
                r.entries
                    .iter()
                    .filter(|entry| !entry.suppressed_by_annotation && entry.key != pvc_key)
                    .take(1)
                    .map(|entry| entry.key.clone())
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    assert!(
        !orphan_keys.is_empty(),
        "mock seed must include deletable orphans"
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::DeleteOrphanedResources {
            cluster_id: dev.clone(),
            keys: orphan_keys.clone(),
            confirmation_name: None,
        },
    )
    .await;
    assert!(res.is_ok(), "DeleteOrphanedResources failed: {res:?}");
    let backup_path = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::OrphanedResourcesDeleted(r) => Some(PathBuf::from(&r.backup_bundle_path)),
            _ => None,
        })
        .expect("expected OrphanedResourcesDeleted");
    assert!(
        backup_path.is_file(),
        "backup bundle must exist on disk: {backup_path:?}"
    );

    // --- F-20.3 InspectPolicyReports ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InspectPolicyReports {
            cluster_id: dev.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok(), "InspectPolicyReports failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::PolicyReportsReady(r) if !r.findings.is_empty()))
    );

    // --- F-20.4 AnalyzeAttackPaths ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::AnalyzeAttackPaths {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok(), "AnalyzeAttackPaths failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::AttackPathsReady(_)))
    );

    // --- F-20.5 PreviewResizePodInPlace, ResizePodInPlace, UpdatePvcVolumeAttributesClass ---
    let resize_specs = vec![PodContainerResizeSpec {
        container_name: pod_container,
        cpu_request: Some("300m".to_owned()),
        cpu_limit: Some("600m".to_owned()),
        memory_request: Some("256Mi".to_owned()),
        memory_limit: Some("512Mi".to_owned()),
        cpu_restart_policy: ContainerResizePolicy::NotRequired,
        memory_restart_policy: ContainerResizePolicy::RestartContainer,
    }];
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::PreviewResizePodInPlace {
            key: pod_key.clone(),
            container_resizes: resize_specs.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "PreviewResizePodInPlace failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::PodResizePreviewReady(p) if p.supported))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::ResizePodInPlace {
            key: pod_key.clone(),
            container_resizes: resize_specs,
            confirmation_name: None,
        },
    )
    .await;
    assert!(res.is_ok(), "ResizePodInPlace failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::PodResizeApplied(_)))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::UpdatePvcVolumeAttributesClass {
            key: pvc_key,
            class_name: "ebs.csi.aws.com-gp3-high".to_owned(),
            confirmation_name: None,
        },
    )
    .await;
    assert!(
        res.is_ok(),
        "UpdatePvcVolumeAttributesClass failed: {res:?}"
    );
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::MutationCompleted { .. }))
    );

    // --- F-20.6 ComputePodStartupWaterfall & BuildIncidents ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::ComputePodStartupWaterfall {
            key: pod_key.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "ComputePodStartupWaterfall failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::PodStartupWaterfallReady(w) if !w.phases.is_empty()))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::BuildIncidents {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok(), "BuildIncidents failed: {res:?}");
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::IncidentsReady(_))));

    // --- F-20.7 ComputePvcDiskUsage ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::ComputePvcDiskUsage {
            cluster_id: dev.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok(), "ComputePvcDiskUsage failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::PvcDiskUsageReady(r) if !r.is_empty()))
    );

    // --- F-20.8 Workspaces, Global Search, Break-Glass ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::SaveClusterWorkspace(ClusterWorkspaceDef {
            id: "ws-payments".to_owned(),
            name: "Payments Fleet".to_owned(),
            cluster_ids: vec![dev.clone(), prod.clone()],
            default_namespaces: vec!["payments".to_owned()],
            color_hex: Some("#2563EB".to_owned()),
        }),
    )
    .await;
    assert!(res.is_ok(), "SaveClusterWorkspace failed: {res:?}");
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::ClusterWorkspacesUpdated(w) if w.iter().any(|x| x.id == "ws-payments"))));

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery {
            expr: "api".to_owned(),
            cluster_ids: Vec::new(),
            limit: 20,
        }),
    )
    .await;
    assert!(res.is_ok(), "GlobalSearchAcrossClusters failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::GlobalSearchResults(h) if !h.is_empty()))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::DeleteClusterWorkspace {
            workspace_id: "ws-payments".to_owned(),
        },
    )
    .await;
    assert!(res.is_ok(), "DeleteClusterWorkspace failed: {res:?}");
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::ClusterWorkspacesUpdated(w) if w.iter().all(|x| x.id != "ws-payments"))));

    // Prod Break-Glass unlock -> relock -> dual audit!
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::UnlockClusterTemporarily {
            cluster_id: prod.clone(),
            confirmation_name: PROD_CLUSTER_ID.to_owned(),
            duration: BreakGlassDuration::Minutes15,
            reason: Some("mock emergency drill".to_owned()),
        },
    )
    .await;
    assert!(res.is_ok(), "UnlockClusterTemporarily failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::BreakGlassStateUpdated(s) if s.len() == 1))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::RelockCluster {
            cluster_id: prod.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "RelockCluster failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::BreakGlassStateUpdated(s) if s.is_empty()))
    );

    // --- F-23.1 Team Sync ---
    let sync_dir = tmp.path().join("sync-mock");
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::ConfigureTeamSync {
            config: Box::new(TeamSyncConfig {
                enabled: true,
                space_id: "platform-team".to_owned(),
                space_name: "Platform Team".to_owned(),
                backend: TeamSyncBackendKind::LocalDirectory {
                    path: sync_dir.to_string_lossy().into_owned(),
                },
                ..TeamSyncConfig::default()
            }),
            passphrase: Some(RedactedSecret::new("demo-passphrase-1234567890")),
            backend_secret: None,
        },
    )
    .await;
    assert!(res.is_ok(), "ConfigureTeamSync failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::TeamSyncStatusUpdated(_)))
    );

    for cmd in [
        CoreCommand::ListTeamSyncSpaces,
        CoreCommand::PreviewTeamSyncDiff {
            space_id: "platform-team".to_owned(),
        },
        CoreCommand::PushTeamSyncSpace {
            space_id: "platform-team".to_owned(),
            force: false,
        },
        CoreCommand::PullTeamSyncSpace {
            space_id: "platform-team".to_owned(),
            allow_import_plugins: false,
        },
        CoreCommand::ResolveTeamSyncConflict {
            space_id: "platform-team".to_owned(),
            resolution: SyncConflictResolution::AcceptRemote,
        },
    ] {
        let (r, _) = run_cmd(&backend, cmd).await;
        assert!(r.is_ok(), "TeamSync mock cmd failed: {r:?}");
    }

    // --- F-23.2 Web Server ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::StartWebServer(Box::new(WebServerConfig {
            enabled: true,
            bind_address: "127.0.0.1:8787".to_owned(),
            allow_remote: false,
            read_only: true,
            auth_mode: WebAuthMode::BearerToken,
            auth_token: None,
            ..WebServerConfig::default()
        })),
    )
    .await;
    assert!(res.is_ok(), "StartWebServer failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::WebServerStatusUpdated(s) if s.running))
    );
    let (res, _) = run_cmd(&backend, CoreCommand::GetWebServerStatus).await;
    assert!(res.is_ok());
    let (res, ev) = run_cmd(&backend, CoreCommand::StopWebServer).await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::WebServerStatusUpdated(s) if !s.running))
    );

    // --- F-23.3 Hubble L7 ---
    let hubble_filter = HubbleStreamFilter {
        cluster_id: dev.clone(),
        ..HubbleStreamFilter::default()
    };
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::FetchHubbleL7Flows(hubble_filter.clone()),
    )
    .await;
    assert!(res.is_ok(), "FetchHubbleL7Flows failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::HubbleFlowBatchReady(b) if !b.flows.is_empty()))
    );
    let (res, _) = run_cmd(&backend, CoreCommand::StartHubbleFlowStream(hubble_filter)).await;
    assert!(res.is_ok());
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::StopHubbleFlowStream {
            cluster_id: dev.clone(),
        },
    )
    .await;
    assert!(res.is_ok());

    // --- F-23.4 Optimization Plan + GitOps PR ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::BuildOptimizationPlan {
            cluster_id: dev.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok(), "BuildOptimizationPlan failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::OptimizationPlanReady(_)))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::CreateGitOpsPr(Box::new(GitOpsPrRequest {
            cluster_id: dev.clone(),
            repo_path: tmp.path().to_string_lossy().into_owned(),
            branch_name: "chore/clustivo-opt-demo".to_owned(),
            base_branch: "main".to_owned(),
            commit_message: "chore: optimize workloads".to_owned(),
            pr_title: "Optimize workloads".to_owned(),
            pr_body_markdown: "Generated by Clustivo".to_owned(),
            proposal_ids: Vec::new(),
            forge_cli: GitForgeCliKind::GitLocalOnly,
            draft: true,
            dry_run: true,
        })),
    )
    .await;
    assert!(res.is_ok(), "CreateGitOpsPr failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::GitOpsPrCompleted(r) if r.dry_run))
    );

    // --- F-23.5 Local Clusters + CAPI ---
    let (res, ev) = run_cmd(&backend, CoreCommand::ProbeLocalClusterProviders).await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::LocalClusterProvidersReady(p) if p.len() == 5))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
            provider: LocalClusterProvider::K3d,
            action: LocalClusterActionKind::Create,
            cluster_name: "demo-k3d".to_owned(),
            workers: 1,
            ..LocalClusterActionSpec::default()
        }),
    )
    .await;
    assert!(res.is_ok(), "RunLocalClusterAction failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::LocalClusterActionCompleted(r) if r.exit_code == 0))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InspectClusterApi {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::ClusterApiReady(r) if r.detected))
    );

    // --- F-23.6 Traffic Intercept ---
    let (res, ev) = run_cmd(&backend, CoreCommand::ProbeTrafficInterceptTools).await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::TrafficInterceptToolsReady(t) if t.len() == 3))
    );

    let intercept_spec = sample_intercept_spec(DEV_CLUSTER_ID, TrafficInterceptMode::Mirror, None);
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::PreviewTrafficIntercept(Box::new(intercept_spec.clone())),
    )
    .await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::TrafficInterceptPreviewReady(p) if !p.argv.is_empty()))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::LaunchTrafficIntercept {
            session_id: TerminalSessionId::new("mock-ic-1"),
            spec: Box::new(intercept_spec),
            size: TerminalSize::default(),
        },
    )
    .await;
    assert!(res.is_ok(), "LaunchTrafficIntercept failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::TerminalFrameUpdated { .. }))
    );

    // --- F-23.7 Pipelines ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InspectPipelines {
            cluster_id: dev.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::PipelinesReady(r) if !r.runs.is_empty() && r.idp_cards.iter().all(|c| c.https_url.starts_with("https://")))));

    // --- F-23.8 Runtime Security ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InspectRuntimeSecurity {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::RuntimeSecurityReady(r) if !r.alerts.is_empty()))
    );
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::StartRuntimeSecurityStream {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok());
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::StopRuntimeSecurityStream {
            cluster_id: prod.clone(),
        },
    )
    .await;
    assert!(res.is_ok());
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::StartFalcoWebhookReceiver {
            port: 0,
            auth_token: None,
            cluster_id: None,
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::FalcoWebhookStatusUpdated(s) if s.running))
    );
    let (res, ev) = run_cmd(&backend, CoreCommand::StopFalcoWebhookReceiver).await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::FalcoWebhookStatusUpdated(s) if !s.running))
    );

    // --- F-23.9 Federation ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InspectFederation {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::FederationReady(r) if !r.member_clusters.is_empty()))
    );

    // --- F-23.10 Template Preview + WASM Registry ---
    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::RenderTemplatePreview(TemplatePreviewRequest {
            local_path: "charts/payments".to_owned(),
            cluster_id: Some(dev.clone()),
            namespace: Some("payments".to_owned()),
            release_name: Some("payments".to_owned()),
            ..TemplatePreviewRequest::default()
        }),
    )
    .await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::TemplatePreviewReady(r) if !r.documents.is_empty()))
    );

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::InstallWasmExtension(WasmExtensionInstallSpec {
            source_path: "extensions/gpu-cost-badge".to_owned(),
            expected_sha256: None,
            enable_after_install: true,
        }),
    )
    .await;
    assert!(res.is_ok());
    let installed_id = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::WasmExtensionsListed { extensions } => {
                extensions.iter().find(|x| x.enabled).map(|x| x.id.clone())
            }
            _ => None,
        })
        .expect("expected enabled mock WASM extension");

    let (res, ev) = run_cmd(
        &backend,
        CoreCommand::DispatchWasmExtensionReadOnly(WasmHostDispatchRequest {
            extension_id: installed_id.clone(),
            capability: "custom_column".to_owned(),
            cluster_id: Some(dev.clone()),
            input_json: r#"{"kind":"Pod","name":"api-0"}"#.to_owned(),
        }),
    )
    .await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::WasmHostDispatchReady(r) if r.ok))
    );

    let (res, _) = run_cmd(
        &backend,
        CoreCommand::SetWasmExtensionEnabled {
            extension_id: installed_id.clone(),
            enabled: false,
        },
    )
    .await;
    assert!(res.is_ok());
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::RemoveWasmExtension {
            extension_id: installed_id,
        },
    )
    .await;
    assert!(res.is_ok());
}

#[tokio::test]
async fn real_core_backend_f20_f23_live_e2e_with_fakekube() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let server = FakeKubeServer::start().await.unwrap();
    let kc_path = tmp.path().join("kubeconfig.yaml");
    server.write_kubeconfig(&kc_path, "prod-e2e-f20").unwrap();

    let cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).unwrap();

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap(),
    );
    let dyn_backend: Arc<dyn CoreBackend> = backend.clone();
    backend.set_web_server_backend(&dyn_backend);

    // Reload & connect to auto-locked Production FakeKube cluster.
    let (res, ev) = run_cmd(backend.as_ref(), CoreCommand::ReloadKubeconfigs).await;
    assert!(res.is_ok());
    let cid = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::CatalogUpdated(list) => Some(list[0].cluster_id.clone()),
            _ => None,
        })
        .expect("expected catalog entry");
    let (res, _) = run_cmd(
        backend.as_ref(),
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "connect failed: {res:?}");

    // T3-22: default-guardrails alias works on both RunCustomPolicyPack & ExportSarif.
    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::RunCustomPolicyPack {
            cluster_id: cid.clone(),
            pack_id: "default-guardrails".to_owned(),
        },
    )
    .await;
    assert!(res.is_ok(), "default-guardrails alias failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::PolicyEvaluationReady(_)))
    );

    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::ExportSarif {
            cluster_id: cid.clone(),
            pack_id: Some("default-guardrails".to_owned()),
        },
    )
    .await;
    assert!(
        res.is_ok(),
        "ExportSarif default-guardrails failed: {res:?}"
    );
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::SarifExportReady { .. }))
    );

    // F-20.8 Break-Glass unlock + dual audit + relock!
    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::UnlockClusterTemporarily {
            cluster_id: cid.clone(),
            confirmation_name: cid.0.clone(),
            duration: BreakGlassDuration::Minutes5,
            reason: Some("live drill".to_owned()),
        },
    )
    .await;
    assert!(res.is_ok(), "Break-Glass unlock failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::BreakGlassStateUpdated(s) if s.len() == 1))
    );

    // F-20.2 Orphan delete on unlocked Prod: must require confirmation, write 0o600 backup bundle
    // from live object data (`DR-11`), and record SQLite audit entry!
    server.upsert_object(
        "/api/v1/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "orphan-cm",
                "namespace": "default",
                "uid": "cm-1"
            },
            "data": {
                "owner": "platform-team"
            }
        }),
    );
    let cm_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            plural: "configmaps".to_owned(),
            namespaced: true,
            short_names: vec!["cm".to_owned()],
            category: ResourceCategory::Config,
        },
        namespace: Some("default".to_owned()),
        name: "orphan-cm".to_owned(),
        uid: ResourceUid::from("cm-1"),
    };
    let (unconfirmed, _) = run_cmd(
        backend.as_ref(),
        CoreCommand::DeleteOrphanedResources {
            cluster_id: cid.clone(),
            keys: vec![cm_key.clone()],
            confirmation_name: None,
        },
    )
    .await;
    assert_eq!(
        unconfirmed.unwrap_err().kind,
        ErrorKind::ConfirmationRequired
    );

    let (confirmed, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::DeleteOrphanedResources {
            cluster_id: cid.clone(),
            keys: vec![cm_key],
            confirmation_name: Some(cid.0.clone()),
        },
    )
    .await;
    assert!(confirmed.is_ok(), "orphan delete failed: {confirmed:?}");
    let backup_path = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::OrphanedResourcesDeleted(r) => Some(PathBuf::from(&r.backup_bundle_path)),
            _ => None,
        })
        .expect("expected OrphanedResourcesDeleted");
    assert!(backup_path.is_file(), "backup bundle must exist on disk");
    let backup_yaml = std::fs::read_to_string(&backup_path).unwrap();
    assert!(
        backup_yaml.contains("platform-team"),
        "DR-11: backup bundle must contain live ConfigMap data, got:\n{backup_yaml}"
    );

    // Relock cluster and verify dual audit trail (`break_glass_unlock` + `break_glass_revoke` + `delete_orphaned_resources`).
    let (res, _) = run_cmd(
        backend.as_ref(),
        CoreCommand::RelockCluster {
            cluster_id: cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok());
    let audits = backend.list_audit_entries(Some(&cid), 20).unwrap();
    assert!(audits.iter().any(|a| a.action == "break_glass_unlock"));
    assert!(audits.iter().any(|a| a.action == "break_glass_revoke"));
    assert!(
        audits
            .iter()
            .any(|a| a.action == "delete_orphaned_resources")
    );

    // F-20.3, F-20.4 (with RuntimeAlertRing boost!), F-20.6, F-20.7, F-23.5, F-23.7, F-23.8, F-23.9
    for cmd in [
        CoreCommand::InspectPolicyReports {
            cluster_id: cid.clone(),
            namespace: None,
        },
        CoreCommand::AnalyzeAttackPaths {
            cluster_id: cid.clone(),
            namespace: None,
        },
        CoreCommand::BuildIncidents {
            cluster_id: cid.clone(),
            namespace: None,
        },
        CoreCommand::ComputePvcDiskUsage {
            cluster_id: cid.clone(),
            namespace: None,
        },
        CoreCommand::InspectClusterApi {
            cluster_id: cid.clone(),
            namespace: None,
        },
        CoreCommand::InspectPipelines {
            cluster_id: cid.clone(),
            namespace: None,
        },
        CoreCommand::InspectRuntimeSecurity {
            cluster_id: cid.clone(),
            namespace: None,
        },
        CoreCommand::InspectFederation {
            cluster_id: cid.clone(),
            namespace: None,
        },
    ] {
        let (r, _) = run_cmd(backend.as_ref(), cmd).await;
        assert!(r.is_ok(), "live FakeKube F-20/F-23 read failed: {r:?}");
    }

    // F-23.1 Team Sync real encrypted round-trip (LocalDirectory)!
    let sync_dir = tmp.path().join("team-sync-store");
    let (res, _) = run_cmd(
        backend.as_ref(),
        CoreCommand::ConfigureTeamSync {
            config: Box::new(TeamSyncConfig {
                enabled: true,
                space_id: "ops-space".to_owned(),
                space_name: "Ops Space".to_owned(),
                backend: TeamSyncBackendKind::LocalDirectory {
                    path: sync_dir.to_string_lossy().into_owned(),
                },
                ..TeamSyncConfig::default()
            }),
            passphrase: Some(RedactedSecret::new("super-strong-team-passphrase-2026!")),
            backend_secret: None,
        },
    )
    .await;
    assert!(res.is_ok(), "ConfigureTeamSync failed: {res:?}");
    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::PushTeamSyncSpace {
            space_id: "ops-space".to_owned(),
            force: false,
        },
    )
    .await;
    assert!(res.is_ok(), "PushTeamSyncSpace failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::TeamSyncStatusUpdated(r) if r.action == "pushed"))
    );

    let (res, ev) = run_cmd(backend.as_ref(), CoreCommand::ListTeamSyncSpaces).await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::TeamSyncSpacesListed(s) if s.len() == 1))
    );

    // F-23.2 Live WebConsoleServer Start -> Status -> Stop!
    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::StartWebServer(Box::new(WebServerConfig {
            enabled: true,
            bind_address: "127.0.0.1:0".to_owned(),
            allow_remote: false,
            read_only: true,
            auth_mode: WebAuthMode::BearerToken,
            auth_token: None,
            ..WebServerConfig::default()
        })),
    )
    .await;
    assert!(res.is_ok(), "StartWebServer failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::WebServerStatusUpdated(s) if s.running))
    );
    let (res, ev) = run_cmd(backend.as_ref(), CoreCommand::StopWebServer).await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::WebServerStatusUpdated(s) if !s.running))
    );

    // F-23.8 Live Falco Loopback Webhook Receiver Start -> Stop!
    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::StartFalcoWebhookReceiver {
            port: 0,
            auth_token: Some(RedactedSecret::new("falco-secret-token-1234567890abcdef")),
            cluster_id: None,
        },
    )
    .await;
    assert!(res.is_ok(), "StartFalcoWebhookReceiver failed: {res:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::FalcoWebhookStatusUpdated(s) if s.running))
    );
    let (res, ev) = run_cmd(backend.as_ref(), CoreCommand::StopFalcoWebhookReceiver).await;
    assert!(res.is_ok());
    assert!(
        ev.iter()
            .any(|e| matches!(e, CoreEvent::FalcoWebhookStatusUpdated(s) if !s.running))
    );

    // F-23.10 WASM Extension Install -> Enable -> Dispatch -> Remove!
    let ext_src = tmp.path().join("wasm-src");
    std::fs::create_dir_all(&ext_src).unwrap();
    let manifest = "\
id = \"pod-owner-badge\"
name = \"Pod Owner Badge\"
version = \"0.1.0\"
abi_version = 1
entrypoint_wasm = \"badge.wasm\"
capabilities = [\"custom_column\"]
";
    std::fs::write(ext_src.join("clustivo-extension.toml"), manifest).unwrap();
    let descriptor = json!({
        "abi_version": 1,
        "custom_column": {
            "header": "Owner",
            "json_pointer": "/metadata/labels/team",
            "default": "unowned"
        }
    });
    let wasm_bytes = encode_wasm_with_abi_v1_descriptor(&descriptor.to_string());
    std::fs::write(ext_src.join("badge.wasm"), wasm_bytes).unwrap();

    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::InstallWasmExtension(WasmExtensionInstallSpec {
            source_path: ext_src.to_string_lossy().into_owned(),
            expected_sha256: None,
            enable_after_install: true,
        }),
    )
    .await;
    assert!(res.is_ok(), "InstallWasmExtension failed: {res:?}");
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::WasmExtensionsListed { extensions } if extensions.iter().any(|x| x.id == "pod-owner-badge" && x.enabled))));

    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::DispatchWasmExtensionReadOnly(WasmHostDispatchRequest {
            extension_id: "pod-owner-badge".to_owned(),
            capability: "custom_column".to_owned(),
            cluster_id: Some(cid.clone()),
            input_json: json!({ "metadata": { "labels": { "team": "core-infra" } } }).to_string(),
        }),
    )
    .await;
    assert!(res.is_ok(), "DispatchWasmExtensionReadOnly failed: {res:?}");
    assert!(ev.iter().any(|e| matches!(e, CoreEvent::WasmHostDispatchReady(r) if r.ok && r.output_json.contains("core-infra"))));

    let (res, ev) = run_cmd(
        backend.as_ref(),
        CoreCommand::RemoveWasmExtension {
            extension_id: "pod-owner-badge".to_owned(),
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(ev.iter().any(
        |e| matches!(e, CoreEvent::WasmExtensionsListed { extensions } if extensions.is_empty())
    ));

    backend.shutdown().await;
}

#[test]
fn t3_13_compute_used_by_refs_covers_sa_env_projected_pull_secrets_and_ingress_tls() {
    let cid = ClusterId::from("dev");
    let mut snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };

    let pod_rec = ResourceRecord {
        key: sample_key(
            "dev",
            ResourceKindRef::pod(),
            Some("payments"),
            "checkout-0",
        ),
        health: HealthLevel::Healthy,
        summary_json: Some(std::sync::Arc::new(json!({
            "spec": {
                "serviceAccountName": "checkout-sa",
                "imagePullSecrets": [{ "name": "regcred" }],
                "initContainers": [{
                    "name": "init",
                    "envFrom": [{ "configMapRef": { "name": "init-cm" } }]
                }],
                "containers": [{
                    "name": "app",
                    "env": [{
                        "name": "API_KEY",
                        "valueFrom": { "secretKeyRef": { "name": "api-secret", "key": "token" } }
                    }]
                }],
                "volumes": [{
                    "name": "proj",
                    "projected": {
                        "sources": [{ "configMap": { "name": "proj-cm" } }]
                    }
                }]
            }
        }))),
        ..ResourceRecord::default()
    };
    snap.resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        std::sync::Arc::new(vec![pod_rec]),
    );

    let ing_kind = ResourceKindRef {
        group: "networking.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "Ingress".to_owned(),
        plural: "ingresses".to_owned(),
        namespaced: true,
        short_names: vec!["ing".to_owned()],
        category: ResourceCategory::Networking,
    };
    snap.resources_by_kind.insert(
        ing_kind.canonical_key(),
        std::sync::Arc::new(vec![ResourceRecord {
            key: sample_key("dev", ing_kind, Some("payments"), "checkout-ing"),
            summary_json: Some(std::sync::Arc::new(json!({
                "spec": { "tls": [{ "secretName": "tls-cert-secret" }] }
            }))),
            ..ResourceRecord::default()
        }]),
    );

    let rb_kind = ResourceKindRef {
        group: "rbac.authorization.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "RoleBinding".to_owned(),
        plural: "rolebindings".to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Rbac,
    };
    snap.resources_by_kind.insert(
        rb_kind.canonical_key(),
        std::sync::Arc::new(vec![ResourceRecord {
            key: sample_key("dev", rb_kind, Some("payments"), "checkout-rb"),
            summary_json: Some(std::sync::Arc::new(json!({
                "subjects": [{ "kind": "ServiceAccount", "name": "checkout-sa" }]
            }))),
            ..ResourceRecord::default()
        }]),
    );

    let sa_key = sample_key(
        "dev",
        ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ServiceAccount".to_owned(),
            plural: "serviceaccounts".to_owned(),
            namespaced: true,
            short_names: vec!["sa".to_owned()],
            category: ResourceCategory::Rbac,
        },
        Some("payments"),
        "checkout-sa",
    );
    let sa_refs = clustivo_core::compute_used_by_refs(&snap, &sa_key);
    assert!(
        sa_refs
            .iter()
            .any(|r| r.kind.kind == "Pod" && r.name == "checkout-0"),
        "expected Pod referencing ServiceAccount, got {sa_refs:?}"
    );
    assert!(
        sa_refs
            .iter()
            .any(|r| r.kind.kind == "RoleBinding" && r.name == "checkout-rb"),
        "expected RoleBinding referencing ServiceAccount, got {sa_refs:?}"
    );

    let cm_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "ConfigMap".to_owned(),
        plural: "configmaps".to_owned(),
        namespaced: true,
        short_names: vec!["cm".to_owned()],
        category: ResourceCategory::Config,
    };
    let init_cm_refs = clustivo_core::compute_used_by_refs(
        &snap,
        &sample_key("dev", cm_kind.clone(), Some("payments"), "init-cm"),
    );
    assert!(
        init_cm_refs
            .iter()
            .any(|r| r.kind.kind == "Pod" && r.name == "checkout-0"),
        "expected initContainer envFrom ConfigMap ref, got {init_cm_refs:?}"
    );
    let proj_cm_refs = clustivo_core::compute_used_by_refs(
        &snap,
        &sample_key("dev", cm_kind, Some("payments"), "proj-cm"),
    );
    assert!(
        proj_cm_refs
            .iter()
            .any(|r| r.kind.kind == "Pod" && r.name == "checkout-0"),
        "expected projected volume ConfigMap ref, got {proj_cm_refs:?}"
    );

    let secret_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Secret".to_owned(),
        plural: "secrets".to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Config,
    };
    for secret_name in ["api-secret", "regcred"] {
        let refs = clustivo_core::compute_used_by_refs(
            &snap,
            &sample_key("dev", secret_kind.clone(), Some("payments"), secret_name),
        );
        assert!(
            refs.iter()
                .any(|r| r.kind.kind == "Pod" && r.name == "checkout-0"),
            "expected Pod ref for Secret `{secret_name}`, got {refs:?}"
        );
    }
    let tls_refs = clustivo_core::compute_used_by_refs(
        &snap,
        &sample_key("dev", secret_kind, Some("payments"), "tls-cert-secret"),
    );
    assert!(
        tls_refs
            .iter()
            .any(|r| r.kind.kind == "Ingress" && r.name == "checkout-ing"),
        "expected Ingress.spec.tls Secret ref, got {tls_refs:?}"
    );

    // T3-20: RFC 3339 UTC timestamp formatting
    assert_eq!(clustivo_core::format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(
        clustivo_core::format_rfc3339_utc(1_766_100_000_000),
        "2025-12-18T23:20:00Z"
    );
}

#[tokio::test]
async fn delta_review_dr01_dr02_dr10_dr11_dr17_backend_security_regressions() {
    // 1. DR-01: Cross-cluster orphan deletion rejected in SafetyGuard before any backup/delete.
    let dev_cid = ClusterId::new("dev-cluster");
    let prod_cid = ClusterId::new("prod-cluster");
    let prod_cm_key = ObjectKey {
        cluster_id: prod_cid.clone(),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            plural: "configmaps".to_owned(),
            namespaced: true,
            short_names: vec!["cm".to_owned()],
            category: ResourceCategory::Config,
        },
        namespace: Some("default".to_owned()),
        name: "prod-config".to_owned(),
        uid: ResourceUid::from("uid-prod-cm"),
    };
    let cross_cluster_cmd = CoreCommand::DeleteOrphanedResources {
        cluster_id: dev_cid.clone(),
        keys: vec![prod_cm_key],
        confirmation_name: Some(dev_cid.0.clone()),
    };
    let cfg_unlocked = AppConfig::default();
    assert_eq!(
        SafetyGuard::check_command(&cross_cluster_cmd, &cfg_unlocked)
            .unwrap_err()
            .kind,
        ErrorKind::Validation,
        "DR-01: cross-cluster DeleteOrphanedResources must fail validation in SafetyGuard"
    );

    // 2. DR-02: VCluster mutating actions are unconditionally classified as mutations even when
    // host_cluster_id is None, blocked under global_read_only, and fail validation without host_cluster_id.
    let vcluster_no_host = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
        provider: LocalClusterProvider::VCluster,
        action: LocalClusterActionKind::Create,
        cluster_name: "tenant-vc".to_owned(),
        host_cluster_id: None,
        ..LocalClusterActionSpec::default()
    });
    assert!(vcluster_no_host.is_cluster_mutation());
    assert!(MutationAction::from_command(&vcluster_no_host).is_some());
    let global_ro_cfg = AppConfig {
        global_read_only: true,
        ..AppConfig::default()
    };
    assert_eq!(
        SafetyGuard::check_command(&vcluster_no_host, &global_ro_cfg)
            .unwrap_err()
            .kind,
        ErrorKind::ReadOnlyBlocked
    );
    assert_eq!(
        SafetyGuard::check_command(&vcluster_no_host, &cfg_unlocked)
            .unwrap_err()
            .kind,
        ErrorKind::Validation
    );

    // 3. DR-10: StartWebServer IPC serialization preserves auth_token while SaveConfig strips it from config.toml.
    let secret_tok = "super-secret-web-bearer-token-24chars";
    let start_cmd = CoreCommand::StartWebServer(Box::new(WebServerConfig {
        auth_token: Some(RedactedSecret::new(secret_tok)),
        ..WebServerConfig::default()
    }));
    let ipc_json = serde_json::to_string(&start_cmd).unwrap();
    let decoded: CoreCommand = serde_json::from_str(&ipc_json).unwrap();
    match decoded {
        CoreCommand::StartWebServer(cfg) => {
            assert_eq!(
                cfg.auth_token.as_ref().map(RedactedSecret::expose_secret),
                Some(secret_tok),
                "DR-10: StartWebServer IPC must preserve auth_token"
            );
        }
        other => panic!("unexpected decoded command: {other:?}"),
    }

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let server = FakeKubeServer::start().await.unwrap();
    let kc_path = tmp.path().join("kubeconfig.yaml");
    server.write_kubeconfig(&kc_path, "dev-dr11").unwrap();
    let mut initial_cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    initial_cfg.web_server.auth_token = Some(RedactedSecret::new(secret_tok));
    save_config_atomic(&paths, &initial_cfg).unwrap();
    let disk_toml = std::fs::read_to_string(paths.config_toml_path()).unwrap();
    assert!(
        !disk_toml.contains(secret_tok),
        "DR-10: save_config_atomic must strip web_server.auth_token before writing config.toml"
    );

    let backend =
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::SaveConfig(Box::new(initial_cfg.clone())),
    )
    .await;
    assert!(res.is_ok());
    assert!(backend.config().web_server.auth_token.is_none());
    let disk_after_save = std::fs::read_to_string(paths.config_toml_path()).unwrap();
    assert!(!disk_after_save.contains(secret_tok));

    // 4. DR-11: Live fetch error (403) or empty/404-only backup aborts DeleteOrphanedResources with 0 deletions!
    let (res, ev) = run_cmd(&backend, CoreCommand::ReloadKubeconfigs).await;
    assert!(res.is_ok());
    let cid = ev
        .iter()
        .find_map(|e| match e {
            CoreEvent::CatalogUpdated(list) => Some(list[0].cluster_id.clone()),
            _ => None,
        })
        .expect("expected catalog entry");
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok());

    server.upsert_object(
        "/api/v1/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "protected-cm", "namespace": "default", "uid": "uid-prot" },
            "data": { "keep": "me" }
        }),
    );
    let cm_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "ConfigMap".to_owned(),
        plural: "configmaps".to_owned(),
        namespaced: true,
        short_names: vec!["cm".to_owned()],
        category: ResourceCategory::Config,
    };
    let protected_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: cm_kind.clone(),
        namespace: Some("default".to_owned()),
        name: "protected-cm".to_owned(),
        uid: ResourceUid::from("uid-prot"),
    };
    // Simulate RBAC 403 on GET of protected-cm: must abort BEFORE backup/delete!
    server.set_path_status_override(
        "/api/v1/namespaces/default/configmaps/protected-cm",
        Some(403),
    );
    let (err_403, _) = run_cmd(
        &backend,
        CoreCommand::DeleteOrphanedResources {
            cluster_id: cid.clone(),
            keys: vec![protected_key.clone()],
            confirmation_name: Some(cid.0.clone()),
        },
    )
    .await;
    assert!(
        err_403.is_err(),
        "DR-11: 403 on live YAML fetch must abort DeleteOrphanedResources"
    );
    // Clear 403 and prove protected-cm was NOT deleted!
    server.set_path_status_override("/api/v1/namespaces/default/configmaps/protected-cm", None);
    assert!(
        server
            .get_object("/api/v1/configmaps", "default", "protected-cm")
            .is_some(),
        "DR-11: live object must survive when backup fetch fails"
    );

    // All-404 missing key must abort with NotFound (never writing a hollow stub backup).
    let missing_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: cm_kind,
        namespace: Some("default".to_owned()),
        name: "already-gone-cm".to_owned(),
        uid: ResourceUid::from("uid-gone"),
    };
    let (err_404, _) = run_cmd(
        &backend,
        CoreCommand::DeleteOrphanedResources {
            cluster_id: cid.clone(),
            keys: vec![missing_key],
            confirmation_name: Some(cid.0.clone()),
        },
    )
    .await;
    assert_eq!(err_404.unwrap_err().kind, ErrorKind::NotFound);

    // 5. DR-17: Compact JSON with sensitive leading key stays valid JSON after redact_text_secrets,
    // and redact_json_secrets recursively scrubs inline Bearer tokens inside Value::String leaves.
    let compact =
        r#"{"api_key":"[REDACTED]","note":"Authorization: Bearer secret-inline-token-777"}"#;
    let scrubbed = SafetyGuard::redact_text_secrets(compact);
    let parsed: serde_json::Value = serde_json::from_str(&scrubbed).unwrap_or_else(|e| {
        panic!("DR-17: redact_text_secrets broke compact JSON `{scrubbed}`: {e}")
    });
    assert_eq!(parsed["api_key"].as_str(), Some("[REDACTED]"));
    assert!(
        !parsed["note"]
            .as_str()
            .unwrap_or("")
            .contains("secret-inline-token-777"),
        "DR-17: inline bearer token must be redacted: {parsed}"
    );

    let json_val = json!({
        "api_key": "raw-api-key-val",
        "nested": {
            "note": "Bearer nested-secret-tok-888"
        }
    });
    let redacted_val = SafetyGuard::redact_json_secrets(&json_val);
    assert_eq!(redacted_val["api_key"].as_str(), Some("[REDACTED]"));
    assert!(
        !redacted_val["nested"]["note"]
            .as_str()
            .unwrap_or("")
            .contains("nested-secret-tok-888")
    );
    assert!(
        redacted_val["nested"]["note"]
            .as_str()
            .unwrap_or("")
            .contains("[REDACTED]")
    );
}

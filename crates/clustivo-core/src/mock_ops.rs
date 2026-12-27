//! Round 1 extended deterministic command handlers for [`MockCoreBackend`].
//!
//! Composes real Layer 1 analysis/Helm/policy/preset/MCP/AI engines over the seeded
//! deterministic [`MockWorld`] so every single one of the 111 [`CoreCommand`] variants
//! works end-to-end offline for headless GUI tests, layout audits, and preview mode.

use std::collections::BTreeMap;
use std::sync::Arc;

use clustivo_analysis::template_lint::lint_rendered_manifests;
use clustivo_analysis::{
    DEFAULT_TLS_EXPIRY_WARN_DAYS, aggregate_hubble_l7_summaries, analyze_attack_paths_with_scope,
    analyze_autoscaling_raw, analyze_cloud_iam, analyze_cnpg_raw, analyze_device_resources_raw,
    analyze_external_secrets_raw, analyze_openeverest_raw, analyze_webhook_objects_with_context,
    assess_drain_pdb_risks, build_change_timeline, build_correlated_incidents, build_node_topology,
    compute_pvc_disk_usage, compute_rightsizing_recommendations, compute_yaml_blame,
    default_pod_security_policy_pack, detect_local_dev_clusters, detect_operators,
    diff_cluster_snapshots, evaluate_policy_pack, export_sarif_2_1_0_string,
    global_search_snapshots, hubble_flows_to_traffic_edges, inspect_tls_certs, list_yaml_templates,
    run_jsonpath_query, scan_orphaned_resources_with_verified_crds, scan_upgrade_readiness,
    sweep_all_resources,
};
use clustivo_helm::{
    FluxExtendedInputs, LocalDriftOptions, argo_rollout_action_patch, argocd_refresh_patch,
    argocd_terminate_patch, build_argo_cd_dashboard_report, build_flux_dashboard_report_full,
    build_gitops_fleet_matrix, diff_local_directory_against_cluster, extract_flux_source_ref,
    flux_force_at_patch, flux_reconcile_patch,
};
use clustivo_k8s::codec::strip_neat_gitops_yaml;
use clustivo_platform::updater::crypto::sha256_hex;
use clustivo_platform::{validate_sync_space_id, write_orphan_backup_bundle};
use clustivo_types::{
    AiActionProposal, AiAgentInfo, AiEvent, AiProviderKind, AiSessionId, AppError, AppProject,
    ArgoRolloutAction, AuditHistoryItem, BreakGlassDuration, CloudProviderKind, ClusterId,
    ClusterSnapshot, ClusterWorkspaceDef, ConfigSnapshotMeta, ContainerFileContent,
    ContainerFileEntry, ContainerResizePolicy, CoreCommand, CoreEvent, CorrelatedIncident,
    CpuMillicores, DiscoveredCloudCluster, DrainOptions, DrainReport, EphemeralContainerSpec,
    ExternalPrometheusConfig, GitForgeCliKind, GitOpsPrRequest, GitOpsPrResult, GlobalSearchQuery,
    HealthLevel, HelmChartReadme, HelmChartSearchHit, HelmInstallSpec, HelmReleaseDetail,
    HelmReleaseSummary, HelmRepoEntry, HelmStorageDriver, HelmTemplateDryRunResult,
    HelmUpgradeSpec, HttpBenchmarkResult, HttpBenchmarkSpec, HubbleFlowBatch, HubbleStreamFilter,
    KeymapBinding, KubeletNodeStats, KubeletVolumeStat, LocalDriftEntry, LocalDriftStatus,
    LocalManifestSourceKind, MemoryBytes, NodeTaintLabelPatch, ObjectKey, OpenApiFieldDoc,
    OpenApiSchemaDoc, OrphanDeleteResult, PluginExecutionResult, PodContainerResizeSpec,
    PodResizePreview, PodResizeStatus, PodStartupPhase, PodStartupWaterfall, PortForwardId,
    PortForwardSpec, PromQlQueryResult, PromQlQuerySpec, PrometheusAlert, PrometheusAlertState,
    RbacSubjectTree, ReachabilityMatrix, RedactedSecret, RenderedTemplateDoc, ResourceCategory,
    ResourceKindRef, ResourceRecord, ResourceUid, RuntimeSecuritySource, SavedPromQlSnippet,
    SecretPatchEntry, SecurityReportKind, SecurityReportSummary, SecuritySeverity, SshConfigHost,
    SshConfigHostSource, SweepAllFilter, SyncConflictResolution, TeamSyncConfig,
    TeamSyncSpaceSummary, TeamSyncStatusReport, TemplatePreviewReport, TemplatePreviewRequest,
    TerminalSessionId, TerminalSize, TopologyLayoutKind, TrafficEdgeMetric, TrafficInterceptSpec,
    TrafficInterceptTool, TrafficInterceptToolStatus, TrafficOverlaySource, VulnerabilityItem,
    WasmExtensionInstallSpec, WasmExtensionSummary, WasmHostDispatchRequest,
    WasmHostDispatchResult, WebServerConfig, WebhookAuditContext, WebhookObjectProbeStatus,
    WebhookResourceMeta, WebhookResourceObjectCount,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::{PendingAiProposal, attach_confirmation_name};
use crate::gitops_pr::{orchestrate_optimization_plan, validate_gitops_branch_name};
use crate::mcp::StaticMcpDataSource;
use crate::mock::{MockCoreBackend, current_epoch_ms, json_to_simple_yaml};
use crate::mock_seed::{
    MockClusterState, b64_decode, b64_encode, seed_mock_capi_report, seed_mock_federation_report,
    seed_mock_hubble_flows, seed_mock_optimization_proposals, seed_mock_pipelines_report,
    seed_mock_policy_reports, seed_mock_tetragon_policies,
};
use crate::opencost::estimate_local_allocations;
use crate::plugins::load_plugins;
use crate::presets::{export_workspace_preset, import_workspace_preset};
use crate::real_helpers::{
    collect_gitops_apps_from_snapshot, convert_node_topology, extract_all_snapshot_manifests,
    format_rfc3339_utc, normalize_keymap_bindings, redact_snapshot_for_storage,
    secret_entries_to_base64_updates_and_removals,
};
use crate::runtime_sec::{FALCO_WEBHOOK_BIND_ADDR, build_runtime_security_report};
use crate::safety::{MutationAction, REDACTED_MARKER, SafetyGuard};
use crate::team_sync::store_team_sync_secrets;
use crate::traffic_intercept::preview_traffic_intercept;
use crate::wasm_abi::{
    CLUSTIVO_WASM_ABI_VERSION, WasmCapability, discover_wasm_extension_summaries,
};
use crate::wasm_registry::{MAX_WASM_DISPATCH_INPUT_BYTES, validate_wasm_extension_id};
use crate::web_server::validate_web_server_config;

impl MockCoreBackend {
    pub(crate) fn mock_cluster_snapshot(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<ClusterSnapshot, AppError> {
        let cfg = self.config();
        let world = self
            .world
            .read()
            .map_err(|_| AppError::internal("mock world lock poisoned"))?;
        let cluster = world
            .clusters
            .get(cluster_id)
            .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
        let mut snap = cluster_state_to_snapshot(cluster, world.now_epoch_ms);
        snap.read_only = SafetyGuard::is_effective_read_only_full(
            cluster_id,
            &cfg,
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
        );
        Ok(snap)
    }

    pub(crate) fn mock_all_snapshots(&self) -> BTreeMap<ClusterId, ClusterSnapshot> {
        let cfg = self.config();
        let now_ms = current_epoch_ms();
        let Ok(world) = self.world.read() else {
            return BTreeMap::new();
        };
        world
            .clusters
            .iter()
            .map(|(cid, c)| {
                let mut snap = cluster_state_to_snapshot(c, world.now_epoch_ms);
                snap.read_only = SafetyGuard::is_effective_read_only_full(
                    cid,
                    &cfg,
                    &self.break_glass,
                    &self.impersonation,
                    now_ms,
                );
                (cid.clone(), snap)
            })
            .collect()
    }

    pub(crate) fn mock_now_ms(&self) -> i64 {
        self.world
            .read()
            .map(|w| w.now_epoch_ms)
            .unwrap_or(1_766_100_000_000)
    }

    pub(crate) async fn mock_sweep_all_resources(
        &self,
        filter: SweepAllFilter,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snaps = self.mock_all_snapshots();
        let target_snaps: Vec<&ClusterSnapshot> = if filter.cluster_ids.is_empty() {
            snaps.values().collect()
        } else {
            filter
                .cluster_ids
                .iter()
                .filter_map(|cid| snaps.get(cid))
                .collect()
        };
        let result = sweep_all_resources(&target_snaps, &filter, self.mock_now_ms(), 50_000);
        drop(events.send(CoreEvent::SweepAllResourcesReady(result)).await);
        Ok(())
    }

    pub(crate) async fn mock_run_jsonpath_query(
        &self,
        cluster_id: ClusterId,
        kind: ResourceKindRef,
        namespace: Option<String>,
        expression: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let rows: Vec<&ResourceRecord> = snap
            .resources_by_kind
            .get(&kind.canonical_key())
            .map(|list| {
                list.iter()
                    .filter(|r| match &namespace {
                        Some(ns) => r.key.namespace.as_deref() == Some(ns.as_str()),
                        None => true,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let result = run_jsonpath_query(&rows, &expression)
            .map_err(|err| AppError::validation(format!("invalid JSONPath: {err}")))?;
        drop(events.send(CoreEvent::JsonPathQueryReady(result)).await);
        Ok(())
    }

    pub(crate) async fn mock_simple_workload_mutation(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: &str,
        summary: String,
        annotation_kv: (&str, String),
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let updated = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world.next_resource_version += 1;
            let rv = world.next_resource_version.to_string();
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let list = cluster
                .resources
                .entry(key.kind.canonical_key())
                .or_default();
            if let Some(rec) = list.iter_mut().find(|r| {
                r.key.uid == key.uid || (r.key.name == key.name && r.key.namespace == key.namespace)
            }) {
                rec.resource_version = rv;
                rec.annotations
                    .insert(annotation_kv.0.to_owned(), annotation_kv.1);
                Some(rec.clone())
            } else {
                None
            }
        };
        self.audit(cmd, &summary);
        if let Some(rec) = updated {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: key.cluster_id.clone(),
                        kind: key.kind.clone(),
                        is_reset: false,
                        upserts: vec![rec],
                        deletes: Vec::new(),
                    })
                    .await,
            );
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: action.to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_evict_pod(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let removed_uid = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let list = cluster
                .resources
                .entry(key.kind.canonical_key())
                .or_default();
            list.iter()
                .position(|r| {
                    r.key.uid == key.uid
                        || (r.key.name == key.name && r.key.namespace == key.namespace)
                })
                .map(|pos| list.remove(pos).key.uid)
        };
        let summary = format!("Evicted Pod {}", key.display_qualified());
        self.audit(cmd, &summary);
        if let Some(uid) = removed_uid {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: key.cluster_id.clone(),
                        kind: key.kind.clone(),
                        is_reset: false,
                        upserts: Vec::new(),
                        deletes: vec![uid],
                    })
                    .await,
            );
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "evict_pod".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_patch_secret_data(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        entries: &[SecretPatchEntry],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (updates_b64, remove_keys) = secret_entries_to_base64_updates_and_removals(entries)?;
        let (decoded_keys, raw_base64, binary_keys) = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let uid = cluster
                .resources
                .get(&key.kind.canonical_key())
                .and_then(|list| {
                    list.iter().find(|r| {
                        r.key.uid == key.uid
                            || (r.key.name == key.name && r.key.namespace == key.namespace)
                    })
                })
                .map(|r| r.key.uid.clone())
                .unwrap_or_else(|| key.uid.clone());
            let map = cluster.secret_raw_data.entry(uid).or_default();
            for rk in &remove_keys {
                map.remove(rk);
            }
            for (k, v_b64) in &updates_b64 {
                map.insert(k.clone(), v_b64.clone());
            }
            let mut decoded = BTreeMap::new();
            let mut raw_b64 = BTreeMap::new();
            let mut binary_keys = Vec::new();
            for (k, v) in map.iter() {
                raw_b64.insert(k.clone(), v.clone());
                match b64_decode(v) {
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(text) => {
                            decoded.insert(k.clone(), text);
                        }
                        Err(err) => {
                            let len = err.into_bytes().len();
                            binary_keys.push(k.clone());
                            decoded.insert(k.clone(), format!("<binary:{len} bytes>"));
                        }
                    },
                    Err(_) => {
                        decoded.insert(k.clone(), v.clone());
                    }
                }
            }
            (decoded, raw_b64, binary_keys)
        };
        let summary = format!(
            "Patched Secret {} ({} updated, {} removed)",
            key.display_qualified(),
            updates_b64.len(),
            remove_keys.len()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::SecretRevealed {
                    key: Box::new(key.clone()),
                    decoded_keys,
                    raw_base64,
                    binary_keys,
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "secret_edit".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_cordon_node(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        node_name: &str,
        cordon: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let updated = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get_mut(cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let node_key = ResourceKindRef::node().canonical_key();
            let list = cluster.resources.entry(node_key).or_default();
            if let Some(rec) = list.iter_mut().find(|r| r.key.name == node_name) {
                rec.status_phase = if cordon {
                    "Ready,SchedulingDisabled".to_owned()
                } else {
                    "Ready".to_owned()
                };
                if let Some(spec) = rec
                    .summary_json
                    .as_mut()
                    .and_then(|j| Arc::make_mut(j).get_mut("spec"))
                    .and_then(Value::as_object_mut)
                {
                    spec.insert("unschedulable".to_owned(), Value::Bool(cordon));
                }
                Some(rec.clone())
            } else {
                None
            }
        };
        let summary = if cordon {
            format!("Cordoned Node `{node_name}`")
        } else {
            format!("Uncordoned Node `{node_name}`")
        };
        self.audit(cmd, &summary);
        if let Some(rec) = updated {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: cluster_id.clone(),
                        kind: ResourceKindRef::node(),
                        is_reset: false,
                        upserts: vec![rec],
                        deletes: Vec::new(),
                    })
                    .await,
            );
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: if cordon {
                        "cordon_node"
                    } else {
                        "uncordon_node"
                    }
                    .to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_drain_node(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        node_name: &str,
        options: &DrainOptions,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(cluster_id)?;
        let risks = assess_drain_pdb_risks(&snap, node_name);
        let pods_on_node: Vec<String> = snap
            .resources_by_kind
            .get(&ResourceKindRef::pod().canonical_key())
            .map(|pods| {
                pods.iter()
                    .filter(|p| {
                        p.summary_json
                            .as_ref()
                            .and_then(|j| j.pointer("/spec/nodeName"))
                            .and_then(Value::as_str)
                            == Some(node_name)
                    })
                    .map(|p| p.key.display_qualified())
                    .collect()
            })
            .unwrap_or_default();

        let report = if options.dry_run {
            DrainReport {
                node_name: node_name.to_owned(),
                cordoned: false,
                evicted_pods: Vec::new(),
                skipped_pods: Vec::new(),
                pdb_blocked_pods: risks
                    .iter()
                    .filter(|r| r.pdb_name.is_some())
                    .map(|r| format!("{}/{}", r.namespace, r.pod_name))
                    .collect(),
                risks,
                dry_run: true,
            }
        } else {
            let summary = format!(
                "Drained Node `{node_name}` (evicted={})",
                pods_on_node.len()
            );
            self.audit(cmd, &summary);
            drop(
                events
                    .send(CoreEvent::MutationCompleted {
                        action: "drain_node".to_owned(),
                        summary,
                    })
                    .await,
            );
            DrainReport {
                node_name: node_name.to_owned(),
                cordoned: options.cordon_first,
                evicted_pods: pods_on_node,
                skipped_pods: Vec::new(),
                pdb_blocked_pods: Vec::new(),
                risks,
                dry_run: false,
            }
        };
        drop(events.send(CoreEvent::DrainCompleted(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_patch_node_taints_labels(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        node_name: &str,
        patch: &NodeTaintLabelPatch,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            if let Some(cluster) = world.clusters.get_mut(cluster_id)
                && let Some(nodes) = cluster
                    .resources
                    .get_mut(&ResourceKindRef::node().canonical_key())
                && let Some(node) = nodes.iter_mut().find(|n| n.key.name == node_name)
            {
                for (k, v) in &patch.add_labels {
                    node.labels.insert(k.clone(), v.clone());
                }
                for k in &patch.remove_labels {
                    node.labels.remove(k);
                }
            }
        }
        let summary = format!("Patched Node `{node_name}` labels/taints");
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "patch_node_taints_labels".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_attach_ephemeral_container(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        spec: &EphemeralContainerSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let summary = format!(
            "Attached ephemeral debug container `{}` ({}) to {}",
            spec.name,
            spec.image,
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "attach_ephemeral_container".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_container_files(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let clean_path = if path.trim().is_empty() {
            "/app".to_owned()
        } else {
            path
        };
        let entries = vec![
            ContainerFileEntry {
                name: "config.yaml".to_owned(),
                path: format!("{}/config.yaml", clean_path.trim_end_matches('/')),
                is_dir: false,
                size_bytes: 512,
                mode: "-rw-r--r--".to_owned(),
                modified_hint: Some("2026-12-19 10:00".to_owned()),
            },
            ContainerFileEntry {
                name: "logs".to_owned(),
                path: format!("{}/logs", clean_path.trim_end_matches('/')),
                is_dir: true,
                size_bytes: 4096,
                mode: "drwxr-xr-x".to_owned(),
                modified_hint: Some("2026-12-19 10:00".to_owned()),
            },
        ];
        drop(
            events
                .send(CoreEvent::ContainerFilesListed {
                    key: Box::new(key),
                    container,
                    path: clean_path,
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_read_container_file(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        max_bytes: usize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let sample = format!("# Mock container file: {path}\nlog_level: info\nport: 8080\n");
        let limit = max_bytes.max(1).min(sample.len());
        let slice = &sample.as_bytes()[..limit];
        let content = ContainerFileContent {
            path,
            bytes_base64: b64_encode(slice),
            utf8_preview: Some(String::from_utf8_lossy(slice).into_owned()),
            truncated: limit < sample.len(),
            total_bytes: sample.len() as u64,
        };
        drop(
            events
                .send(CoreEvent::ContainerFileLoaded {
                    key: Box::new(key),
                    container,
                    content,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_port_forward_preset(
        &self,
        spec: PortForwardSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.store().save_port_forward(&spec)?;
        let saved = self.store().list_port_forwards()?;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn mock_delete_port_forward_preset(
        &self,
        id: PortForwardId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.store().delete_port_forward(&id)?;
        let saved = self.store().list_port_forwards()?;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn mock_load_saved_port_forwards(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let saved = self.store().list_port_forwards()?;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn mock_run_http_benchmark(
        &self,
        spec: HttpBenchmarkSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let total = spec.total_requests.clamp(1, 5_000);
        let mut status_counts = BTreeMap::new();
        status_counts.insert(200_u16, total);
        let res = HttpBenchmarkResult {
            port_forward_id: spec.port_forward_id.clone(),
            url: format!("http://127.0.0.1:18080{}", spec.path),
            total_requests: total,
            succeeded: total,
            failed: 0,
            duration_ms: 120,
            requests_per_sec: f64::from(total) / 0.12,
            p50_ms: 4.2,
            p95_ms: 9.8,
            p99_ms: 14.5,
            status_counts,
            histogram_buckets: vec![
                ("0-5ms".to_owned(), total / 2),
                ("5-15ms".to_owned(), total - total / 2),
            ],
        };
        drop(events.send(CoreEvent::HttpBenchmarkCompleted(res)).await);
        Ok(())
    }

    pub(crate) async fn mock_build_change_timeline(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        since_epoch_ms: Option<i64>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let live = build_change_timeline(&snap, namespace.as_deref(), 60_000);
        if !live.is_empty() {
            drop(self.store().upsert_timeline_events(&live));
        }
        let persisted = self
            .store()
            .list_timeline_events(&cluster_id, namespace.as_deref(), since_epoch_ms, 500)
            .unwrap_or_default();
        let entries = if persisted.is_empty() {
            live
        } else {
            persisted
        };
        drop(
            events
                .send(CoreEvent::TimelineReady {
                    cluster_id,
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_build_node_topology(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let topo = convert_node_topology(build_node_topology(&snap));
        drop(events.send(CoreEvent::NodeTopologyReady(topo)).await);
        Ok(())
    }

    pub(crate) async fn mock_load_audit_history(
        &self,
        cluster_id: Option<ClusterId>,
        limit: usize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let rows = self
            .store()
            .list_audit_entries(cluster_id.as_ref(), limit.clamp(1, 1000))?;
        let entries: Vec<AuditHistoryItem> = rows
            .into_iter()
            .map(|r| AuditHistoryItem {
                id: r.id,
                cluster_id: r.cluster_id,
                action: r.action,
                object_ref: r.object_ref,
                diff_summary: r.diff_summary,
                created_at_epoch_ms: r.created_at_epoch_ms,
            })
            .collect();
        drop(events.send(CoreEvent::AuditHistoryReady { entries }).await);
        Ok(())
    }

    pub(crate) async fn mock_save_config_snapshot(
        &self,
        cluster_id: ClusterId,
        label: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = redact_snapshot_for_storage(&self.mock_cluster_snapshot(&cluster_id)?);
        let resource_count: usize = snap.resources_by_kind.values().map(|v| v.len()).sum();
        let seq = self.next_snapshot_seq();
        let now_ms = self.mock_now_ms() + i64::try_from(seq).unwrap_or(0);
        let meta = ConfigSnapshotMeta {
            id: format!("mock-snap-{}-{seq}", cluster_id.0),
            cluster_id,
            label: if label.trim().is_empty() {
                format!("snapshot-{seq}")
            } else {
                label
            },
            resource_count,
            created_at_epoch_ms: now_ms,
        };
        let payload = serde_json::to_string(&snap)?;
        self.store().save_config_snapshot(&meta, &payload)?;
        drop(events.send(CoreEvent::ConfigSnapshotSaved(meta)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_config_snapshots(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snapshots = self.store().list_config_snapshots(&cluster_id, 100)?;
        drop(
            events
                .send(CoreEvent::ConfigSnapshotsListed {
                    cluster_id,
                    snapshots,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_diff_config_snapshots(
        &self,
        left_id: String,
        right_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (left_meta, left_raw) = self
            .store()
            .get_config_snapshot(&left_id)?
            .ok_or_else(|| AppError::not_found(format!("config snapshot `{left_id}` not found")))?;
        let (right_meta, right_raw) =
            self.store()
                .get_config_snapshot(&right_id)?
                .ok_or_else(|| {
                    AppError::not_found(format!("config snapshot `{right_id}` not found"))
                })?;
        let left_snap: ClusterSnapshot = serde_json::from_str(&left_raw)?;
        let right_snap: ClusterSnapshot = serde_json::from_str(&right_raw)?;
        let diff = diff_cluster_snapshots(left_meta, &left_snap, right_meta, &right_snap);
        drop(
            events
                .send(CoreEvent::ConfigSnapshotDiffReady(Box::new(diff)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_app_project(
        &self,
        mut project: AppProject,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = self.mock_now_ms();
        if project.created_at_epoch_ms == 0 {
            project.created_at_epoch_ms = now_ms;
        }
        project.updated_at_epoch_ms = now_ms;
        self.store().upsert_app_project(&project)?;
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_app_projects(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn mock_delete_app_project(
        &self,
        project_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.store().delete_app_project(&project_id)?;
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    // --- Helm CLI & GitOps ---

    pub(crate) async fn mock_helm_list_repos(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let repos = self.mock_helm_repos_snapshot();
        drop(events.send(CoreEvent::HelmReposListed(repos)).await);
        Ok(())
    }

    pub(crate) async fn mock_helm_add_repo(
        &self,
        name: String,
        url: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.add_mock_helm_repo(HelmRepoEntry {
            name: name.clone(),
            is_oci: url.starts_with("oci://"),
            url: url.clone(),
        });
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_add_repo".to_owned(),
                    summary: format!("Added mock Helm repo `{name}` ({url})"),
                })
                .await,
        );
        self.mock_helm_list_repos(events).await
    }

    pub(crate) async fn mock_helm_search_charts(
        &self,
        query: String,
        repo: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let q = query.to_ascii_lowercase();
        let mut hits = vec![
            HelmChartSearchHit {
                repo_name: "bitnami".to_owned(),
                chart_name: "nginx".to_owned(),
                chart_version: "18.2.0".to_owned(),
                app_version: "1.27.3".to_owned(),
                description: "NGINX Open Source web server".to_owned(),
            },
            HelmChartSearchHit {
                repo_name: "bitnami".to_owned(),
                chart_name: "postgresql".to_owned(),
                chart_version: "16.4.0".to_owned(),
                app_version: "17.2.0".to_owned(),
                description: "PostgreSQL relational database".to_owned(),
            },
            HelmChartSearchHit {
                repo_name: "prometheus-community".to_owned(),
                chart_name: "kube-prometheus-stack".to_owned(),
                chart_version: "66.2.1".to_owned(),
                app_version: "v0.78.2".to_owned(),
                description: "Prometheus Operator & Grafana observability stack".to_owned(),
            },
        ];
        if let Some(ref r) = repo
            && !r.trim().is_empty()
        {
            hits.retain(|h| h.repo_name.eq_ignore_ascii_case(r.trim()));
        }
        if !q.is_empty() {
            hits.retain(|h| {
                h.chart_name.to_ascii_lowercase().contains(&q)
                    || h.description.to_ascii_lowercase().contains(&q)
            });
        }
        drop(
            events
                .send(CoreEvent::HelmChartsSearched { query, hits })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_fetch_chart_readme(
        &self,
        chart_ref: String,
        version: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let readme = HelmChartReadme {
            chart_ref: chart_ref.clone(),
            version,
            readme_markdown: format!("# {chart_ref}\n\nDeterministic mock chart README.\n"),
            default_values_yaml: "replicaCount: 2\nimage:\n  tag: latest\n".to_owned(),
            values_schema_json: Some(json!({
                "type": "object",
                "properties": {
                    "replicaCount": { "type": "integer", "minimum": 0, "default": 2 }
                }
            })),
        };
        drop(events.send(CoreEvent::HelmChartReadmeLoaded(readme)).await);
        Ok(())
    }

    pub(crate) async fn mock_helm_install(
        &self,
        cmd: &CoreCommand,
        spec: &HelmInstallSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if spec.dry_run {
            drop(
                events
                    .send(CoreEvent::DryRunResult {
                        cluster_id: spec.cluster_id.clone(),
                        ok: true,
                        diff_left: String::new(),
                        diff_right: SafetyGuard::redact_yaml_secrets(&spec.values_yaml),
                        warnings: vec!["Mock helm install dry-run succeeded".to_owned()],
                        error: None,
                    })
                    .await,
            );
            return Ok(());
        }
        let now_ms = self.mock_now_ms();
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&spec.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", spec.cluster_id))
            })?;
            let detail = HelmReleaseDetail {
                summary: HelmReleaseSummary {
                    cluster_id: spec.cluster_id.clone(),
                    namespace: spec.namespace.clone(),
                    name: spec.release_name.clone(),
                    revision: 1,
                    status: "deployed".to_owned(),
                    chart_name: spec.chart_ref.clone(),
                    chart_version: spec.version.clone().unwrap_or_else(|| "1.0.0".to_owned()),
                    app_version: "1.0.0".to_owned(),
                    updated_epoch_ms: now_ms,
                    storage_driver: HelmStorageDriver::Secret,
                },
                description: "Install complete (mock)".to_owned(),
                notes: format!("Release `{}` installed.", spec.release_name),
                first_deployed: "2026-12-19T00:00:00Z".to_owned(),
                last_deployed: "2026-12-19T00:00:00Z".to_owned(),
                user_values_yaml: spec.values_yaml.clone(),
                default_values_yaml: "replicaCount: 1\n".to_owned(),
                computed_values_yaml: spec.values_yaml.clone(),
                manifest_yaml: format!(
                    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {}\n  namespace: {}\n",
                    spec.release_name, spec.namespace
                ),
                hooks: Vec::new(),
                available_revisions: vec![1],
            };
            cluster.helm_revisions.insert(
                (spec.namespace.clone(), spec.release_name.clone(), 1),
                detail,
            );
        }
        let summary = format!(
            "Installed Helm release `{}/{}` from `{}`",
            spec.namespace, spec.release_name, spec.chart_ref
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_install".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_upgrade(
        &self,
        cmd: &CoreCommand,
        spec: &HelmUpgradeSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if spec.dry_run {
            drop(
                events
                    .send(CoreEvent::DryRunResult {
                        cluster_id: spec.cluster_id.clone(),
                        ok: true,
                        diff_left: String::new(),
                        diff_right: SafetyGuard::redact_yaml_secrets(&spec.values_yaml),
                        warnings: vec!["Mock helm upgrade dry-run succeeded".to_owned()],
                        error: None,
                    })
                    .await,
            );
            return Ok(());
        }
        let now_ms = self.mock_now_ms();
        let next_rev = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&spec.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", spec.cluster_id))
            })?;
            let max_rev = cluster
                .helm_revisions
                .keys()
                .filter(|(ns, n, _)| ns == &spec.namespace && n == &spec.release_name)
                .map(|(_, _, r)| *r)
                .max()
                .unwrap_or(0);
            let next_rev = max_rev + 1;
            let detail = HelmReleaseDetail {
                summary: HelmReleaseSummary {
                    cluster_id: spec.cluster_id.clone(),
                    namespace: spec.namespace.clone(),
                    name: spec.release_name.clone(),
                    revision: next_rev,
                    status: "deployed".to_owned(),
                    chart_name: spec.chart_ref.clone(),
                    chart_version: spec.version.clone().unwrap_or_else(|| "1.1.0".to_owned()),
                    app_version: "1.1.0".to_owned(),
                    updated_epoch_ms: now_ms,
                    storage_driver: HelmStorageDriver::Secret,
                },
                description: format!("Upgraded to rev {next_rev} (mock)"),
                notes: "Upgrade complete".to_owned(),
                first_deployed: "2026-12-19T00:00:00Z".to_owned(),
                last_deployed: "2026-12-19T01:00:00Z".to_owned(),
                user_values_yaml: spec.values_yaml.clone(),
                default_values_yaml: "replicaCount: 1\n".to_owned(),
                computed_values_yaml: spec.values_yaml.clone(),
                manifest_yaml: format!(
                    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {}\n",
                    spec.release_name
                ),
                hooks: Vec::new(),
                available_revisions: (1..=next_rev).collect(),
            };
            cluster.helm_revisions.insert(
                (spec.namespace.clone(), spec.release_name.clone(), next_rev),
                detail,
            );
            next_rev
        };
        let summary = format!(
            "Upgraded Helm release `{}/{}` to rev {next_rev}",
            spec.namespace, spec.release_name
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_upgrade".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_rollback(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        namespace: &str,
        release_name: &str,
        revision: u32,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let summary = format!(
            "Rolled back Helm release `{namespace}/{release_name}` in `{cluster_id}` to rev {revision}"
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_rollback".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_uninstall(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        namespace: &str,
        release_name: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            if let Some(cluster) = world.clusters.get_mut(cluster_id) {
                cluster
                    .helm_revisions
                    .retain(|(ns, n, _), _| !(ns == namespace && n == release_name));
            }
        }
        let summary = format!("Uninstalled Helm release `{namespace}/{release_name}`");
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_uninstall".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_helm_template_dry_run(
        &self,
        release_name: String,
        namespace: String,
        chart_ref: String,
        values_yaml: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let raw_rendered_yaml = format!(
            "---\n# Source: {chart_ref}/templates/deployment.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {release_name}\n  namespace: {namespace}\nspec:\n  replicas: 2\n# values:\n# {}\n",
            values_yaml.replace('\n', "\n# ")
        );
        let rendered_yaml = SafetyGuard::redact_yaml_secrets(&raw_rendered_yaml);
        drop(
            events
                .send(CoreEvent::HelmTemplateDryRunReady(
                    HelmTemplateDryRunResult {
                        release_name,
                        rendered_yaml,
                        warnings: Vec::new(),
                    },
                ))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_gitops_action(
        &self,
        cmd: &CoreCommand,
        _key: &ObjectKey,
        action: &str,
        summary: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: action.to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_build_gitops_fleet_matrix(
        &self,
        cluster_ids: Vec<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snaps = self.mock_all_snapshots();
        let mut apps = Vec::new();
        for (cid, snap) in &snaps {
            if !cluster_ids.is_empty() && !cluster_ids.contains(cid) {
                continue;
            }
            apps.extend(collect_gitops_apps_from_snapshot(snap));
        }
        let matrix = build_gitops_fleet_matrix(&apps);
        drop(events.send(CoreEvent::GitOpsFleetMatrixReady(matrix)).await);
        Ok(())
    }

    // --- Observability, Upgrade, Security, Policy, OpenAPI, Templates & FinOps ---

    pub(crate) async fn mock_run_promql_query(
        &self,
        spec: PromQlQuerySpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let series = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world
                .clusters
                .get(&spec.cluster_id)
                .map(|c| c.metrics.clone())
                .ok_or_else(|| {
                    AppError::not_found(format!("unknown cluster `{}`", spec.cluster_id))
                })?
        };
        let empty_samples = series.iter().all(|s| s.points.is_empty());
        drop(
            events
                .send(CoreEvent::PromQlQueryReady(PromQlQueryResult {
                    cluster_id: spec.cluster_id,
                    query: spec.query,
                    series,
                    empty_samples,
                    warning: None,
                    executed_at_epoch_ms: self.mock_now_ms(),
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_prometheus_alerts(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut labels = BTreeMap::new();
        labels.insert("severity".to_owned(), "warning".to_owned());
        labels.insert("namespace".to_owned(), "payments".to_owned());
        let alerts = vec![PrometheusAlert {
            name: "KubePodCrashLooping".to_owned(),
            severity: "warning".to_owned(),
            state: PrometheusAlertState::Firing,
            namespace: Some("payments".to_owned()),
            pod: Some("stripe-webhook-7f9b8c-x91q".to_owned()),
            summary: "Pod is crash looping (6 restarts in 15m)".to_owned(),
            active_at: Some("2026-12-19T18:00:00Z".to_owned()),
            labels,
        }];
        drop(
            events
                .send(CoreEvent::PrometheusAlertsReady { cluster_id, alerts })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_load_promql_snippets(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snippets = self
            .store()
            .get_kv_json("promql_snippets")?
            .and_then(|raw| serde_json::from_str::<Vec<SavedPromQlSnippet>>(&raw).ok())
            .unwrap_or_default();
        drop(events.send(CoreEvent::PromQlSnippetsLoaded(snippets)).await);
        Ok(())
    }

    pub(crate) async fn mock_save_promql_snippets(
        &self,
        snippets: Vec<SavedPromQlSnippet>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let payload = serde_json::to_string(&snippets)?;
        self.store()
            .set_kv_json("promql_snippets", &payload, self.mock_now_ms())?;
        drop(events.send(CoreEvent::PromQlSnippetsLoaded(snippets)).await);
        Ok(())
    }

    pub(crate) fn build_mock_kubelet_node_stats(
        &self,
        cluster_id: ClusterId,
        node_name: String,
    ) -> KubeletNodeStats {
        let gib = 1024_u64 * 1024 * 1024;
        let (fs_used, fs_cap, img_used) = match node_name.as_str() {
            "ip-10-0-12-41.ec2.internal" => (42 * gib, 100 * gib, 14 * gib),
            "ip-10-0-18-92.ec2.internal" => (58 * gib, 100 * gib, 18 * gib),
            "ip-10-0-25-17.ec2.internal" => (172 * gib, 200 * gib, 44 * gib),
            "ip-10-0-44-88.ec2.internal" => (186 * gib, 200 * gib, 68 * gib),
            "gke-staging-eu-pool-a1" => (31 * gib, 100 * gib, 11 * gib),
            "gke-staging-eu-pool-b2" => (45 * gib, 100 * gib, 15 * gib),
            "k3d-dev-server-0" => (24 * gib, 80 * gib, 8 * gib),
            _ => (34 * gib, 100 * gib, 12 * gib),
        };
        let fs_avail = fs_cap.saturating_sub(fs_used);
        KubeletNodeStats {
            cluster_id,
            node_name,
            fs_used_bytes: fs_used,
            fs_capacity_bytes: fs_cap,
            fs_available_bytes: fs_avail,
            image_fs_used_bytes: Some(img_used),
            image_fs_capacity_bytes: Some(fs_cap),
            image_fs_available_bytes: Some(fs_cap.saturating_sub(img_used)),
            cpu_cfs_throttled_percent: Some(4.5),
            psi_cpu_some_avg10: Some(0.18),
            psi_memory_some_avg10: Some(0.05),
            psi_io_some_avg10: Some(0.12),
            volumes: vec![KubeletVolumeStat {
                pvc_name: "pg-data-0".to_owned(),
                namespace: "payments".to_owned(),
                pod_name: "postgres-0".to_owned(),
                used_bytes: 18 * gib,
                capacity_bytes: 50 * gib,
                available_bytes: 32 * gib,
                inodes_used: Some(14_200),
                inodes_total: Some(1_048_576),
            }],
            stats_unavailable_reason: None,
            collected_at_epoch_ms: self.mock_now_ms(),
            inode_used: Some(420_000),
            inode_capacity: Some(2_097_152),
            rlimit_curproc: Some(1_184),
            rlimit_maxproc: Some(32_768),
            net_rx_bytes: Some(48 * 1024 * 1024),
            net_tx_bytes: Some(22 * 1024 * 1024),
            net_rx_errors: Some(0),
            net_tx_errors: Some(0),
            cpu_psi_full_avg10: Some(0.04),
            mem_psi_full_avg10: Some(0.01),
        }
    }

    pub(crate) async fn mock_fetch_kubelet_node_stats(
        &self,
        cluster_id: ClusterId,
        node_name: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let stats = self.build_mock_kubelet_node_stats(cluster_id, node_name);
        drop(
            events
                .send(CoreEvent::KubeletNodeStatsReady(Box::new(stats)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_configure_external_prometheus(
        &self,
        cluster_id: ClusterId,
        prom_config: ExternalPrometheusConfig,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if let Ok(mut cfg) = self.config.write() {
            let entry = cfg.cluster_override_or_inferred_mut(&cluster_id);
            entry.prometheus = Some(clustivo_types::PrometheusConfig {
                service_namespace: None,
                service_name: None,
                service_port: None,
                external_url: Some(prom_config.external_url.clone()),
                tenant_org_id: prom_config.tenant_org_id,
                allow_insecure_http: prom_config.allow_insecure_http,
                ..clustivo_types::PrometheusConfig::default()
            });
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "configure_external_prometheus".to_owned(),
                    summary: format!(
                        "Configured mock external Prometheus `{}` for `{cluster_id}`",
                        prom_config.external_url
                    ),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_run_upgrade_readiness_scan(
        &self,
        cluster_id: ClusterId,
        target_version: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let report = scan_upgrade_readiness(&snap, &target_version, self.mock_now_ms());
        drop(events.send(CoreEvent::UpgradeReadinessReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_inspect_tls_certs(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let certs = inspect_tls_certs(
            &snap,
            namespace.as_deref(),
            self.mock_now_ms(),
            DEFAULT_TLS_EXPIRY_WARN_DAYS,
        );
        drop(
            events
                .send(CoreEvent::TlsCertsReady { cluster_id, certs })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_analyze_cloud_iam(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let report = analyze_cloud_iam(&snap, self.mock_now_ms());
        drop(events.send(CoreEvent::CloudIamReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_export_sa_kubeconfig(
        &self,
        cluster_id: ClusterId,
        namespace: String,
        service_account: String,
        expiration_seconds: u64,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let kubeconfig_yaml = format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: {service_account}@{cluster_id}\nclusters:\n  - name: {cluster_id}\n    cluster:\n      server: https://mock.k8s.local\ncontexts:\n  - name: {service_account}@{cluster_id}\n    context:\n      cluster: {cluster_id}\n      namespace: {namespace}\n      user: {service_account}\nusers:\n  - name: {service_account}\n    user:\n      token: mock-sa-token-exp-{expiration_seconds}s\n"
        );
        drop(SafetyGuard::record_action_audit(
            self.store(),
            &cluster_id,
            MutationAction::ExportServiceAccountKubeconfig,
            &format!("ServiceAccount/{namespace}/{service_account}"),
            &format!(
                "Exported ServiceAccount kubeconfig (expiration_seconds={expiration_seconds}, token={REDACTED_MARKER})"
            ),
            self.mock_now_ms(),
        ));
        drop(
            events
                .send(CoreEvent::ServiceAccountKubeconfigExported {
                    cluster_id,
                    namespace,
                    service_account,
                    kubeconfig_yaml,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_security_reports(
        &self,
        cluster_id: ClusterId,
        target_image: Option<String>,
        include_sbom: bool,
        skip_cve: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let img =
            target_image.unwrap_or_else(|| "ghcr.io/clustivo/checkout-api:v1.12.0".to_owned());
        let sbom_only = skip_cve;
        let reports = vec![SecurityReportSummary {
            id: format!("mock-trivy-{}", cluster_id.0),
            cluster_id: cluster_id.clone(),
            namespace: Some("payments".to_owned()),
            resource_name: "checkout-api".to_owned(),
            image: Some(img),
            kind: if sbom_only {
                SecurityReportKind::SbomReport
            } else if include_sbom {
                SecurityReportKind::TrivyCliImage
            } else {
                SecurityReportKind::VulnerabilityReport
            },
            critical: if sbom_only { 0 } else { 1 },
            high: if sbom_only { 0 } else { 2 },
            medium: if sbom_only { 0 } else { 4 },
            low: if sbom_only { 0 } else { 1 },
            unknown: 0,
            items: if sbom_only {
                Vec::new()
            } else {
                vec![VulnerabilityItem {
                    vuln_id: "CVE-2026-0001".to_owned(),
                    pkg_name: "openssl".to_owned(),
                    installed_version: "3.0.11".to_owned(),
                    fixed_version: Some("3.0.15".to_owned()),
                    severity: SecuritySeverity::Critical,
                    title: "OpenSSL TLS record parser vulnerability".to_owned(),
                    primary_url: Some("https://avd.aquasec.com/nvd/cve-2026-0001".to_owned()),
                }]
            },
            sbom_component_count: (include_sbom || sbom_only).then_some(48),
            scanned_at_epoch_ms: self.mock_now_ms(),
        }];
        drop(
            events
                .send(CoreEvent::SecurityReportsReady {
                    cluster_id,
                    reports,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_run_custom_policy_pack(
        &self,
        cluster_id: ClusterId,
        pack_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let mut pack = default_pod_security_policy_pack();
        if !pack_id.trim().is_empty() {
            pack.id = pack_id;
        }
        let report = evaluate_policy_pack(&snap, &pack, self.mock_now_ms());
        drop(events.send(CoreEvent::PolicyEvaluationReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_export_sarif(
        &self,
        cluster_id: ClusterId,
        _pack_id: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let san = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world.clusters.get(&cluster_id).map(|c| c.sanitizer.clone())
        };
        let pack = default_pod_security_policy_pack();
        let pol = evaluate_policy_pack(&snap, &pack, self.mock_now_ms());
        let sarif_json = export_sarif_2_1_0_string(san.as_ref(), &[&pol]);
        drop(
            events
                .send(CoreEvent::SarifExportReady {
                    cluster_id,
                    sarif_json,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_fetch_openapi_schema(
        &self,
        cluster_id: ClusterId,
        api_version: String,
        kind: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let doc = OpenApiSchemaDoc {
            cluster_id,
            api_version,
            kind: kind.clone(),
            description: format!("OpenAPI v3 schema documentation for `{kind}` (mock)"),
            fields: vec![
                OpenApiFieldDoc {
                    name: "metadata".to_owned(),
                    field_type: "ObjectMeta".to_owned(),
                    description: "Standard object metadata".to_owned(),
                    required: true,
                    deprecated: false,
                    enum_values: Vec::new(),
                    children: Vec::new(),
                },
                OpenApiFieldDoc {
                    name: "spec".to_owned(),
                    field_type: "object".to_owned(),
                    description: format!("Desired specification of `{kind}`"),
                    required: false,
                    deprecated: false,
                    enum_values: Vec::new(),
                    children: Vec::new(),
                },
            ],
            source_spec: "openapi/v3".to_owned(),
            raw_schema_json: None,
        };
        drop(events.send(CoreEvent::OpenApiSchemaReady(doc)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_yaml_templates(
        &self,
        cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let discovered = cluster_id.and_then(|cid| {
            self.world
                .read()
                .ok()
                .and_then(|w| w.clusters.get(&cid).map(|c| c.discovered_kinds.clone()))
        });
        let templates = list_yaml_templates(discovered.as_deref());
        drop(events.send(CoreEvent::YamlTemplatesListed(templates)).await);
        Ok(())
    }

    pub(crate) async fn mock_compute_rightsizing(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let pricing = self.config().pricing;
        let mut recommendations = compute_rightsizing_recommendations(&[&snap], &pricing);
        if let Some(ref ns) = namespace {
            recommendations.retain(|r| &r.namespace == ns);
        }
        drop(
            events
                .send(CoreEvent::RightsizingReady {
                    cluster_id,
                    recommendations,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_fetch_opencost_allocation(
        &self,
        cluster_id: ClusterId,
        window: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let pricing = self.config().pricing;
        let allocations = estimate_local_allocations(&cluster_id, &window, &snap, &pricing);
        drop(
            events
                .send(CoreEvent::OpenCostReady {
                    cluster_id,
                    allocations,
                })
                .await,
        );
        Ok(())
    }

    // --- Cloud Wizards, SSH, Local Dev, Plugins, Presets, AI & MCP ---

    pub(crate) async fn mock_discover_cloud_clusters(
        &self,
        provider: CloudProviderKind,
        region: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let reg = region.unwrap_or_else(|| match provider {
            CloudProviderKind::AwsEks => "us-east-1".to_owned(),
            CloudProviderKind::AzureAks => "eastus".to_owned(),
            CloudProviderKind::GcpGke => "europe-west1".to_owned(),
        });
        let clusters = vec![DiscoveredCloudCluster {
            provider,
            name: match provider {
                CloudProviderKind::AwsEks => "prod-us-east-eks".to_owned(),
                CloudProviderKind::AzureAks => "staging-eastus-aks".to_owned(),
                CloudProviderKind::GcpGke => "staging-eu-west-gke".to_owned(),
            },
            region: reg.clone(),
            account_or_project: "demo-account".to_owned(),
            version: Some("1.32".to_owned()),
            endpoint: Some("https://cluster.cloud.example".to_owned()),
            already_imported: false,
            import_command_hint: format!("mock import ({reg})"),
        }];
        drop(
            events
                .send(CoreEvent::CloudClustersDiscovered { provider, clusters })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_import_cloud_cluster(
        &self,
        cluster: DiscoveredCloudCluster,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "import_cloud_cluster".to_owned(),
                    summary: format!("Imported mock cloud cluster `{}`", cluster.name),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::CatalogUpdated(self.catalog_entries()))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_ssh_config_hosts(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let hosts = vec![SshConfigHost {
            alias: "prod-bastion".to_owned(),
            hostname: Some("bastion.prod.internal".to_owned()),
            user: Some("ops".to_owned()),
            port: Some(22),
            proxy_jump: None,
            identity_file: Some("~/.ssh/id_ed25519".to_owned()),
            source: SshConfigHostSource::UserSshConfig,
            source_path: "~/.ssh/config".to_owned(),
        }];
        drop(events.send(CoreEvent::SshConfigHostsListed(hosts)).await);
        Ok(())
    }

    pub(crate) async fn mock_list_local_dev_clusters(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let entries = self.catalog_entries();
        let snaps = self.mock_all_snapshots();
        let detected = detect_local_dev_clusters(&entries, &snaps);
        drop(
            events
                .send(CoreEvent::LocalDevClustersListed(detected))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_run_plugin_action(
        &self,
        plugin_id: String,
        cluster_id: Option<ClusterId>,
        target: Option<ObjectKey>,
        confirmation_name: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let effective_cid = cluster_id
            .clone()
            .or_else(|| target.as_ref().map(|k| k.cluster_id.clone()));
        let plugin_def = load_plugins(&self.paths())
            .ok()
            .and_then(|list| list.into_iter().find(|p| p.id == plugin_id));
        let read_only_safe = plugin_def.as_ref().is_some_and(|p| p.read_only_safe);
        if !read_only_safe {
            if cfg.global_read_only {
                return Err(AppError::read_only_blocked(format!(
                    "plugin `{plugin_id}` blocked: global read-only mode is enabled"
                )));
            }
            if let Some(ref cid) = effective_cid
                && SafetyGuard::is_effective_read_only_full(
                    cid,
                    &cfg,
                    &self.break_glass,
                    &self.impersonation,
                    current_epoch_ms(),
                )
            {
                return Err(AppError::read_only_blocked(format!(
                    "plugin `{plugin_id}` blocked: cluster `{cid}` is in read-only mode"
                )));
            }
        }
        if let Some(ref def) = plugin_def
            && def.confirm
            && let Some(ref cid) = effective_cid
            && SafetyGuard::is_effective_production(cid, &cfg)
        {
            let expected = target
                .as_ref()
                .map(|k| k.name.as_str())
                .unwrap_or(def.id.as_str());
            if confirmation_name.as_deref() != Some(expected) {
                return Err(AppError::confirmation_required(format!(
                    "type `{expected}` to confirm plugin `{}` in Production cluster `{cid}`",
                    def.id
                )));
            }
        }

        let target_str = target
            .as_ref()
            .map(ObjectKey::display_qualified)
            .or_else(|| cluster_id.map(|c| c.0))
            .unwrap_or_else(|| "global".to_owned());
        drop(
            events
                .send(CoreEvent::PluginActionCompleted(PluginExecutionResult {
                    plugin_id: plugin_id.clone(),
                    exit_code: 0,
                    stdout: format!("mock plugin `{plugin_id}` ran on `{target_str}`"),
                    stderr: String::new(),
                    duration_ms: 12,
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_export_workspace_preset(
        &self,
        name: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let (bundle, toml_content) =
            export_workspace_preset(&name, &cfg, &self.paths(), self.store(), self.mock_now_ms())?;
        drop(
            events
                .send(CoreEvent::WorkspacePresetExported {
                    name: bundle.name,
                    toml_content,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_import_workspace_preset(
        &self,
        toml_content: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let (bundle, summary) =
            import_workspace_preset(&toml_content, &mut cfg, &self.paths(), self.store(), false)?;
        if let Ok(mut guard) = self.config.write() {
            *guard = cfg;
        }
        drop(
            events
                .send(CoreEvent::WorkspacePresetImported {
                    name: bundle.name,
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_ai_agents(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let agents = vec![
            AiAgentInfo {
                id: "ollama".to_owned(),
                name: "Ollama (Local Mock)".to_owned(),
                provider: AiProviderKind::Ollama,
                binary_path: Some("/usr/local/bin/ollama".to_owned()),
                available: true,
                version: Some("0.5.0".to_owned()),
            },
            AiAgentInfo {
                id: "claude".to_owned(),
                name: "Claude Code (ACP CLI)".to_owned(),
                provider: AiProviderKind::AcpCli,
                binary_path: Some("/usr/local/bin/claude".to_owned()),
                available: true,
                version: None,
            },
        ];
        drop(events.send(CoreEvent::AiAgentsListed(agents)).await);
        Ok(())
    }

    pub(crate) async fn mock_send_ai_prompt(
        &self,
        session_id: AiSessionId,
        _agent_id: String,
        cluster_id: Option<ClusterId>,
        context_key: Option<ObjectKey>,
        prompt: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let safe_prompt = SafetyGuard::redact_text_secrets(&prompt);
        drop(
            events
                .send(CoreEvent::AiEvent(Box::new(AiEvent::ToolCallNotice {
                    session_id: session_id.clone(),
                    tool_name: "context_redactor".to_owned(),
                    summary: "Redacted secrets before mock AI evaluation".to_owned(),
                })))
                .await,
        );
        drop(
            events
                .send(CoreEvent::AiEvent(Box::new(AiEvent::TextDelta {
                    session_id: session_id.clone(),
                    text: format!("Mock Ask-First diagnosis for: {safe_prompt}"),
                })))
                .await,
        );

        let lower = safe_prompt.to_ascii_lowercase();
        if (lower.contains("scale") || lower.contains("restart") || lower.contains("delete"))
            && let Some(key) = context_key
        {
            let cid = cluster_id.unwrap_or_else(|| key.cluster_id.clone());
            let proposal_id = format!("mock-ai-prop-{}", self.next_snapshot_seq());
            let proposed_cmd = if lower.contains("scale") {
                CoreCommand::ScaleWorkload {
                    key: key.clone(),
                    replicas: 4,
                }
            } else if lower.contains("restart") {
                CoreCommand::RolloutRestart { key: key.clone() }
            } else {
                CoreCommand::DeleteResource {
                    key: key.clone(),
                    force: false,
                    confirmation_name: None,
                }
            };
            let proposal = self.ai_approvals().insert(PendingAiProposal {
                proposal: AiActionProposal {
                    proposal_id,
                    session_id: session_id.clone(),
                    cluster_id: cid,
                    title: format!("Proposed action on {}", key.name),
                    description: "Requires explicit Approve/Deny before execution.".to_owned(),
                    command_preview: format!("mock-apply {}", key.display_qualified()),
                    redacted_diff_before: "replicas: 2\n".to_owned(),
                    redacted_diff_after: "replicas: 4\n".to_owned(),
                    risk_tier: "standard".to_owned(),
                },
                command: Some(proposed_cmd),
            });
            drop(
                events
                    .send(CoreEvent::AiEvent(Box::new(AiEvent::ApprovalRequired(
                        proposal,
                    ))))
                    .await,
            );
        }

        drop(
            events
                .send(CoreEvent::AiEvent(Box::new(AiEvent::Completed {
                    session_id,
                    summary: "Mock AI turn finished".to_owned(),
                })))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_approve_ai_action(
        &self,
        proposal_id: String,
        confirmation_name: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let mut pending = self
            .ai_approvals()
            .get(&proposal_id)
            .ok_or_else(|| AppError::not_found(format!("AI proposal `{proposal_id}` not found")))?;
        attach_confirmation_name(&mut pending, confirmation_name);
        let summary = if let Some(cmd) = pending.command {
            let cfg = self.config();
            SafetyGuard::check_command_full(
                &cmd,
                &cfg,
                &self.break_glass,
                &self.impersonation,
                current_epoch_ms(),
                &[],
            )?;
            let _ = self.ai_approvals().take(&proposal_id);
            self.execute(cmd, events.clone(), cancel).await?;
            format!("Approved & executed `{}`", pending.proposal.title)
        } else {
            let _ = self.ai_approvals().take(&proposal_id);
            format!("Approved `{}`", pending.proposal.title)
        };
        drop(
            events
                .send(CoreEvent::AiEvent(Box::new(AiEvent::ActionApproved {
                    proposal_id,
                    result_summary: summary,
                })))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_deny_ai_action(
        &self,
        proposal_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.ai_approvals().take(&proposal_id);
        drop(
            events
                .send(CoreEvent::AiEvent(Box::new(AiEvent::ActionDenied {
                    proposal_id,
                })))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_start_mcp_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let ds = Arc::new(StaticMcpDataSource {
            snapshots: self.mock_all_snapshots(),
            logs: BTreeMap::new(),
        });
        let status = self.mcp_server().start(cfg.mcp_config, ds).await?;
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    pub(crate) async fn mock_stop_mcp_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let status = self.mcp_server().stop();
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    pub(crate) async fn mock_mcp_server_status(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let status = self.mcp_server().status();
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    // --- Round 2 Mock Handlers ---

    pub(crate) fn mock_wasm_extensions_snapshot(&self) -> Vec<WasmExtensionSummary> {
        let mut extensions = self
            .wasm_extensions
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let cfg = self.config();
        for mut ext in discover_wasm_extension_summaries(&self.paths()) {
            if !extensions.iter().any(|existing| existing.id == ext.id) {
                ext.enabled =
                    ext.valid && cfg.enabled_wasm_extensions.iter().any(|id| id == &ext.id);
                extensions.push(ext);
            }
        }
        extensions
    }

    pub(crate) async fn mock_list_wasm_extensions(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let extensions = self.mock_wasm_extensions_snapshot();
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_get_ephemeral_auth_token(
        &self,
        service: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let normalized = service.trim().to_ascii_lowercase();
        let token = match normalized.as_str() {
            "mcp" => self
                .mcp_server()
                .active_auth_token()
                .map(RedactedSecret::new),
            "web" => {
                let running = self
                    .web_server_state
                    .read()
                    .map(|g| g.running)
                    .unwrap_or(false);
                running.then(|| RedactedSecret::new("mock-web-ephemeral-session-token"))
            }
            "falco" => {
                let running = self
                    .falco_webhook_state
                    .read()
                    .map(|g| g.running)
                    .unwrap_or(false);
                running.then(|| RedactedSecret::new("mock-falco-ephemeral-webhook-token"))
            }
            _ => {
                return Err(AppError::validation(format!(
                    "unknown ephemeral auth token service `{service}` (expected `mcp`, `web`, or `falco`)"
                )));
            }
        };
        drop(
            events
                .send(CoreEvent::EphemeralAuthTokenReady {
                    service: normalized,
                    token,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_load_aliases(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (global, clusters) = self
            .store()
            .get_kv_json("aliases")?
            .and_then(|raw| {
                serde_json::from_str::<(
                    BTreeMap<String, String>,
                    BTreeMap<String, BTreeMap<String, String>>,
                )>(&raw)
                .ok()
            })
            .unwrap_or_default();
        drop(
            events
                .send(CoreEvent::AliasesLoaded { global, clusters })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_aliases(
        &self,
        aliases: BTreeMap<String, String>,
        cluster_aliases: BTreeMap<String, BTreeMap<String, String>>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let payload = serde_json::to_string(&(&aliases, &cluster_aliases))?;
        self.store()
            .set_kv_json("aliases", &payload, self.mock_now_ms())?;
        drop(
            events
                .send(CoreEvent::AliasesLoaded {
                    global: aliases,
                    clusters: cluster_aliases,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_keymaps(
        &self,
        bindings: Vec<KeymapBinding>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let normalized = normalize_keymap_bindings(bindings);
        let payload = serde_json::to_string(&normalized)?;
        self.store()
            .set_kv_json("keymaps", &payload, self.mock_now_ms())?;
        drop(
            events
                .send(CoreEvent::KeymapsLoaded {
                    bindings: normalized,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_load_keymaps(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let bindings = self
            .store()
            .get_kv_json("keymaps")?
            .and_then(|raw| serde_json::from_str::<Vec<KeymapBinding>>(&raw).ok())
            .unwrap_or_default();
        drop(events.send(CoreEvent::KeymapsLoaded { bindings }).await);
        Ok(())
    }

    pub(crate) async fn mock_fetch_traffic_overlay(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let all_edges = vec![
            TrafficEdgeMetric {
                source_workload: "api-gateway".to_owned(),
                target_workload: "checkout-api".to_owned(),
                source_namespace: Some("payments".to_owned()),
                target_namespace: Some("payments".to_owned()),
                requests_per_sec: 142.5,
                error_rate_percent: 0.35,
                p95_latency_ms: Some(18.4),
                protocol: "http".to_owned(),
                source: TrafficOverlaySource::Istio,
            },
            TrafficEdgeMetric {
                source_workload: "checkout-api".to_owned(),
                target_workload: "postgres".to_owned(),
                source_namespace: Some("payments".to_owned()),
                target_namespace: Some("payments".to_owned()),
                requests_per_sec: 88.2,
                error_rate_percent: 0.0,
                p95_latency_ms: Some(4.2),
                protocol: "tcp".to_owned(),
                source: TrafficOverlaySource::Hubble,
            },
            TrafficEdgeMetric {
                source_workload: "checkout-api".to_owned(),
                target_workload: "fraud-worker".to_owned(),
                source_namespace: Some("payments".to_owned()),
                target_namespace: Some("payments".to_owned()),
                requests_per_sec: 34.7,
                error_rate_percent: 2.85,
                p95_latency_ms: Some(64.0),
                protocol: "grpc".to_owned(),
                source: TrafficOverlaySource::Combined,
            },
            TrafficEdgeMetric {
                source_workload: "ingress-nginx".to_owned(),
                target_workload: "web-frontend".to_owned(),
                source_namespace: Some("ingress-nginx".to_owned()),
                target_namespace: Some("default".to_owned()),
                requests_per_sec: 310.0,
                error_rate_percent: 0.12,
                p95_latency_ms: Some(11.6),
                protocol: "http".to_owned(),
                source: TrafficOverlaySource::Istio,
            },
        ];

        let edges = match namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ns) => all_edges
                .into_iter()
                .filter(|e| {
                    e.source_namespace.as_deref() == Some(ns)
                        || e.target_namespace.as_deref() == Some(ns)
                })
                .collect(),
            None => all_edges,
        };

        drop(
            events
                .send(CoreEvent::TrafficOverlayReady { cluster_id, edges })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_diff_local_manifests(
        &self,
        cluster_id: ClusterId,
        local_path: String,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let trimmed = local_path.trim();
        let path = std::path::Path::new(trimmed);

        let mut entries = if !trimmed.is_empty() && path.is_dir() {
            let live_manifests: Vec<Value> =
                extract_all_snapshot_manifests(&snap, namespace.as_deref())
                    .iter()
                    .map(SafetyGuard::redact_json_secrets)
                    .collect();
            let mut opts = LocalDriftOptions {
                include_cluster_only: false,
                ..LocalDriftOptions::default()
            };
            opts.scope.namespace = namespace.clone();
            let report = diff_local_directory_against_cluster(path, &live_manifests, &opts)
                .await
                .map_err(|err| {
                    AppError::internal(format!("failed diffing local manifests: {err}"))
                })?;
            report.entries
        } else {
            let ns = namespace.unwrap_or_else(|| "payments".to_owned());
            vec![
                LocalDriftEntry {
                    api_version: "apps/v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    namespace: Some(ns.clone()),
                    name: "checkout-api".to_owned(),
                    status: LocalDriftStatus::Drifted,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "kustomization.yaml".to_owned(),
                    local_yaml: format!(
                        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  replicas: 5\n"
                    ),
                    live_yaml: Some(format!(
                        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  replicas: 3\n"
                    )),
                    summary: "--- live\n+++ local\n-  replicas: 3\n+  replicas: 5".to_owned(),
                },
                LocalDriftEntry {
                    api_version: "v1".to_owned(),
                    kind: "Service".to_owned(),
                    namespace: Some(ns.clone()),
                    name: "checkout-api".to_owned(),
                    status: LocalDriftStatus::InSync,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "kustomization.yaml".to_owned(),
                    local_yaml: format!(
                        "apiVersion: v1\nkind: Service\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  ports:\n    - port: 8080\n"
                    ),
                    live_yaml: Some(format!(
                        "apiVersion: v1\nkind: Service\nmetadata:\n  name: checkout-api\n  namespace: {ns}\nspec:\n  ports:\n    - port: 8080\n"
                    )),
                    summary: "In sync with live cluster".to_owned(),
                },
                LocalDriftEntry {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    namespace: Some(ns),
                    name: "checkout-feature-flags".to_owned(),
                    status: LocalDriftStatus::LocalOnly,
                    source_kind: LocalManifestSourceKind::Kustomize,
                    source_file: "kustomization.yaml".to_owned(),
                    local_yaml: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: checkout-feature-flags\ndata:\n  ENABLE_NEW_LEDGER: \"true\"\n".to_owned(),
                    live_yaml: None,
                    summary: "Present locally only (not found in live cluster)".to_owned(),
                },
            ]
        };

        for entry in &mut entries {
            entry.local_yaml = SafetyGuard::redact_yaml_secrets(&entry.local_yaml);
            if let Some(ref live) = entry.live_yaml {
                entry.live_yaml = Some(SafetyGuard::redact_yaml_secrets(live));
            }
            entry.summary = SafetyGuard::redact_yaml_secrets(&entry.summary);
        }

        drop(
            events
                .send(CoreEvent::LocalDriftDiffReady {
                    cluster_id,
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_webhooks(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let webhook_objs = vec![
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": { "name": "kyverno-resource-validating-webhook-cfg" },
                "webhooks": [{
                    "name": "validate.kyverno.svc-fail",
                    "failurePolicy": "Fail",
                    "timeoutSeconds": 10,
                    "clientConfig": {
                        "service": {
                            "namespace": "kyverno",
                            "name": "kyverno-svc",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": ["*"],
                        "apiVersions": ["*"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["pods", "deployments"]
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingWebhookConfiguration",
                "metadata": { "name": "istio-sidecar-injector" },
                "webhooks": [{
                    "name": "rev.namespace.sidecar-injector.istio.io",
                    "failurePolicy": "Ignore",
                    "timeoutSeconds": 15,
                    "clientConfig": {
                        "service": {
                            "namespace": "istio-system",
                            "name": "istiod",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["pods"]
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": { "name": "cert-manager-webhook" },
                "webhooks": [{
                    "name": "webhook.cert-manager.io",
                    "failurePolicy": "Fail",
                    "timeoutSeconds": 10,
                    "namespaceSelector": {
                        "matchExpressions": [{
                            "key": "kubernetes.io/metadata.name",
                            "operator": "NotIn",
                            "values": ["kube-system"]
                        }]
                    },
                    "clientConfig": {
                        "service": {
                            "namespace": "cert-manager",
                            "name": "cert-manager-webhook",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": ["cert-manager.io"],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["certificates", "issuers"]
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "MutatingWebhookConfiguration",
                "metadata": {
                    "name": "keda-admission",
                    "labels": {
                        "app.kubernetes.io/managed-by": "Helm",
                        "helm.sh/chart": "keda-2.16.0"
                    }
                },
                "webhooks": [{
                    "name": "vscaledobject.kb.io",
                    "failurePolicy": "Ignore",
                    "timeoutSeconds": 10,
                    "namespaceSelector": {},
                    "clientConfig": {
                        "service": {
                            "namespace": "keda-system",
                            "name": "keda-admission-webhooks",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": ["keda.sh"],
                        "apiVersions": ["v1alpha1"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["scaledobjects", "clustertriggerauthentications"],
                        "scope": "*"
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": {
                    "name": "victoria-metrics-k8s-stack-vm-operator-admission",
                    "labels": {
                        "app.kubernetes.io/managed-by": "Helm",
                        "helm.sh/chart": "victoria-metrics-operator-0.44.0"
                    }
                },
                "webhooks": [{
                    "name": "vmservicescrape.kb.io",
                    "failurePolicy": "Ignore",
                    "timeoutSeconds": 10,
                    "namespaceSelector": {},
                    "clientConfig": {
                        "service": {
                            "namespace": "monitoring",
                            "name": "vm-operator-webhook",
                            "port": 443
                        }
                    },
                    "rules": [{
                        "apiGroups": ["operator.victoriametrics.com"],
                        "apiVersions": ["v1beta1"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["vmservicescrapes"],
                        "scope": "*"
                    }]
                }]
            }),
            json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicy",
                "metadata": { "name": "restrict-hostpath-volumes.clustivo.io" },
                "spec": {
                    "failurePolicy": "Fail",
                    "matchConstraints": {
                        "resourceRules": [{
                            "apiGroups": [""],
                            "apiVersions": ["v1"],
                            "operations": ["CREATE", "UPDATE"],
                            "resources": ["pods"]
                        }]
                    },
                    "validations": [{
                        "expression": "!has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.hostPath))",
                        "message": "hostPath volumes are forbidden"
                    }]
                }
            }),
        ];

        let services = vec![
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "kyverno-svc", "namespace": "kyverno" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "istiod", "namespace": "istio-system" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "cert-manager-webhook", "namespace": "cert-manager" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "keda-admission-webhooks", "namespace": "keda-system" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "vm-operator-webhook", "namespace": "monitoring" },
                "spec": { "type": "ClusterIP", "ports": [{ "port": 443 }] }
            }),
        ];

        let endpoint_slices = vec![
            // kyverno-svc has 0 ready endpoints -> Critical failurePolicy: Fail cluster-bricking risk!
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "kyverno-svc-0001",
                    "namespace": "kyverno",
                    "labels": { "kubernetes.io/service-name": "kyverno-svc" }
                },
                "endpoints": [{
                    "addresses": ["10.244.1.19"],
                    "conditions": { "ready": false }
                }]
            }),
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "istiod-0001",
                    "namespace": "istio-system",
                    "labels": { "kubernetes.io/service-name": "istiod" }
                },
                "endpoints": [{
                    "addresses": ["10.244.2.10", "10.244.2.11"],
                    "conditions": { "ready": true }
                }]
            }),
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "cert-manager-webhook-0001",
                    "namespace": "cert-manager",
                    "labels": { "kubernetes.io/service-name": "cert-manager-webhook" }
                },
                "endpoints": [{
                    "addresses": ["10.244.3.5", "10.244.3.6"],
                    "conditions": { "ready": true }
                }]
            }),
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "keda-admission-webhooks-0001",
                    "namespace": "keda-system",
                    "labels": { "kubernetes.io/service-name": "keda-admission-webhooks" }
                },
                "endpoints": [{
                    "addresses": ["10.244.4.12"],
                    "conditions": { "ready": true }
                }]
            }),
            json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": "vm-operator-webhook-0001",
                    "namespace": "monitoring",
                    "labels": { "kubernetes.io/service-name": "vm-operator-webhook" }
                },
                "endpoints": [
                    { "addresses": ["10.244.5.20"], "conditions": { "ready": true } },
                    { "addresses": ["10.244.5.21"], "conditions": { "ready": true } }
                ]
            }),
        ];

        let mut resource_scopes = BTreeMap::new();
        for (group, version, plural, kind, namespaced) in [
            ("cert-manager.io", "v1", "certificates", "Certificate", true),
            ("cert-manager.io", "v1", "issuers", "Issuer", true),
            ("keda.sh", "v1alpha1", "scaledobjects", "ScaledObject", true),
            (
                "keda.sh",
                "v1alpha1",
                "clustertriggerauthentications",
                "ClusterTriggerAuthentication",
                false,
            ),
            (
                "operator.victoriametrics.com",
                "v1beta1",
                "vmservicescrapes",
                "VMServiceScrape",
                true,
            ),
        ] {
            resource_scopes.insert(
                format!("{group}/{plural}"),
                WebhookResourceMeta {
                    group: group.to_owned(),
                    version: version.to_owned(),
                    plural: plural.to_owned(),
                    kind: kind.to_owned(),
                    namespaced,
                },
            );
        }

        let mut namespace_labels = BTreeMap::new();
        namespace_labels.insert(
            "kube-system".to_owned(),
            BTreeMap::from([(
                "kubernetes.io/metadata.name".to_owned(),
                "kube-system".to_owned(),
            )]),
        );
        namespace_labels.insert(
            "kube-node-lease".to_owned(),
            BTreeMap::from([(
                "kubernetes.io/metadata.name".to_owned(),
                "kube-node-lease".to_owned(),
            )]),
        );

        let mut existing_objects = BTreeMap::new();
        existing_objects.insert(
            "kube-system|keda.sh/scaledobjects".to_owned(),
            WebhookResourceObjectCount {
                kind: "ScaledObject".to_owned(),
                status: WebhookObjectProbeStatus::Counted,
                count: 0,
                detail: None,
            },
        );
        existing_objects.insert(
            "kube-system|operator.victoriametrics.com/vmservicescrapes".to_owned(),
            WebhookResourceObjectCount {
                kind: "VMServiceScrape".to_owned(),
                status: WebhookObjectProbeStatus::Counted,
                count: 5,
                detail: None,
            },
        );

        let audit_context = WebhookAuditContext {
            critical_namespaces: self.config().webhook_critical_namespaces,
            resource_scopes,
            namespace_labels,
            existing_objects,
        };

        let report = analyze_webhook_objects_with_context(
            &cluster_id,
            &webhook_objs,
            &services,
            &endpoint_slices,
            &[],
            &audit_context,
            self.mock_now_ms(),
        );
        drop(
            events
                .send(CoreEvent::WebhooksReady { cluster_id, report })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_operators(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snap = self.mock_cluster_snapshot(&cluster_id)?;
        let now_ms = self.mock_now_ms();
        seed_mock_ecosystem_operators(&mut snap, &cluster_id, now_ms);
        let summaries = detect_operators(&snap, now_ms);
        drop(
            events
                .send(CoreEvent::OperatorsReady {
                    cluster_id,
                    summaries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_save_ui_workspace_state(
        &self,
        cluster_id: ClusterId,
        state_json: String,
    ) -> Result<(), AppError> {
        let _: Value = serde_json::from_str(&state_json).map_err(|err| {
            AppError::validation(format!("invalid UI workspace state JSON: {err}"))
        })?;
        self.store()
            .save_ui_workspace_state(&cluster_id, &state_json, self.mock_now_ms())?;
        Ok(())
    }

    pub(crate) async fn mock_load_ui_workspace_state(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let state_json = self.store().load_ui_workspace_state(&cluster_id)?;
        drop(
            events
                .send(CoreEvent::UiWorkspaceStateLoaded {
                    cluster_id,
                    state_json,
                })
                .await,
        );
        Ok(())
    }

    // ========================================================================
    // F-20 Global P0 Deterministic Mock Handlers (F-20.1 through F-20.8)
    // ========================================================================

    pub(crate) async fn mock_compute_yaml_blame(
        &self,
        key: ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&key.cluster_id)?;
        let base_json = if let Some(rec) = self.find_resource(&key) {
            rec.summary_json.as_deref().cloned().unwrap_or_else(|| {
                json!({
                    "apiVersion": rec.key.kind.api_version(),
                    "kind": rec.key.kind.kind,
                    "metadata": {
                        "name": rec.key.name,
                        "namespace": rec.key.namespace,
                        "uid": rec.key.uid.as_str(),
                        "labels": rec.labels,
                        "annotations": rec.annotations,
                    },
                    "status": {
                        "phase": rec.status_phase
                    }
                })
            })
        } else {
            json!({
                "apiVersion": key.kind.api_version(),
                "kind": key.kind.kind,
                "metadata": {
                    "name": key.name,
                    "namespace": key.namespace,
                    "uid": key.uid.as_str(),
                    "labels": { "app": key.name },
                },
                "spec": {
                    "replicas": 3
                },
                "status": {
                    "phase": "Running"
                }
            })
        };

        let mut safe_json = SafetyGuard::redact_json_secrets(&base_json);
        let has_spec = safe_json.get("spec").is_some();
        let has_spec_replicas = safe_json.pointer("/spec/replicas").is_some();
        let has_data = safe_json.get("data").is_some();

        if let Some(root) = safe_json.as_object_mut() {
            if !root.contains_key("status") {
                root.insert("status".to_owned(), json!({ "phase": "Active" }));
            }
            let meta = root
                .entry("metadata".to_owned())
                .or_insert_with(|| json!({}));
            if let Some(meta_obj) = meta.as_object_mut() {
                let labels_obj = meta_obj
                    .entry("labels".to_owned())
                    .or_insert_with(|| json!({}));
                if let Some(lm) = labels_obj.as_object_mut()
                    && !lm.contains_key("app")
                {
                    lm.insert("app".to_owned(), json!(key.name));
                }
                let annos_obj = meta_obj
                    .entry("annotations".to_owned())
                    .or_insert_with(|| json!({}));
                if let Some(am) = annos_obj.as_object_mut() {
                    am.insert("clustivo.dev/managed-by".to_owned(), json!("argocd"));
                    am.insert(
                        "kubectl.kubernetes.io/restartedAt".to_owned(),
                        json!("2026-12-19T12:00:00Z"),
                    );
                }

                let mut argo_fields = serde_json::Map::new();
                argo_fields.insert(
                    "f:metadata".to_owned(),
                    json!({
                        "f:labels": { "f:app": {} },
                        "f:annotations": { "f:clustivo.dev/managed-by": {} }
                    }),
                );
                if has_spec {
                    argo_fields.insert("f:spec".to_owned(), json!({}));
                } else if has_data {
                    argo_fields.insert("f:data".to_owned(), json!({}));
                }

                let mut kubectl_fields = serde_json::Map::new();
                kubectl_fields.insert(
                    "f:metadata".to_owned(),
                    json!({
                        "f:annotations": {
                            "f:clustivo.dev/managed-by": {},
                            "f:kubectl.kubernetes.io/restartedAt": {}
                        }
                    }),
                );
                if has_spec_replicas {
                    kubectl_fields.insert("f:spec".to_owned(), json!({ "f:replicas": {} }));
                }

                meta_obj.insert(
                    "managedFields".to_owned(),
                    json!([
                        {
                            "manager": "argocd-application-controller",
                            "operation": "Apply",
                            "apiVersion": key.kind.api_version(),
                            "time": "2026-12-19T10:15:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": Value::Object(argo_fields)
                        },
                        {
                            "manager": "kubectl-client-side-apply",
                            "operation": "Update",
                            "apiVersion": key.kind.api_version(),
                            "time": "2026-12-19T11:30:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": Value::Object(kubectl_fields)
                        },
                        {
                            "manager": "kube-controller-manager",
                            "operation": "Update",
                            "subresource": "status",
                            "apiVersion": key.kind.api_version(),
                            "time": "2026-12-19T11:45:00Z",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": { "f:status": {} }
                        }
                    ]),
                );
            }
        }

        let report = compute_yaml_blame(&key, &safe_json);
        drop(
            events
                .send(CoreEvent::YamlBlameReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_scan_orphaned_resources(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        include_kinds: Vec<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let report = scan_orphaned_resources_with_verified_crds(
            &snap,
            namespace.as_deref(),
            &include_kinds,
            None,
            self.mock_now_ms(),
        );
        drop(events.send(CoreEvent::OrphanedResourcesReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_delete_orphaned_resources(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        keys: &[ObjectKey],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if keys.is_empty() {
            return Err(AppError::validation(
                "at least one orphaned resource key must be selected for deletion",
            ));
        }
        let _ = self.mock_cluster_snapshot(cluster_id)?;
        let now_ms = current_epoch_ms();

        // Mandatory local 0o600 YAML backup bundle written BEFORE deleting any resources (F-20.2).
        let mut docs = Vec::new();
        for key in keys {
            if &key.cluster_id != cluster_id {
                continue;
            }
            if let Ok((yaml, _, _, _)) = self.build_resource_full_payload(key, true) {
                let neat = strip_neat_gitops_yaml(&yaml).unwrap_or(yaml);
                docs.push(SafetyGuard::redact_yaml_secrets(&neat));
            }
        }
        let yaml_bundle = if docs.is_empty() {
            format!("# Clustivo orphan backup bundle for {cluster_id} (no matching live objects)\n")
        } else {
            docs.join("\n---\n")
        };
        let backup_path = write_orphan_backup_bundle(
            &self.paths.orphan_backups_dir(),
            cluster_id.as_str(),
            &yaml_bundle,
            now_ms,
        )?;
        let backup_bundle_path = backup_path.to_string_lossy().into_owned();

        let mut deleted_keys = Vec::new();
        let mut failed = Vec::new();
        let mut batch_deletes: Vec<(ResourceKindRef, ResourceUid)> = Vec::new();

        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get_mut(cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            for key in keys {
                if &key.cluster_id != cluster_id {
                    failed.push((
                        key.clone(),
                        format!(
                            "resource belongs to cluster `{}` instead of `{cluster_id}`",
                            key.cluster_id
                        ),
                    ));
                    continue;
                }
                let canonical = key.kind.canonical_key();
                if let Some(list) = cluster.resources.get_mut(&canonical)
                    && let Some(pos) = list.iter().position(|r| {
                        r.key.uid == key.uid
                            || (r.key.name == key.name && r.key.namespace == key.namespace)
                    })
                {
                    let removed = list.remove(pos);
                    batch_deletes.push((removed.key.kind.clone(), removed.key.uid.clone()));
                    deleted_keys.push(removed.key);
                } else {
                    failed.push((
                        key.clone(),
                        format!("resource `{}` not found", key.display_qualified()),
                    ));
                }
            }
        }

        let summary = format!(
            "Deleted {} orphaned resource(s) in `{cluster_id}` (failed={}; backup={backup_bundle_path})",
            deleted_keys.len(),
            failed.len()
        );
        drop(SafetyGuard::record_mutation_audit(
            self.store(),
            cmd,
            &summary,
            now_ms,
        ));

        for (kind, uid) in batch_deletes {
            drop(
                events
                    .send(CoreEvent::ResourceBatch {
                        cluster_id: cluster_id.clone(),
                        kind,
                        is_reset: false,
                        upserts: Vec::new(),
                        deletes: vec![uid],
                    })
                    .await,
            );
        }

        drop(
            events
                .send(CoreEvent::OrphanedResourcesDeleted(OrphanDeleteResult {
                    backup_bundle_path,
                    deleted_keys,
                    failed,
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_policy_reports(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let report =
            seed_mock_policy_reports(&cluster_id, namespace.as_deref(), self.mock_now_ms());
        drop(events.send(CoreEvent::PolicyReportsReady(report)).await);
        Ok(())
    }

    fn compute_mock_attack_paths(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<clustivo_types::AttackPathReport, AppError> {
        let snap = self.mock_cluster_snapshot(cluster_id)?;
        let now_ms = self.mock_now_ms();
        let (topology, reachability, rbac) = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let topo = Self::build_topology_graph(
                cluster,
                None,
                TopologyLayoutKind::Architecture,
                &[],
                None,
                1,
            );
            let reach = namespace
                .and_then(|ns| cluster.reachability.get(ns).cloned())
                .or_else(|| cluster.reachability.values().next().cloned())
                .unwrap_or_else(|| ReachabilityMatrix {
                    cluster_id: cluster_id.clone(),
                    namespace: namespace.unwrap_or("payments").to_owned(),
                    workloads: Vec::new(),
                    cells: Vec::new(),
                });
            let rbac: RbacSubjectTree = cluster.rbac_tree.clone();
            (topo, reach, rbac)
        };
        let cloud_iam = analyze_cloud_iam(&snap, now_ms);
        let security = vec![
            SecurityReportSummary {
                id: format!("mock-sec-checkout-{}", cluster_id.0),
                cluster_id: cluster_id.clone(),
                namespace: Some("payments".to_owned()),
                resource_name: "checkout-api".to_owned(),
                image: Some("ghcr.io/clustivo/checkout-api:v4.19.0".to_owned()),
                kind: SecurityReportKind::VulnerabilityReport,
                critical: 1,
                high: 2,
                medium: 3,
                low: 1,
                unknown: 0,
                items: vec![VulnerabilityItem {
                    vuln_id: "CVE-2026-0001".to_owned(),
                    pkg_name: "openssl".to_owned(),
                    installed_version: "3.0.11".to_owned(),
                    fixed_version: Some("3.0.15".to_owned()),
                    severity: SecuritySeverity::Critical,
                    title: "Critical TLS parser vulnerability in checkout-api".to_owned(),
                    primary_url: Some("https://avd.aquasec.com/nvd/cve-2026-0001".to_owned()),
                }],
                sbom_component_count: None,
                scanned_at_epoch_ms: now_ms,
            },
            SecurityReportSummary {
                id: format!("mock-sec-demo-{}", cluster_id.0),
                cluster_id: cluster_id.clone(),
                namespace: Some("default".to_owned()),
                resource_name: "demo-api".to_owned(),
                image: Some("ghcr.io/clustivo/demo-api:v4.19.0".to_owned()),
                kind: SecurityReportKind::VulnerabilityReport,
                critical: 1,
                high: 0,
                medium: 1,
                low: 0,
                unknown: 0,
                items: vec![VulnerabilityItem {
                    vuln_id: "CVE-2026-0042".to_owned(),
                    pkg_name: "libcrypto".to_owned(),
                    installed_version: "3.0.11".to_owned(),
                    fixed_version: Some("3.0.15".to_owned()),
                    severity: SecuritySeverity::Critical,
                    title: "Critical crypto vulnerability in demo-api".to_owned(),
                    primary_url: Some("https://avd.aquasec.com/nvd/cve-2026-0042".to_owned()),
                }],
                sbom_component_count: None,
                scanned_at_epoch_ms: now_ms,
            },
        ];
        let runtime_alerts = self.runtime_alerts.list_alerts(cluster_id, namespace);
        let mut report = analyze_attack_paths_with_scope(
            &snap,
            &topology,
            &reachability,
            &rbac,
            &cloud_iam,
            &security,
            &runtime_alerts,
            namespace,
            now_ms,
        );
        if let Some(ns) = namespace.map(str::trim).filter(|s| !s.is_empty()) {
            report.chains.retain(|chain| {
                chain
                    .hops
                    .iter()
                    .any(|hop| hop.namespace.as_deref() == Some(ns))
            });
        }
        Ok(report)
    }

    pub(crate) async fn mock_analyze_attack_paths(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = self.compute_mock_attack_paths(&cluster_id, namespace.as_deref())?;
        drop(events.send(CoreEvent::AttackPathsReady(report)).await);
        Ok(())
    }

    fn build_mock_pod_resize_preview(
        &self,
        key: &ObjectKey,
        container_resizes: &[PodContainerResizeSpec],
    ) -> Result<MockPodResizeComputation, AppError> {
        let rec = self.find_resource(key).ok_or_else(|| {
            AppError::not_found(format!("pod `{}` not found", key.display_qualified()))
        })?;
        for spec in container_resizes {
            if spec.container_name.trim().is_empty() {
                return Err(AppError::validation(
                    "container_name must not be empty in PodContainerResizeSpec",
                ));
            }
            if let Some(ref v) = spec.cpu_request {
                let _ = CpuMillicores::parse_k8s(v)
                    .map_err(|e| AppError::validation(format!("invalid cpu_request `{v}`: {e}")))?;
            }
            if let Some(ref v) = spec.cpu_limit {
                let _ = CpuMillicores::parse_k8s(v)
                    .map_err(|e| AppError::validation(format!("invalid cpu_limit `{v}`: {e}")))?;
            }
            if let Some(ref v) = spec.memory_request {
                let _ = MemoryBytes::parse_k8s(v).map_err(|e| {
                    AppError::validation(format!("invalid memory_request `{v}`: {e}"))
                })?;
            }
            if let Some(ref v) = spec.memory_limit {
                let _ = MemoryBytes::parse_k8s(v).map_err(|e| {
                    AppError::validation(format!("invalid memory_limit `{v}`: {e}"))
                })?;
            }
        }

        let before_raw = rec.summary_json.as_deref().cloned().unwrap_or_else(|| {
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": rec.key.name,
                    "namespace": rec.key.namespace,
                    "uid": rec.key.uid.as_str(),
                },
                "spec": {
                    "containers": [{
                        "name": rec.key.name,
                        "resources": {
                            "requests": { "cpu": "250m", "memory": "512Mi" },
                            "limits": { "cpu": "1000m", "memory": "1024Mi" }
                        },
                        "resizePolicy": [
                            { "resourceName": "cpu", "restartPolicy": "NotRequired" },
                            { "resourceName": "memory", "restartPolicy": "RestartContainer" }
                        ]
                    }]
                }
            })
        });
        let before_json = SafetyGuard::redact_json_secrets(&before_raw);
        let before_yaml = json_to_simple_yaml(&before_json);

        let mut after_json = before_json.clone();
        let mut will_restart_containers = Vec::new();
        let mut no_restart_containers = Vec::new();
        let mut allocated_resources: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

        if let Some(containers) = after_json
            .pointer_mut("/spec/containers")
            .and_then(Value::as_array_mut)
        {
            for spec in container_resizes {
                let target_idx = containers
                    .iter()
                    .position(|c| {
                        c.get("name").and_then(Value::as_str) == Some(spec.container_name.as_str())
                    })
                    .or_else(|| (!containers.is_empty()).then_some(0));

                let mut cpu_restart_from_pod = false;
                let mut mem_restart_from_pod = false;

                if let Some(idx) = target_idx
                    && let Some(c_obj) = containers[idx].as_object_mut()
                {
                    if let Some(policies) = c_obj.get("resizePolicy").and_then(Value::as_array) {
                        for pol in policies {
                            let res_name = pol.get("resourceName").and_then(Value::as_str);
                            let restart = pol.get("restartPolicy").and_then(Value::as_str)
                                == Some("RestartContainer");
                            if res_name == Some("cpu") && restart {
                                cpu_restart_from_pod = true;
                            }
                            if res_name == Some("memory") && restart {
                                mem_restart_from_pod = true;
                            }
                        }
                    }

                    let resources = c_obj
                        .entry("resources".to_owned())
                        .or_insert_with(|| json!({}));
                    if let Some(res_obj) = resources.as_object_mut() {
                        let reqs = res_obj
                            .entry("requests".to_owned())
                            .or_insert_with(|| json!({}));
                        if let Some(req_obj) = reqs.as_object_mut() {
                            if let Some(ref cpu_req) = spec.cpu_request {
                                req_obj.insert("cpu".to_owned(), json!(cpu_req));
                            }
                            if let Some(ref mem_req) = spec.memory_request {
                                req_obj.insert("memory".to_owned(), json!(mem_req));
                            }
                        }
                        let lims = res_obj
                            .entry("limits".to_owned())
                            .or_insert_with(|| json!({}));
                        if let Some(lim_obj) = lims.as_object_mut() {
                            if let Some(ref cpu_lim) = spec.cpu_limit {
                                lim_obj.insert("cpu".to_owned(), json!(cpu_lim));
                            }
                            if let Some(ref mem_lim) = spec.memory_limit {
                                lim_obj.insert("memory".to_owned(), json!(mem_lim));
                            }
                        }
                    }

                    let mut alloc_map = BTreeMap::new();
                    if let Some(cpu_val) = spec.cpu_request.clone().or_else(|| {
                        containers[idx]
                            .pointer("/resources/requests/cpu")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    }) {
                        alloc_map.insert("cpu".to_owned(), cpu_val);
                    }
                    if let Some(mem_val) = spec.memory_request.clone().or_else(|| {
                        containers[idx]
                            .pointer("/resources/requests/memory")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    }) {
                        alloc_map.insert("memory".to_owned(), mem_val);
                    }
                    allocated_resources.insert(spec.container_name.clone(), alloc_map);
                }

                let cpu_changed = spec.cpu_request.is_some() || spec.cpu_limit.is_some();
                let mem_changed = spec.memory_request.is_some() || spec.memory_limit.is_some();
                let will_restart = (cpu_changed
                    && (cpu_restart_from_pod
                        || spec.cpu_restart_policy == ContainerResizePolicy::RestartContainer))
                    || (mem_changed
                        && (mem_restart_from_pod
                            || spec.memory_restart_policy
                                == ContainerResizePolicy::RestartContainer));
                if will_restart {
                    will_restart_containers.push(spec.container_name.clone());
                } else {
                    no_restart_containers.push(spec.container_name.clone());
                }
            }
        }

        let after_yaml = json_to_simple_yaml(&after_json);
        let preview = PodResizePreview {
            key: key.clone(),
            supported: true,
            unsupported_reason: None,
            before_yaml,
            after_yaml,
            will_restart_containers,
            no_restart_containers,
            server_status_resize: Some("Proposed".to_owned()),
        };
        Ok(MockPodResizeComputation {
            preview,
            after_json,
            allocated_resources,
        })
    }

    pub(crate) async fn mock_preview_resize_pod_in_place(
        &self,
        key: ObjectKey,
        container_resizes: Vec<PodContainerResizeSpec>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let computed = self.build_mock_pod_resize_preview(&key, &container_resizes)?;
        drop(
            events
                .send(CoreEvent::PodResizePreviewReady(Box::new(computed.preview)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_resize_pod_in_place(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        container_resizes: &[PodContainerResizeSpec],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if container_resizes.is_empty() {
            return Err(AppError::validation(
                "at least one container resize specification is required",
            ));
        }
        let MockPodResizeComputation {
            preview,
            mut after_json,
            allocated_resources,
        } = self.build_mock_pod_resize_preview(key, container_resizes)?;

        if let Some(root) = after_json.as_object_mut() {
            let status = root.entry("status".to_owned()).or_insert_with(|| json!({}));
            if let Some(st) = status.as_object_mut() {
                st.insert("resize".to_owned(), json!("InProgress"));
            }
        }

        let updated_rec = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world.next_resource_version += 1;
            let rv = world.next_resource_version.to_string();
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let list = cluster
                .resources
                .get_mut(&key.kind.canonical_key())
                .ok_or_else(|| {
                    AppError::not_found(format!("kind `{}` not found", key.kind.kind))
                })?;
            let rec = list
                .iter_mut()
                .find(|r| {
                    r.key.uid == key.uid
                        || (r.key.name == key.name && r.key.namespace == key.namespace)
                })
                .ok_or_else(|| {
                    AppError::not_found(format!("pod `{}` not found", key.display_qualified()))
                })?;
            rec.resource_version = rv;
            rec.summary_json = Some(Arc::new(after_json));
            if let Some(first) = container_resizes.first() {
                if let Some(ref c_req) = first.cpu_request
                    && let Ok(parsed) = CpuMillicores::parse_k8s(c_req)
                {
                    rec.cpu_request_m = Some(parsed.as_millicores());
                }
                if let Some(ref c_lim) = first.cpu_limit
                    && let Ok(parsed) = CpuMillicores::parse_k8s(c_lim)
                {
                    rec.cpu_limit_m = Some(parsed.as_millicores());
                }
                if let Some(ref m_req) = first.memory_request
                    && let Ok(parsed) = MemoryBytes::parse_k8s(m_req)
                {
                    rec.mem_request_bytes = Some(parsed.as_bytes());
                }
                if let Some(ref m_lim) = first.memory_limit
                    && let Ok(parsed) = MemoryBytes::parse_k8s(m_lim)
                {
                    rec.mem_limit_bytes = Some(parsed.as_bytes());
                }
            }
            rec.clone()
        };

        let summary = format!(
            "Applied in-place Pod resize to {} (restart={}, no_restart={})",
            key.display_qualified(),
            preview.will_restart_containers.len(),
            preview.no_restart_containers.len()
        );
        drop(SafetyGuard::record_mutation_audit_with_diff(
            self.store(),
            cmd,
            &summary,
            Some(&preview.before_yaml),
            Some(&preview.after_yaml),
            current_epoch_ms(),
        ));

        drop(
            events
                .send(CoreEvent::ResourceBatch {
                    cluster_id: key.cluster_id.clone(),
                    kind: key.kind.clone(),
                    is_reset: false,
                    upserts: vec![updated_rec],
                    deletes: Vec::new(),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::PodResizeApplied(Box::new(PodResizeStatus {
                    key: key.clone(),
                    status_resize: Some("InProgress".to_owned()),
                    allocated_resources,
                    conditions: vec!["PodResizeInProgress: True".to_owned()],
                })))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_update_pvc_volume_attributes_class(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        class_name: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed = class_name.trim();
        if !is_valid_dns_subdomain(trimmed) {
            return Err(AppError::validation(format!(
                "invalid VolumeAttributesClass name `{class_name}` (must be a non-empty RFC 1123 DNS subdomain)"
            )));
        }

        let updated = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world.next_resource_version += 1;
            let rv = world.next_resource_version.to_string();
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let list = cluster
                .resources
                .get_mut(&key.kind.canonical_key())
                .ok_or_else(|| {
                    AppError::not_found(format!("kind `{}` not found", key.kind.kind))
                })?;
            let rec = list
                .iter_mut()
                .find(|r| {
                    r.key.uid == key.uid
                        || (r.key.name == key.name && r.key.namespace == key.namespace)
                })
                .ok_or_else(|| {
                    AppError::not_found(format!("PVC `{}` not found", key.display_qualified()))
                })?;
            rec.resource_version = rv;
            rec.extra_columns
                .insert("VAC".to_owned(), trimmed.to_owned());
            if let Some(spec) = rec
                .summary_json
                .as_mut()
                .and_then(|j| Arc::make_mut(j).get_mut("spec"))
                .and_then(Value::as_object_mut)
            {
                spec.insert("volumeAttributesClassName".to_owned(), json!(trimmed));
            }
            rec.clone()
        };

        let summary = format!(
            "Updated PVC {} volumeAttributesClassName to `{trimmed}`",
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::ResourceBatch {
                    cluster_id: key.cluster_id.clone(),
                    kind: key.kind.clone(),
                    is_reset: false,
                    upserts: vec![updated],
                    deletes: Vec::new(),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "update_pvc_volume_attributes_class".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_compute_pod_startup_waterfall(
        &self,
        key: ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&key.cluster_id)?;
        let pod_opt = self.find_resource(&key);
        let base_ms = pod_opt
            .as_ref()
            .map(|p| p.created_at_epoch_ms)
            .unwrap_or_else(|| self.mock_now_ms().saturating_sub(120_000));
        let is_ready = pod_opt
            .as_ref()
            .is_none_or(|p| p.health == HealthLevel::Healthy);
        let image = pod_opt
            .as_ref()
            .and_then(|p| {
                p.summary_json
                    .as_ref()
                    .and_then(|j| j.pointer("/spec/containers/0/image"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("ghcr.io/clustivo/checkout-api:v4.19.0");

        let d_sched = 180_u64;
        let d_vol = 420_u64;
        let d_pull = 4_850_u64;
        let d_init = 610_u64;
        let d_start = 340_u64;
        let d_probe = 1_120_u64;
        let mut cursor = base_ms;

        let mut phases = Vec::with_capacity(7);
        for (name, dur, detail, bottleneck) in [
            (
                "Scheduling",
                d_sched,
                "Bound to worker node via kube-scheduler".to_owned(),
                false,
            ),
            (
                "VolumeAttach",
                d_vol,
                "Attached CSI volume and mounted ConfigMaps/Secrets".to_owned(),
                false,
            ),
            (
                "ImagePull",
                d_pull,
                format!("Pulled image `{image}` (largest startup bottleneck)"),
                true,
            ),
            (
                "InitContainers",
                d_init,
                "Completed init container preflight checks".to_owned(),
                false,
            ),
            (
                "ContainerStart",
                d_start,
                "Started container runtime process via containerd".to_owned(),
                false,
            ),
            (
                "ReadinessProbe",
                d_probe,
                "HTTP GET /healthz returned 200 OK".to_owned(),
                false,
            ),
            (
                "Ready",
                0_u64,
                if is_ready {
                    "Pod condition Ready=True".to_owned()
                } else {
                    "Pod degraded after startup (check Triage card)".to_owned()
                },
                false,
            ),
        ] {
            phases.push(PodStartupPhase {
                phase_name: name.to_owned(),
                start_epoch_ms: cursor,
                duration_ms: dur,
                detail,
                bottleneck,
            });
            cursor = cursor.saturating_add(i64::try_from(dur).unwrap_or(0));
        }

        let total_duration_ms = d_sched + d_vol + d_pull + d_init + d_start + d_probe;
        drop(
            events
                .send(CoreEvent::PodStartupWaterfallReady(Box::new(
                    PodStartupWaterfall {
                        key,
                        total_duration_ms,
                        is_ready,
                        phases,
                    },
                )))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_build_incidents(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let now_ms = self.mock_now_ms();
        let topology = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            Self::build_topology_graph(
                cluster,
                namespace.as_deref(),
                TopologyLayoutKind::Architecture,
                &[],
                None,
                1,
            )
        };

        let mut alert_labels = BTreeMap::new();
        alert_labels.insert("severity".to_owned(), "critical".to_owned());
        alert_labels.insert("namespace".to_owned(), "payments".to_owned());
        let alerts = vec![PrometheusAlert {
            name: "KubePodCrashLooping".to_owned(),
            severity: "critical".to_owned(),
            state: PrometheusAlertState::Firing,
            namespace: Some("payments".to_owned()),
            pod: Some("checkout-api-7f9b8c-c3".to_owned()),
            summary: "Pod checkout-api-7f9b8c-c3 restarted 14 times".to_owned(),
            active_at: Some("2026-12-19T18:00:00Z".to_owned()),
            labels: alert_labels,
        }];

        let mut incidents = build_correlated_incidents(&snap, &topology, &alerts, &[], now_ms);
        if let Some(ns) = namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            incidents.retain(|inc| {
                inc.root_candidate
                    .as_ref()
                    .and_then(|k| k.namespace.as_deref())
                    == Some(ns)
                    || inc
                        .affected_resources
                        .iter()
                        .any(|k| k.namespace.as_deref() == Some(ns))
            });
        }

        if incidents.is_empty() {
            let ns = namespace.unwrap_or_else(|| "default".to_owned());
            let root = ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: ResourceKindRef::deployment(),
                namespace: Some(ns.clone()),
                name: "demo-api".to_owned(),
                uid: ResourceUid::from("mock-inc-root"),
            };
            incidents.push(CorrelatedIncident {
                id: format!("inc-mock-{}-{ns}", cluster_id.0),
                severity: HealthLevel::Warning,
                root_candidate: Some(root.clone()),
                title: format!("Elevated restart velocity in `{ns}`"),
                first_seen_epoch_ms: now_ms.saturating_sub(300_000),
                last_seen_epoch_ms: now_ms,
                affected_resources: vec![root],
                alert_names: vec!["KubePodRestartRateHigh".to_owned()],
                warning_event_count: 2,
                summary: "Deterministic fallback incident correlated across events and alerts."
                    .to_owned(),
            });
        }

        drop(events.send(CoreEvent::IncidentsReady(incidents)).await);
        Ok(())
    }

    pub(crate) async fn mock_compute_pvc_disk_usage(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let now_ms = self.mock_now_ms();
        let gib = 1024_u64 * 1024 * 1024;
        let kubelet_stats = vec![
            KubeletNodeStats {
                cluster_id: cluster_id.clone(),
                node_name: "ip-10-0-12-41.ec2.internal".to_owned(),
                fs_used_bytes: 34 * gib,
                fs_capacity_bytes: 100 * gib,
                fs_available_bytes: 66 * gib,
                volumes: vec![
                    KubeletVolumeStat {
                        pvc_name: "pg-data-0".to_owned(),
                        namespace: "payments".to_owned(),
                        pod_name: "postgres-primary-0".to_owned(),
                        used_bytes: 138 * gib,
                        capacity_bytes: 200 * gib,
                        available_bytes: 62 * gib,
                        inodes_used: Some(142_000),
                        inodes_total: Some(1_048_576),
                    },
                    KubeletVolumeStat {
                        pvc_name: "stale-cache-pvc".to_owned(),
                        namespace: "payments".to_owned(),
                        pod_name: "redis-cache-0".to_owned(),
                        used_bytes: 6 * gib,
                        capacity_bytes: 20 * gib,
                        available_bytes: 14 * gib,
                        inodes_used: Some(4_200),
                        inodes_total: Some(262_144),
                    },
                    KubeletVolumeStat {
                        pvc_name: "dev-scratch-pvc".to_owned(),
                        namespace: "sandbox".to_owned(),
                        pod_name: "echo-svc-dev-1".to_owned(),
                        used_bytes: 2 * gib,
                        capacity_bytes: 10 * gib,
                        available_bytes: 8 * gib,
                        inodes_used: Some(1_100),
                        inodes_total: Some(131_072),
                    },
                ],
                collected_at_epoch_ms: now_ms,
                ..KubeletNodeStats::default()
            },
            KubeletNodeStats {
                cluster_id: cluster_id.clone(),
                node_name: "ip-10-0-18-92.ec2.internal".to_owned(),
                fs_used_bytes: 42 * gib,
                fs_capacity_bytes: 100 * gib,
                fs_available_bytes: 58 * gib,
                volumes: vec![KubeletVolumeStat {
                    pvc_name: "prom-tsdb-0".to_owned(),
                    namespace: "monitoring".to_owned(),
                    pod_name: "prometheus-stack-0".to_owned(),
                    used_bytes: 415 * gib,
                    capacity_bytes: 500 * gib,
                    available_bytes: 85 * gib,
                    inodes_used: Some(520_000),
                    inodes_total: Some(2_097_152),
                }],
                collected_at_epoch_ms: now_ms,
                ..KubeletNodeStats::default()
            },
        ];

        let mut rows = compute_pvc_disk_usage(&snap, &kubelet_stats, &[]);
        if let Some(ns) = namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            rows.retain(|r| r.pvc_key.namespace.as_deref() == Some(ns));
        }
        drop(events.send(CoreEvent::PvcDiskUsageReady(rows)).await);
        Ok(())
    }

    pub(crate) async fn mock_save_cluster_workspace(
        &self,
        mut ws: ClusterWorkspaceDef,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        ws.id = ws.id.trim().to_owned();
        ws.name = ws.name.trim().to_owned();
        if ws.name.is_empty() {
            return Err(AppError::validation(
                "cluster workspace name must not be empty",
            ));
        }
        if ws.id.is_empty() {
            ws.id = slugify_id(&ws.name);
        }
        let workspaces = {
            let mut cfg = self
                .config
                .write()
                .map_err(|_| AppError::internal("mock config lock poisoned"))?;
            if let Some(existing) = cfg.cluster_workspaces.iter_mut().find(|w| w.id == ws.id) {
                *existing = ws;
            } else {
                cfg.cluster_workspaces.push(ws);
            }
            cfg.cluster_workspaces.clone()
        };
        drop(
            events
                .send(CoreEvent::ClusterWorkspacesUpdated(workspaces))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_delete_cluster_workspace(
        &self,
        workspace_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let workspaces = {
            let mut cfg = self
                .config
                .write()
                .map_err(|_| AppError::internal("mock config lock poisoned"))?;
            cfg.cluster_workspaces.retain(|w| w.id != workspace_id);
            cfg.cluster_workspaces.clone()
        };
        drop(
            events
                .send(CoreEvent::ClusterWorkspacesUpdated(workspaces))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_global_search_across_clusters(
        &self,
        query: GlobalSearchQuery,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snaps = self.mock_all_snapshots();
        let snap_refs: Vec<&ClusterSnapshot> = snaps.values().collect();
        let hits = global_search_snapshots(&snap_refs, &query);
        drop(events.send(CoreEvent::GlobalSearchResults(hits)).await);
        Ok(())
    }

    pub(crate) async fn mock_unlock_cluster_temporarily(
        &self,
        cluster_id: ClusterId,
        confirmation_name: String,
        duration: BreakGlassDuration,
        reason: Option<String>,
        now_ms: i64,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let cluster_name = cfg
            .cluster_overrides
            .get(&cluster_id)
            .and_then(|ov| ov.display_name.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                self.world.read().ok().and_then(|w| {
                    w.clusters
                        .get(&cluster_id)
                        .map(|c| c.catalog.display_name.clone())
                })
            })
            .unwrap_or_else(|| cluster_id.as_str().to_owned());

        let state = self.break_glass.unlock(
            &cluster_id,
            &cluster_name,
            &confirmation_name,
            duration,
            reason,
            &cfg,
            now_ms,
        )?;

        let detail = format!(
            "Break-Glass unlocked `{}` for {} (expires_at={}{})",
            state.cluster_name,
            state.duration.label(),
            state.expires_at_epoch_ms,
            state
                .reason
                .as_deref()
                .map_or(String::new(), |r| format!(", reason={r}"))
        );
        drop(SafetyGuard::record_break_glass_audit(
            self.store(),
            &cluster_id,
            "break_glass_unlock",
            &detail,
            now_ms,
        ));

        drop(
            events
                .send(CoreEvent::BreakGlassStateUpdated(
                    self.break_glass.active_states(now_ms),
                ))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_relock_cluster(
        &self,
        cluster_id: ClusterId,
        now_ms: i64,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let revoked = self.break_glass.revoke(&cluster_id);
        let detail = match revoked {
            Some(prev) => format!(
                "Break-Glass unlock manually revoked for `{}` (duration={})",
                prev.cluster_name,
                prev.duration.label()
            ),
            None => format!("Explicit Break-Glass relock confirmed for `{cluster_id}`"),
        };
        drop(SafetyGuard::record_break_glass_audit(
            self.store(),
            &cluster_id,
            "break_glass_revoke",
            &detail,
            now_ms,
        ));
        drop(
            events
                .send(CoreEvent::BreakGlassStateUpdated(
                    self.break_glass.active_states(now_ms),
                ))
                .await,
        );
        Ok(())
    }

    // ========================================================================
    // F-23 Pillar 3.21 Deterministic Mock Handlers (F-23.1 through F-23.10)
    // ========================================================================

    pub(crate) async fn mock_configure_team_sync(
        &self,
        mut config: TeamSyncConfig,
        passphrase: Option<RedactedSecret>,
        backend_secret: Option<RedactedSecret>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if config.enabled && config.space_id.trim().is_empty() {
            return Err(AppError::validation(
                "team sync space_id must not be empty when enabled",
            ));
        }
        store_team_sync_secrets(
            &mut config,
            passphrase.as_ref(),
            backend_secret.as_ref(),
            self.keychain.as_ref(),
        )?;

        let space_id = if config.space_id.trim().is_empty() {
            "platform-sre".to_owned()
        } else {
            config.space_id.trim().to_owned()
        };
        let space_name = if config.space_name.trim().is_empty() {
            space_id.clone()
        } else {
            config.space_name.trim().to_owned()
        };
        let now_ms = self.mock_now_ms();
        let bundle_sha256 = sha256_hex(format!("mock-team-sync:{space_id}:{now_ms}").as_bytes());

        let updated_cfg = if let Ok(mut cfg) = self.config.write() {
            cfg.team_sync = config.clone();
            Some(cfg.clone())
        } else {
            None
        };
        if let Some(cfg) = updated_cfg {
            drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        }

        let revision = if let Ok(mut spaces) = self.team_sync_spaces.write() {
            if let Some(existing) = spaces.iter_mut().find(|s| s.space_id == space_id) {
                existing.space_name = space_name;
                existing.updated_at_epoch_ms = now_ms;
                existing.local_revision
            } else {
                spaces.push(TeamSyncSpaceSummary {
                    space_id: space_id.clone(),
                    space_name,
                    local_revision: 1,
                    remote_revision: 1,
                    remote_sha256: bundle_sha256.clone(),
                    updated_at_epoch_ms: now_ms,
                    has_conflict: false,
                    diff_summary: vec!["Configured encrypted mock space".to_owned()],
                });
                1
            }
        } else {
            1
        };

        drop(
            events
                .send(CoreEvent::TeamSyncStatusUpdated(TeamSyncStatusReport {
                    space_id,
                    revision,
                    bundle_sha256,
                    action: "configured".to_owned(),
                    conflict_detected: false,
                    changed_sections: vec!["team_sync.config".to_owned()],
                    message: Some(
                        "Encrypted team sync configuration saved (passphrase stored in keychain)"
                            .to_owned(),
                    ),
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_list_team_sync_spaces(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let spaces = self
            .team_sync_spaces
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        drop(events.send(CoreEvent::TeamSyncSpacesListed(spaces)).await);
        Ok(())
    }

    pub(crate) async fn mock_preview_team_sync_diff(
        &self,
        space_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed = space_id.trim();
        validate_sync_space_id(trimmed)?;
        let report = {
            let spaces = self
                .team_sync_spaces
                .read()
                .map_err(|_| AppError::internal("mock team sync lock poisoned"))?;
            if let Some(s) = spaces.iter().find(|s| s.space_id == trimmed) {
                TeamSyncStatusReport {
                    space_id: s.space_id.clone(),
                    revision: s.remote_revision,
                    bundle_sha256: s.remote_sha256.clone(),
                    action: "preview".to_owned(),
                    conflict_detected: s.has_conflict,
                    changed_sections: s.diff_summary.clone(),
                    message: Some(format!(
                        "Encrypted preview for `{}` (local rev {} vs remote rev {})",
                        s.space_name, s.local_revision, s.remote_revision
                    )),
                }
            } else {
                TeamSyncStatusReport {
                    space_id: trimmed.to_owned(),
                    revision: 1,
                    bundle_sha256: sha256_hex(format!("mock-preview:{trimmed}").as_bytes()),
                    action: "preview".to_owned(),
                    conflict_detected: false,
                    changed_sections: vec!["aliases".to_owned(), "cluster_workspaces".to_owned()],
                    message: Some(format!("No remote drift detected for `{trimmed}`")),
                }
            }
        };
        drop(events.send(CoreEvent::TeamSyncStatusUpdated(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_pull_team_sync_space(
        &self,
        space_id: String,
        allow_import_plugins: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed = space_id.trim();
        validate_sync_space_id(trimmed)?;
        let now_ms = self.mock_now_ms();
        let (revision, bundle_sha256) = {
            let mut spaces = self
                .team_sync_spaces
                .write()
                .map_err(|_| AppError::internal("mock team sync lock poisoned"))?;
            if let Some(s) = spaces.iter_mut().find(|s| s.space_id == trimmed) {
                s.local_revision = s.remote_revision;
                s.has_conflict = false;
                s.updated_at_epoch_ms = now_ms;
                s.diff_summary = vec![format!("Pulled encrypted rev {}", s.remote_revision)];
                (s.remote_revision, s.remote_sha256.clone())
            } else {
                let sha = sha256_hex(format!("mock-pull:{trimmed}:1").as_bytes());
                spaces.push(TeamSyncSpaceSummary {
                    space_id: trimmed.to_owned(),
                    space_name: trimmed.to_owned(),
                    local_revision: 1,
                    remote_revision: 1,
                    remote_sha256: sha.clone(),
                    updated_at_epoch_ms: now_ms,
                    has_conflict: false,
                    diff_summary: vec!["Pulled encrypted rev 1".to_owned()],
                });
                (1, sha)
            }
        };
        let updated_cfg = if let Ok(mut cfg) = self.config.write() {
            cfg.team_sync.last_synced_revision = revision;
            cfg.team_sync.last_synced_sha256 = Some(bundle_sha256.clone());
            Some(cfg.clone())
        } else {
            None
        };
        if let Some(cfg) = updated_cfg {
            drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        }
        let mut changed = vec!["aliases".to_owned(), "promql_snippets".to_owned()];
        if allow_import_plugins {
            changed.push("plugins".to_owned());
        }
        drop(
            events
                .send(CoreEvent::TeamSyncStatusUpdated(TeamSyncStatusReport {
                    space_id: trimmed.to_owned(),
                    revision,
                    bundle_sha256,
                    action: "pulled".to_owned(),
                    conflict_detected: false,
                    changed_sections: changed,
                    message: Some(if allow_import_plugins {
                        format!("Pulled encrypted space `{trimmed}` rev {revision} (plugins imported)")
                    } else {
                        format!(
                            "Pulled encrypted space `{trimmed}` rev {revision} (plugins skipped unless explicitly opted in)"
                        )
                    }),
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_push_team_sync_space(
        &self,
        space_id: String,
        force: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed = space_id.trim();
        validate_sync_space_id(trimmed)?;
        let now_ms = self.mock_now_ms();
        let report = {
            let mut spaces = self
                .team_sync_spaces
                .write()
                .map_err(|_| AppError::internal("mock team sync lock poisoned"))?;
            if let Some(s) = spaces.iter_mut().find(|s| s.space_id == trimmed) {
                if s.has_conflict && !force {
                    TeamSyncStatusReport {
                        space_id: s.space_id.clone(),
                        revision: s.remote_revision,
                        bundle_sha256: s.remote_sha256.clone(),
                        action: "conflict".to_owned(),
                        conflict_detected: true,
                        changed_sections: s.diff_summary.clone(),
                        message: Some(format!(
                            "Conflict detected on `{trimmed}` (local rev {} < remote rev {}); resolve or pass force=true",
                            s.local_revision, s.remote_revision
                        )),
                    }
                } else {
                    let next_rev = s.remote_revision.max(s.local_revision).saturating_add(1);
                    let next_sha = sha256_hex(format!("mock-push:{trimmed}:{next_rev}").as_bytes());
                    s.local_revision = next_rev;
                    s.remote_revision = next_rev;
                    s.remote_sha256 = next_sha.clone();
                    s.has_conflict = false;
                    s.updated_at_epoch_ms = now_ms;
                    s.diff_summary = vec![format!("Pushed encrypted rev {next_rev}")];
                    TeamSyncStatusReport {
                        space_id: s.space_id.clone(),
                        revision: next_rev,
                        bundle_sha256: next_sha,
                        action: "pushed".to_owned(),
                        conflict_detected: false,
                        changed_sections: vec![
                            "aliases".to_owned(),
                            "cluster_workspaces".to_owned(),
                        ],
                        message: Some(format!(
                            "Sealed & pushed encrypted space `{trimmed}` rev {next_rev}"
                        )),
                    }
                }
            } else {
                let sha = sha256_hex(format!("mock-push:{trimmed}:1").as_bytes());
                spaces.push(TeamSyncSpaceSummary {
                    space_id: trimmed.to_owned(),
                    space_name: trimmed.to_owned(),
                    local_revision: 1,
                    remote_revision: 1,
                    remote_sha256: sha.clone(),
                    updated_at_epoch_ms: now_ms,
                    has_conflict: false,
                    diff_summary: vec!["Pushed encrypted rev 1".to_owned()],
                });
                TeamSyncStatusReport {
                    space_id: trimmed.to_owned(),
                    revision: 1,
                    bundle_sha256: sha,
                    action: "pushed".to_owned(),
                    conflict_detected: false,
                    changed_sections: vec!["aliases".to_owned()],
                    message: Some(format!(
                        "Sealed & pushed new encrypted space `{trimmed}` rev 1"
                    )),
                }
            }
        };
        let updated_cfg = if !report.conflict_detected
            && let Ok(mut cfg) = self.config.write()
        {
            cfg.team_sync.last_synced_revision = report.revision;
            cfg.team_sync.last_synced_sha256 = Some(report.bundle_sha256.clone());
            Some(cfg.clone())
        } else {
            None
        };
        if let Some(cfg) = updated_cfg {
            drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        }
        drop(events.send(CoreEvent::TeamSyncStatusUpdated(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_resolve_team_sync_conflict(
        &self,
        space_id: String,
        resolution: SyncConflictResolution,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed = space_id.trim();
        validate_sync_space_id(trimmed)?;
        let now_ms = self.mock_now_ms();
        let (action, revision, bundle_sha256) = {
            let mut spaces = self
                .team_sync_spaces
                .write()
                .map_err(|_| AppError::internal("mock team sync lock poisoned"))?;
            if let Some(s) = spaces.iter_mut().find(|s| s.space_id == trimmed) {
                s.has_conflict = false;
                s.updated_at_epoch_ms = now_ms;
                match resolution {
                    SyncConflictResolution::AcceptRemote => {
                        s.local_revision = s.remote_revision;
                        s.diff_summary = vec!["Accepted remote encrypted bundle".to_owned()];
                        (
                            "pulled".to_owned(),
                            s.remote_revision,
                            s.remote_sha256.clone(),
                        )
                    }
                    SyncConflictResolution::KeepLocalForcePush => {
                        let next_rev = s.remote_revision.saturating_add(1);
                        let sha = sha256_hex(format!("mock-force:{trimmed}:{next_rev}").as_bytes());
                        s.local_revision = next_rev;
                        s.remote_revision = next_rev;
                        s.remote_sha256 = sha.clone();
                        s.diff_summary = vec!["Force-pushed local encrypted bundle".to_owned()];
                        ("pushed".to_owned(), next_rev, sha)
                    }
                    SyncConflictResolution::MergeNonConflicting => {
                        let next_rev = s.remote_revision.saturating_add(1);
                        let sha = sha256_hex(format!("mock-merge:{trimmed}:{next_rev}").as_bytes());
                        s.local_revision = next_rev;
                        s.remote_revision = next_rev;
                        s.remote_sha256 = sha.clone();
                        s.diff_summary = vec!["Merged non-conflicting sections".to_owned()];
                        ("pushed".to_owned(), next_rev, sha)
                    }
                }
            } else {
                let sha = sha256_hex(format!("mock-resolve:{trimmed}:1").as_bytes());
                ("pulled".to_owned(), 1, sha)
            }
        };
        let updated_cfg = if let Ok(mut cfg) = self.config.write() {
            cfg.team_sync.last_synced_revision = revision;
            cfg.team_sync.last_synced_sha256 = Some(bundle_sha256.clone());
            Some(cfg.clone())
        } else {
            None
        };
        if let Some(cfg) = updated_cfg {
            drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        }
        drop(
            events
                .send(CoreEvent::TeamSyncStatusUpdated(TeamSyncStatusReport {
                    space_id: trimmed.to_owned(),
                    revision,
                    bundle_sha256,
                    action,
                    conflict_detected: false,
                    changed_sections: vec!["conflict_resolved".to_owned()],
                    message: Some(format!(
                        "Resolved team sync conflict on `{trimmed}` using {resolution:?}"
                    )),
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_start_web_server(
        &self,
        cfg: WebServerConfig,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (addr, _) = validate_web_server_config(&cfg)?;
        let tls_enabled = cfg
            .tls_cert_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && cfg
                .tls_key_path
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        let scheme = if tls_enabled { "https" } else { "http" };
        let listen_url = format!("{scheme}://{addr}");
        let next_state = {
            let mut guard = self
                .web_server_state
                .write()
                .map_err(|_| AppError::internal("mock web server lock poisoned"))?;
            guard.running = true;
            guard.bind_address = addr.to_string();
            guard.tls_enabled = tls_enabled;
            guard.allow_remote = cfg.allow_remote;
            guard.read_only = cfg.read_only;
            guard.auth_mode = cfg.auth_mode;
            guard.active_connections = 0;
            guard.request_count = guard.request_count.saturating_add(1);
            guard.listen_url = Some(listen_url);
            guard.last_error = None;
            guard.clone()
        };
        if let Ok(mut app_cfg) = self.config.write() {
            let mut persisted = cfg;
            persisted.auth_token = None;
            app_cfg.web_server = persisted;
        }
        drop(
            events
                .send(CoreEvent::WebServerStatusUpdated(next_state))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_stop_web_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let next_state = {
            let mut guard = self
                .web_server_state
                .write()
                .map_err(|_| AppError::internal("mock web server lock poisoned"))?;
            guard.running = false;
            guard.active_connections = 0;
            guard.listen_url = None;
            guard.last_error = None;
            guard.clone()
        };
        drop(
            events
                .send(CoreEvent::WebServerStatusUpdated(next_state))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_get_web_server_status(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let state = self
            .web_server_state
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        drop(events.send(CoreEvent::WebServerStatusUpdated(state)).await);
        Ok(())
    }

    pub(crate) async fn mock_fetch_hubble_l7_flows(
        &self,
        filter: HubbleStreamFilter,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&filter.cluster_id)?;
        let mut flows = seed_mock_hubble_flows(self.mock_now_ms());
        if let Some(ns) = filter
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            flows.retain(|f| f.source_namespace == ns || f.dest_namespace == ns);
        }
        if let Some(pod) = filter
            .pod
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            flows.retain(|f| f.source_pod.contains(pod) || f.dest_pod.contains(pod));
        }
        if let Some(verdict) = filter.verdict {
            flows.retain(|f| f.verdict == verdict);
        }
        if let Some(proto) = filter.protocol {
            flows.retain(|f| f.protocol == proto);
        }
        let service_summaries = aggregate_hubble_l7_summaries(&flows);
        let topology_edges = hubble_flows_to_traffic_edges(&flows);
        drop(
            events
                .send(CoreEvent::HubbleFlowBatchReady(HubbleFlowBatch {
                    cluster_id: filter.cluster_id,
                    flows,
                    service_summaries,
                    topology_edges,
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_stop_hubble_flow_stream(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        drop(
            events
                .send(CoreEvent::WarningToast(format!(
                    "Stopped mock Hubble L7 flow stream for `{cluster_id}`"
                )))
                .await,
        );
        Ok(())
    }

    fn build_mock_optimization_plan_inner(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<clustivo_types::OptimizationPlan, AppError> {
        let snap = self.mock_cluster_snapshot(cluster_id)?;
        let now_ms = self.mock_now_ms();
        let pricing = self.config().pricing;
        let mut rightsizing = compute_rightsizing_recommendations(&[&snap], &pricing);
        if let Some(ns) = namespace.map(str::trim).filter(|s| !s.is_empty()) {
            rightsizing.retain(|r| r.namespace == ns);
        }
        let orphans =
            scan_orphaned_resources_with_verified_crds(&snap, namespace, &[], None, now_ms);
        let sanitizer = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world
                .clusters
                .get(cluster_id)
                .map(|c| c.sanitizer.clone())
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?
        };
        let policy_reports = seed_mock_policy_reports(cluster_id, namespace, now_ms);
        let attack_paths = self.compute_mock_attack_paths(cluster_id, namespace)?;

        let mut plan = orchestrate_optimization_plan(
            &snap,
            &rightsizing,
            &orphans,
            &sanitizer,
            Some(&policy_reports),
            Some(&attack_paths),
            now_ms,
        );
        if plan.proposals.is_empty() {
            let fallback = seed_mock_optimization_proposals(cluster_id, namespace);
            let savings: f64 = fallback
                .iter()
                .filter_map(|p| p.estimated_monthly_savings_usd)
                .sum();
            plan.proposals = fallback;
            plan.total_estimated_monthly_savings_usd = (savings * 100.0).round() / 100.0;
            plan.pr_title = format!("chore(k8s): optimize {} workload manifests", cluster_id.0);
            plan.pr_body_markdown = format!(
                "## Clustivo Optimization Plan ({})\n\n- {} diff-gated manifest proposal(s)\n- Estimated monthly savings: ${:.2}\n",
                cluster_id.0,
                plan.proposals.len(),
                plan.total_estimated_monthly_savings_usd
            );
        }
        if let Ok(mut guard) = self.last_opt_plans.write() {
            guard.insert(cluster_id.clone(), plan.clone());
        }
        Ok(plan)
    }

    pub(crate) async fn mock_build_optimization_plan(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let plan = self.build_mock_optimization_plan_inner(&cluster_id, namespace.as_deref())?;
        drop(events.send(CoreEvent::OptimizationPlanReady(plan)).await);
        Ok(())
    }

    pub(crate) async fn mock_create_gitops_pr(
        &self,
        req: GitOpsPrRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        // Strictly validate target branch so protected branches (main/master/production/prod) fail closed!
        let branch = validate_gitops_branch_name(&req.branch_name)?;
        if req.repo_path.trim().is_empty() {
            return Err(AppError::validation(
                "GitOps repository path must not be empty",
            ));
        }

        let plan = match self
            .last_opt_plans
            .read()
            .ok()
            .and_then(|g| g.get(&req.cluster_id).cloned())
        {
            Some(existing) => existing,
            None => self.build_mock_optimization_plan_inner(&req.cluster_id, None)?,
        };

        let selected: Vec<_> = if req.proposal_ids.is_empty() {
            plan.proposals.iter().collect()
        } else {
            plan.proposals
                .iter()
                .filter(|p| req.proposal_ids.iter().any(|id| id == &p.id))
                .collect()
        };
        if selected.is_empty() {
            return Err(AppError::validation(
                "no matching optimization proposals selected for GitOps PR",
            ));
        }

        let touched_files: Vec<String> = selected
            .iter()
            .map(|p| p.suggested_file_path.clone())
            .collect();
        let base_branch = if req.base_branch.trim().is_empty() {
            "main".to_owned()
        } else {
            req.base_branch.trim().to_owned()
        };
        let commit_msg = if req.commit_message.trim().is_empty() {
            plan.pr_title.clone()
        } else {
            req.commit_message.trim().to_owned()
        };
        let pr_title = if req.pr_title.trim().is_empty() {
            plan.pr_title.clone()
        } else {
            req.pr_title.trim().to_owned()
        };

        let mut command_preview = vec![
            format!("git checkout -B {branch}"),
            format!("git add -- {}", touched_files.join(" ")),
            format!(
                "git commit -m \"{commit_msg}\" -- {}",
                touched_files.join(" ")
            ),
        ];
        match req.forge_cli {
            GitForgeCliKind::GitLocalOnly => {}
            GitForgeCliKind::GitHubGh => {
                command_preview.push(format!(
                    "gh pr create {}--base {base_branch} --head {branch} --title \"{pr_title}\"",
                    if req.draft { "--draft " } else { "" }
                ));
            }
            GitForgeCliKind::GitLabGlab => {
                command_preview.push(format!(
                    "glab mr create {}--target-branch {base_branch} --source-branch {branch} --title \"{pr_title}\"",
                    if req.draft { "--draft " } else { "" }
                ));
            }
        }

        let pr_url = if req.dry_run {
            None
        } else {
            let safe_summary = SafetyGuard::redact_text_secrets(&format!(
                "Created mock GitOps PR on branch `{branch}` ({} file(s), forge={:?})",
                touched_files.len(),
                req.forge_cli
            ));
            drop(self.store().record_audit(
                &req.cluster_id,
                "gitops_pr_create",
                &format!("GitOpsPr/{branch}"),
                &safe_summary,
                current_epoch_ms(),
            ));
            match req.forge_cli {
                GitForgeCliKind::GitLocalOnly => None,
                GitForgeCliKind::GitHubGh => {
                    Some("https://github.com/clustivo/gitops-demo/pull/42".to_owned())
                }
                GitForgeCliKind::GitLabGlab => {
                    Some("https://gitlab.com/clustivo/gitops-demo/-/merge_requests/42".to_owned())
                }
            }
        };

        let summary = if req.dry_run {
            format!(
                "Dry-run preview: {} file(s) staged for branch `{branch}` (no files modified)",
                touched_files.len()
            )
        } else {
            format!(
                "Committed {} optimization manifest(s) on branch `{branch}` (mock)",
                touched_files.len()
            )
        };

        drop(
            events
                .send(CoreEvent::GitOpsPrCompleted(GitOpsPrResult {
                    dry_run: req.dry_run,
                    branch_name: branch,
                    touched_files,
                    command_preview,
                    pr_url,
                    summary,
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_cluster_api(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let report = seed_mock_capi_report(&cluster_id, namespace.as_deref(), self.mock_now_ms());
        drop(events.send(CoreEvent::ClusterApiReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_probe_traffic_intercept_tools(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let tools = vec![
            TrafficInterceptToolStatus {
                tool: TrafficInterceptTool::MirrorD,
                available: true,
                binary_path: Some("/usr/local/bin/mirrord".to_owned()),
                version: Some("3.128.0".to_owned()),
            },
            TrafficInterceptToolStatus {
                tool: TrafficInterceptTool::Telepresence,
                available: true,
                binary_path: Some("/usr/local/bin/telepresence".to_owned()),
                version: Some("2.21.1".to_owned()),
            },
            TrafficInterceptToolStatus {
                tool: TrafficInterceptTool::KubectlSniff,
                available: true,
                binary_path: Some("/usr/local/bin/kubectl-sniff".to_owned()),
                version: Some("1.6.2".to_owned()),
            },
        ];
        drop(
            events
                .send(CoreEvent::TrafficInterceptToolsReady(tools))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_preview_traffic_intercept(
        &self,
        spec: TrafficInterceptSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let preview = preview_traffic_intercept(&spec, None)?;
        drop(
            events
                .send(CoreEvent::TrafficInterceptPreviewReady(preview))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_launch_traffic_intercept(
        &self,
        cmd: &CoreCommand,
        session_id: &TerminalSessionId,
        spec: &TrafficInterceptSpec,
        size: TerminalSize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let preview = preview_traffic_intercept(spec, None)?;
        let ns = spec
            .target
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let cmdline = preview.argv.join(" ");
        let mut lines = vec![
            format!(
                "Clustivo Traffic Intercept ({:?} {:?}) -> {}",
                spec.tool,
                spec.mode,
                spec.target.display_qualified()
            ),
            format!("$ {cmdline}"),
        ];
        for w in &preview.warnings {
            lines.push(format!("WARNING: {w}"));
        }
        lines.push("Mock intercept session active. Type `exit` to terminate.".to_owned());

        let snapshot = self.open_mock_intercept_terminal(
            session_id,
            format!("intercept {}/{}", ns, spec.target.name),
            spec.target.cluster_id.clone(),
            ns,
            lines,
            size,
        );

        let summary = format!(
            "Launched {:?} ({:?}) intercept targeting {}",
            spec.tool,
            spec.mode,
            spec.target.display_qualified()
        );
        self.audit(cmd, &summary);

        drop(
            events
                .send(CoreEvent::TerminalFrameUpdated {
                    session_id: session_id.clone(),
                    snapshot,
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "traffic_intercept_launch".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_pipelines(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let report =
            seed_mock_pipelines_report(&cluster_id, namespace.as_deref(), self.mock_now_ms());
        drop(events.send(CoreEvent::PipelinesReady(report)).await);
        Ok(())
    }

    fn build_mock_runtime_report(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<clustivo_types::RuntimeSecurityReport, AppError> {
        let snap = self.mock_cluster_snapshot(cluster_id)?;
        let webhook_state = self
            .falco_webhook_state
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut report = build_runtime_security_report(
            cluster_id,
            Some(&snap),
            &self.runtime_alerts,
            webhook_state,
            namespace,
            self.mock_now_ms(),
        );
        if report.tracing_policies.is_empty() {
            report.tracing_policies = seed_mock_tetragon_policies(cluster_id, namespace);
        }
        for src in [
            RuntimeSecuritySource::FalcoPodLogs,
            RuntimeSecuritySource::TetragonPodLogs,
            RuntimeSecuritySource::TetragonCrd,
        ] {
            if !report.detected_sources.contains(&src) {
                report.detected_sources.push(src);
            }
        }
        Ok(report)
    }

    pub(crate) async fn mock_inspect_runtime_security(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = self.build_mock_runtime_report(&cluster_id, namespace.as_deref())?;
        drop(
            events
                .send(CoreEvent::RuntimeSecurityReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_start_runtime_security_stream(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let alerts = self
            .runtime_alerts
            .list_alerts(&cluster_id, namespace.as_deref());
        drop(
            events
                .send(CoreEvent::RuntimeSecurityAlertsBatch { cluster_id, alerts })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_stop_runtime_security_stream(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = self.build_mock_runtime_report(&cluster_id, None)?;
        drop(
            events
                .send(CoreEvent::RuntimeSecurityReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_start_falco_webhook_receiver(
        &self,
        port: u16,
        _auth_token: Option<RedactedSecret>,
        _cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let effective_port = if port == 0 { 2801 } else { port };
        let state = {
            let mut guard = self
                .falco_webhook_state
                .write()
                .map_err(|_| AppError::internal("mock falco webhook lock poisoned"))?;
            guard.running = true;
            guard.bind_address = FALCO_WEBHOOK_BIND_ADDR.to_owned();
            guard.port = effective_port;
            guard.received_events = guard.received_events.max(3);
            guard.last_error = None;
            guard.clone()
        };
        drop(
            events
                .send(CoreEvent::FalcoWebhookStatusUpdated(state))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_stop_falco_webhook_receiver(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let state = {
            let mut guard = self
                .falco_webhook_state
                .write()
                .map_err(|_| AppError::internal("mock falco webhook lock poisoned"))?;
            guard.running = false;
            guard.last_error = None;
            guard.clone()
        };
        drop(
            events
                .send(CoreEvent::FalcoWebhookStatusUpdated(state))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_federation(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.mock_cluster_snapshot(&cluster_id)?;
        let report =
            seed_mock_federation_report(&cluster_id, namespace.as_deref(), self.mock_now_ms());
        drop(events.send(CoreEvent::FederationReady(report)).await);
        Ok(())
    }

    pub(crate) async fn mock_render_template_preview(
        &self,
        req: TemplatePreviewRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let path_trimmed = req.local_path.trim();
        let source_path = if path_trimmed.is_empty() {
            "./charts/checkout-api".to_owned()
        } else {
            path_trimmed.to_owned()
        };
        let lower = source_path.to_ascii_lowercase();
        let source_kind = if lower.contains("kustomiz") || lower.contains("overlay") {
            LocalManifestSourceKind::Kustomize
        } else {
            LocalManifestSourceKind::HelmChart
        };
        let ns = req
            .namespace
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "payments".to_owned());
        let release = req
            .release_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "checkout-api".to_owned());
        let replicas = req
            .set_overrides
            .iter()
            .find(|(k, _)| k == "replicaCount" || k == "replicas")
            .map(|(_, v)| v.as_str())
            .unwrap_or("4");

        let dep_yaml = SafetyGuard::redact_yaml_secrets(&format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {release}\n  namespace: {ns}\nspec:\n  replicas: {replicas}\n  template:\n    spec:\n      containers:\n        - name: {release}\n          image: ghcr.io/clustivo/{release}:latest\n"
        ));
        let svc_yaml = SafetyGuard::redact_yaml_secrets(&format!(
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: {release}-svc\n  namespace: {ns}\nspec:\n  type: ClusterIP\n  ports:\n    - port: 8080\n"
        ));

        let documents = vec![
            RenderedTemplateDoc {
                source_file: "templates/deployment.yaml".to_owned(),
                api_version: "apps/v1".to_owned(),
                kind: "Deployment".to_owned(),
                namespace: Some(ns.clone()),
                name: release.clone(),
                rendered_yaml: dep_yaml.clone(),
            },
            RenderedTemplateDoc {
                source_file: "templates/service.yaml".to_owned(),
                api_version: "v1".to_owned(),
                kind: "Service".to_owned(),
                namespace: Some(ns.clone()),
                name: format!("{release}-svc"),
                rendered_yaml: svc_yaml,
            },
        ];

        let diagnostics = lint_rendered_manifests(&documents, Some("1.35"));
        let drift_entries = if req.diff_against_live {
            vec![LocalDriftEntry {
                api_version: "apps/v1".to_owned(),
                kind: "Deployment".to_owned(),
                namespace: Some(ns.clone()),
                name: release.clone(),
                status: LocalDriftStatus::Drifted,
                source_kind,
                source_file: "templates/deployment.yaml".to_owned(),
                local_yaml: dep_yaml,
                live_yaml: Some(format!(
                    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {release}\n  namespace: {ns}\nspec:\n  replicas: 3\n"
                )),
                summary: format!("spec.replicas differs (local {replicas} vs live 3)"),
            }]
        } else {
            Vec::new()
        };

        drop(
            events
                .send(CoreEvent::TemplatePreviewReady(TemplatePreviewReport {
                    source_kind,
                    source_path,
                    documents,
                    drift_entries,
                    diagnostics,
                    cli_warnings: Vec::new(),
                    rendered_at_epoch_ms: self.mock_now_ms(),
                }))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_install_wasm_extension(
        &self,
        spec: WasmExtensionInstallSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let src = spec.source_path.trim();
        if src.is_empty() {
            return Err(AppError::validation(
                "WASM extension source_path must not be empty",
            ));
        }
        if let Some(expected) = spec
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && (expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(AppError::validation(
                "expected_sha256 must be a 64-character hexadecimal SHA-256 digest",
            ));
        }

        let base_name = std::path::Path::new(src)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("custom-extension")
            .trim_end_matches(".tar");
        let candidate_id = slugify_id(base_name);
        let id = validate_wasm_extension_id(&candidate_id)?.to_owned();
        let digest = spec
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() == 64)
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| sha256_hex(format!("mock-wasm:{id}:{src}").as_bytes()));

        let summary = WasmExtensionSummary {
            id: id.clone(),
            name: format!("Mock Extension ({id})"),
            version: "1.0.0".to_owned(),
            abi_version: CLUSTIVO_WASM_ABI_VERSION,
            description: format!("Installed locally from `{src}` (read-only ABI v1)"),
            author: Some("Local Workspace".to_owned()),
            capabilities: vec![
                "read_resources".to_owned(),
                "custom_column".to_owned(),
                "sanitizer_rule".to_owned(),
            ],
            entrypoint_wasm: format!("{id}.wasm"),
            wasm_bytes: 32_768,
            valid: true,
            error: None,
            sha256_hex: digest,
            enabled: spec.enable_after_install,
            signature_verified: false,
            has_abi_v1_descriptor: true,
        };

        {
            let mut guard = self
                .wasm_extensions
                .write()
                .map_err(|_| AppError::internal("mock wasm extensions lock poisoned"))?;
            if let Some(existing) = guard.iter_mut().find(|e| e.id == id) {
                *existing = summary;
            } else {
                guard.push(summary);
            }
        }
        self.sync_enabled_wasm_extensions_to_config();
        drop(
            events
                .send(CoreEvent::ConfigLoaded(Box::new(self.config())))
                .await,
        );

        let extensions = self.mock_wasm_extensions_snapshot();
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_set_wasm_extension_enabled(
        &self,
        extension_id: String,
        enabled: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let valid_id = validate_wasm_extension_id(&extension_id)?;
        {
            let mut guard = self
                .wasm_extensions
                .write()
                .map_err(|_| AppError::internal("mock wasm extensions lock poisoned"))?;
            let ext = guard.iter_mut().find(|e| e.id == valid_id).ok_or_else(|| {
                AppError::not_found(format!("WASM extension `{valid_id}` not found"))
            })?;
            if enabled && !ext.valid {
                return Err(AppError::validation(format!(
                    "cannot enable invalid WASM extension `{valid_id}`"
                )));
            }
            ext.enabled = enabled;
        }
        self.sync_enabled_wasm_extensions_to_config();
        drop(
            events
                .send(CoreEvent::ConfigLoaded(Box::new(self.config())))
                .await,
        );
        let extensions = self.mock_wasm_extensions_snapshot();
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_remove_wasm_extension(
        &self,
        extension_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let valid_id = validate_wasm_extension_id(&extension_id)?;
        {
            let mut guard = self
                .wasm_extensions
                .write()
                .map_err(|_| AppError::internal("mock wasm extensions lock poisoned"))?;
            let before_len = guard.len();
            guard.retain(|e| e.id != valid_id);
            if guard.len() == before_len {
                return Err(AppError::not_found(format!(
                    "WASM extension `{valid_id}` not found"
                )));
            }
        }
        self.sync_enabled_wasm_extensions_to_config();
        drop(
            events
                .send(CoreEvent::ConfigLoaded(Box::new(self.config())))
                .await,
        );
        let extensions = self.mock_wasm_extensions_snapshot();
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_dispatch_wasm_extension_readonly(
        &self,
        req: WasmHostDispatchRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let valid_id = validate_wasm_extension_id(&req.extension_id)?;
        if req.input_json.len() > MAX_WASM_DISPATCH_INPUT_BYTES {
            return Err(AppError::validation(format!(
                "WASM dispatch input ({} bytes) exceeds limit ({MAX_WASM_DISPATCH_INPUT_BYTES} bytes)",
                req.input_json.len()
            )));
        }
        let capability = WasmCapability::parse(&req.capability)?;
        let ext = self
            .mock_wasm_extensions_snapshot()
            .into_iter()
            .find(|e| e.id == valid_id)
            .ok_or_else(|| AppError::not_found(format!("WASM extension `{valid_id}` not found")))?;
        if !ext.valid || !ext.enabled {
            return Err(AppError::validation(format!(
                "WASM extension `{valid_id}` must be valid and enabled before dispatch"
            )));
        }
        if !ext
            .capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case(capability.as_str()))
        {
            return Err(AppError::validation(format!(
                "WASM extension `{valid_id}` does not hold capability `{}`",
                capability.as_str()
            )));
        }

        // Unconditionally redact secrets from both input and output payloads (F-23.10).
        let redacted_input = SafetyGuard::redact_text_secrets(&req.input_json);
        let parsed_input = serde_json::from_str::<Value>(&redacted_input)
            .map(|v| SafetyGuard::redact_json_secrets(&v))
            .unwrap_or_else(|_| Value::String(redacted_input));

        let raw_output = json!({
            "abi_version": CLUSTIVO_WASM_ABI_VERSION,
            "extension_id": valid_id,
            "capability": capability.as_str(),
            "cluster_id": req.cluster_id.as_ref().map(ClusterId::as_str),
            "read_only": true,
            "result": match capability {
                WasmCapability::CustomColumn => json!({
                    "columns": [
                        { "header": "SLO BURN", "value": "1.2x (healthy)" }
                    ]
                }),
                WasmCapability::SanitizerRule => json!({
                    "findings": [
                        {
                            "rule_id": "WASM-FINOPS-01",
                            "severity": "warn",
                            "message": "Detected overprovisioned container memory request"
                        }
                    ]
                }),
                _ => json!({
                    "status": "ok",
                    "echo_redacted": parsed_input
                }),
            }
        });
        let output_json = SafetyGuard::redact_text_secrets(&raw_output.to_string());

        drop(
            events
                .send(CoreEvent::WasmHostDispatchReady(WasmHostDispatchResult {
                    extension_id: valid_id.to_owned(),
                    capability: capability.as_str().to_owned(),
                    ok: true,
                    output_json,
                    duration_ms: 2,
                    error: None,
                }))
                .await,
        );
        Ok(())
    }

    fn sync_enabled_wasm_extensions_to_config(&self) {
        let enabled_ids: Vec<String> = self
            .wasm_extensions
            .read()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|e| e.enabled && e.valid)
                    .map(|e| e.id.clone())
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(mut cfg) = self.config.write() {
            cfg.enabled_wasm_extensions = enabled_ids;
        }
    }
}

struct MockPodResizeComputation {
    preview: PodResizePreview,
    after_json: Value,
    allocated_resources: BTreeMap<String, BTreeMap<String, String>>,
}

fn is_valid_dns_subdomain(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && (bytes[bytes.len() - 1].is_ascii_lowercase()
                || bytes[bytes.len() - 1].is_ascii_digit())
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn slugify_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "custom-item".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn seed_mock_ecosystem_operators(snap: &mut ClusterSnapshot, cluster_id: &ClusterId, now_ms: i64) {
    let mut add_op_record = |group: &str,
                             version: &str,
                             kind: &str,
                             plural: &str,
                             namespaced: bool,
                             ns: Option<&str>,
                             name: &str,
                             uid: &str,
                             summary_json: Value| {
        let kind_ref = ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        };
        if !snap.discovered_kinds.contains(&kind_ref) {
            snap.discovered_kinds.push(kind_ref.clone());
        }
        snap.kind_records_mut(kind_ref.canonical_key())
            .push(ResourceRecord {
                key: ObjectKey {
                    cluster_id: cluster_id.clone(),
                    kind: kind_ref,
                    namespace: ns.map(str::to_owned),
                    name: name.to_owned(),
                    uid: ResourceUid::from(uid),
                },
                created_at_epoch_ms: now_ms - 86_400_000,
                status_phase: "Ready".to_owned(),
                health: HealthLevel::Healthy,
                summary_json: Some(Arc::new(summary_json)),
                ..ResourceRecord::default()
            });
    };

    // 1. cert-manager
    add_op_record(
        "cert-manager.io",
        "v1",
        "Certificate",
        "certificates",
        true,
        Some("payments"),
        "checkout-tls",
        "mock-op-cert-1",
        json!({
            "apiVersion": "cert-manager.io/v1",
            "kind": "Certificate",
            "metadata": { "name": "checkout-tls", "namespace": "payments" },
            "spec": {
                "secretName": "checkout-tls-secret",
                "issuerRef": { "name": "letsencrypt-prod", "kind": "ClusterIssuer" },
                "dnsNames": ["checkout.clustivo.io"]
            },
            "status": {
                "notAfter": "2027-06-01T00:00:00Z",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Ready" }]
            }
        }),
    );

    // 2. KEDA
    add_op_record(
        "keda.sh",
        "v1alpha1",
        "ScaledObject",
        "scaledobjects",
        true,
        Some("payments"),
        "checkout-worker-scaler",
        "mock-op-keda-1",
        json!({
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": { "name": "checkout-worker-scaler", "namespace": "payments" },
            "spec": {
                "scaleTargetRef": { "name": "fraud-worker" },
                "minReplicaCount": 2,
                "maxReplicaCount": 20,
                "triggers": [{ "type": "kafka" }]
            },
            "status": {
                "conditions": [
                    { "type": "Ready", "status": "True", "reason": "ScaledObjectReady" },
                    { "type": "Active", "status": "True", "reason": "ScalerActive" }
                ]
            }
        }),
    );

    // 3. Karpenter
    add_op_record(
        "karpenter.sh",
        "v1",
        "NodePool",
        "nodepools",
        false,
        None,
        "general-purpose",
        "mock-op-karpenter-1",
        json!({
            "apiVersion": "karpenter.sh/v1",
            "kind": "NodePool",
            "metadata": { "name": "general-purpose" },
            "spec": {
                "limits": { "cpu": "64", "memory": "256Gi" },
                "disruption": { "consolidationPolicy": "WhenEmptyOrUnderutilized" }
            },
            "status": {
                "resources": { "cpu": "18", "memory": "72Gi" },
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Ready" }]
            }
        }),
    );

    // 4. CloudNativePG (CNPG)
    add_op_record(
        "postgresql.cnpg.io",
        "v1",
        "Cluster",
        "clusters",
        true,
        Some("payments"),
        "pg-payments",
        "mock-op-cnpg-1",
        json!({
            "apiVersion": "postgresql.cnpg.io/v1",
            "kind": "Cluster",
            "metadata": { "name": "pg-payments", "namespace": "payments" },
            "spec": { "instances": 3 },
            "status": {
                "phase": "Cluster in healthy state",
                "readyInstances": 3,
                "instances": 3,
                "currentPrimary": "pg-payments-1",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "ClusterIsReady" }]
            }
        }),
    );

    // 5. External Secrets Operator (ESO)
    add_op_record(
        "external-secrets.io",
        "v1beta1",
        "ExternalSecret",
        "externalsecrets",
        true,
        Some("payments"),
        "stripe-api-keys",
        "mock-op-eso-1",
        json!({
            "apiVersion": "external-secrets.io/v1beta1",
            "kind": "ExternalSecret",
            "metadata": { "name": "stripe-api-keys", "namespace": "payments" },
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": { "name": "aws-secrets-manager", "kind": "ClusterSecretStore" },
                "target": { "name": "stripe-secret" }
            },
            "status": {
                "refreshTime": "2026-12-19T20:00:00Z",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "SecretSynced" }]
            }
        }),
    );

    // 6. KubeVirt
    add_op_record(
        "kubevirt.io",
        "v1",
        "VirtualMachine",
        "virtualmachines",
        true,
        Some("default"),
        "ubuntu-runner-vm",
        "mock-op-kv-1",
        json!({
            "apiVersion": "kubevirt.io/v1",
            "kind": "VirtualMachine",
            "metadata": { "name": "ubuntu-runner-vm", "namespace": "default" },
            "spec": {
                "running": true,
                "runStrategy": "Always"
            },
            "status": {
                "printableStatus": "Running",
                "ready": true,
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }),
    );

    // 7. OLM
    add_op_record(
        "operators.coreos.com",
        "v1alpha1",
        "ClusterServiceVersion",
        "clusterserviceversions",
        true,
        Some("operators"),
        "strimzi-cluster-operator.v0.45.0",
        "mock-op-olm-1",
        json!({
            "apiVersion": "operators.coreos.com/v1alpha1",
            "kind": "ClusterServiceVersion",
            "metadata": { "name": "strimzi-cluster-operator.v0.45.0", "namespace": "operators" },
            "spec": { "displayName": "Strimzi Kafka Operator", "version": "0.45.0" },
            "status": { "phase": "Succeeded", "reason": "InstallSucceeded" }
        }),
    );

    // 8. Prometheus Operator
    add_op_record(
        "monitoring.coreos.com",
        "v1",
        "Prometheus",
        "prometheuses",
        true,
        Some("monitoring"),
        "k8s-prom",
        "mock-op-prom-1",
        json!({
            "apiVersion": "monitoring.coreos.com/v1",
            "kind": "Prometheus",
            "metadata": { "name": "k8s-prom", "namespace": "monitoring" },
            "spec": { "replicas": 2, "retention": "15d" },
            "status": {
                "availableReplicas": 2,
                "replicas": 2,
                "conditions": [{ "type": "Available", "status": "True" }]
            }
        }),
    );

    // 9. Velero (DR)
    add_op_record(
        "velero.io",
        "v1",
        "Backup",
        "backups",
        true,
        Some("velero"),
        "nightly-prod-20261223",
        "mock-op-velero-1",
        json!({
            "apiVersion": "velero.io/v1",
            "kind": "Backup",
            "metadata": { "name": "nightly-prod-20261223", "namespace": "velero" },
            "spec": { "includedNamespaces": ["payments", "default"], "ttl": "168h" },
            "status": { "phase": "Completed", "expiration": "2026-12-30T00:00:00Z" }
        }),
    );

    // 10. Flagger (Progressive Delivery)
    add_op_record(
        "flagger.app",
        "v1beta1",
        "Canary",
        "canaries",
        true,
        Some("payments"),
        "checkout-canary",
        "mock-op-flagger-1",
        json!({
            "apiVersion": "flagger.app/v1beta1",
            "kind": "Canary",
            "metadata": { "name": "checkout-canary", "namespace": "payments" },
            "spec": { "targetRef": { "kind": "Deployment", "name": "checkout-api" } },
            "status": { "phase": "Progressing", "canaryWeight": 20, "failedChecks": 0 }
        }),
    );

    // 11. Bitnami SealedSecrets
    add_op_record(
        "bitnami.com",
        "v1alpha1",
        "SealedSecret",
        "sealedsecrets",
        true,
        Some("payments"),
        "stripe-sealed",
        "mock-op-sealed-1",
        json!({
            "apiVersion": "bitnami.com/v1alpha1",
            "kind": "SealedSecret",
            "metadata": { "name": "stripe-sealed", "namespace": "payments" },
            "spec": { "template": { "metadata": { "name": "stripe-secret" } } },
            "status": { "conditions": [{ "type": "Synced", "status": "True" }] }
        }),
    );

    // 12. Gateway API Inference Extension
    add_op_record(
        "inference.networking.x-k8s.io",
        "v1alpha2",
        "InferencePool",
        "inferencepools",
        true,
        Some("ai"),
        "llama3-pool",
        "mock-op-inf-1",
        json!({
            "apiVersion": "inference.networking.x-k8s.io/v1alpha2",
            "kind": "InferencePool",
            "metadata": { "name": "llama3-pool", "namespace": "ai" },
            "spec": { "targetPortNumber": 8000, "selector": { "matchLabels": { "app": "vllm-llama3" } } },
            "status": { "parents": [{ "conditions": [{ "type": "Accepted", "status": "True" }] }] }
        }),
    );

    // 13. LeaderWorkerSet (LWS)
    add_op_record(
        "leaderworkerset.x-k8s.io",
        "v1",
        "LeaderWorkerSet",
        "leaderworkersets",
        true,
        Some("ai"),
        "deepseek-lws",
        "mock-op-lws-1",
        json!({
            "apiVersion": "leaderworkerset.x-k8s.io/v1",
            "kind": "LeaderWorkerSet",
            "metadata": { "name": "deepseek-lws", "namespace": "ai" },
            "spec": { "replicas": 2, "leaderWorkerTemplate": { "size": 4 } },
            "status": { "readyReplicas": 2, "replicas": 2 }
        }),
    );

    // 14. KubeRay
    add_op_record(
        "ray.io",
        "v1",
        "RayCluster",
        "rayclusters",
        true,
        Some("ai"),
        "train-ray-cluster",
        "mock-op-ray-1",
        json!({
            "apiVersion": "ray.io/v1",
            "kind": "RayCluster",
            "metadata": { "name": "train-ray-cluster", "namespace": "ai" },
            "spec": { "rayVersion": "2.40.0", "workerGroupSpecs": [{ "replicas": 4, "groupName": "gpu-workers" }] },
            "status": { "state": "ready", "availableWorkerReplicas": 4, "desiredWorkerReplicas": 4 }
        }),
    );
}

fn cluster_state_to_snapshot(cluster: &MockClusterState, now_ms: i64) -> ClusterSnapshot {
    let mut snap = ClusterSnapshot {
        cluster_id: cluster.catalog.cluster_id.clone(),
        cluster_name: cluster.catalog.cluster_name.clone(),
        connection_state: cluster.catalog.connection_state.clone(),
        read_only: cluster.catalog.read_only,
        server_version: cluster.catalog.server_version.clone(),
        namespaces: cluster.namespaces.clone(),
        discovered_kinds: cluster.discovered_kinds.clone(),
        control_plane: Some(cluster.control_plane.clone()),
        resources_by_kind: cluster
            .resources
            .iter()
            .map(|(k, v)| (k.clone(), Arc::new(v.clone())))
            .collect(),
        captured_at_epoch_ms: now_ms,
    };

    // Ensure a sample Event record exists so timeline is non-empty when queried on mock clusters.
    let ev_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Event".to_owned(),
        plural: "events".to_owned(),
        namespaced: true,
        short_names: vec!["ev".to_owned()],
        category: clustivo_types::ResourceCategory::Cluster,
    };
    snap.resources_by_kind
        .entry(ev_kind.canonical_key())
        .or_insert_with(|| {
            Arc::new(vec![ResourceRecord {
                key: ObjectKey {
                    cluster_id: cluster.catalog.cluster_id.clone(),
                    kind: ev_kind.clone(),
                    namespace: cluster.namespaces.first().cloned(),
                    name: "rollout-scaled.1801".to_owned(),
                    uid: ResourceUid::from("mock-ev-1"),
                },
                created_at_epoch_ms: now_ms - 60_000,
                status_phase: "Normal".to_owned(),
                health: HealthLevel::Healthy,
                summary_json: Some(Arc::new(json!({
                    "apiVersion": "v1",
                    "kind": "Event",
                    "type": "Normal",
                    "reason": "ScalingReplicaSet",
                    "message": "Scaled up replica set checkout-api to 3",
                    "involvedObject": { "kind": "Deployment", "name": "checkout-api" }
                }))),
                ..ResourceRecord::default()
            }])
        });
    snap
}

// --- Lens 2026 Sprints 2-3 Mock Handlers ---

fn mock_merge_json_patch(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(target_map), Value::Object(patch_map)) => {
            for (k, v) in patch_map {
                if v.is_null() {
                    target_map.remove(k);
                } else if let Some(existing) = target_map.get_mut(k) {
                    mock_merge_json_patch(existing, v);
                } else {
                    target_map.insert(k.clone(), v.clone());
                }
            }
        }
        (slot, other) => *slot = other.clone(),
    }
}

fn mock_extract_kind_json(
    cluster: &MockClusterState,
    kind_name: &str,
    namespace: Option<&str>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for records in cluster.resources.values() {
        for rec in records {
            if rec.key.kind.kind != kind_name {
                continue;
            }
            if let Some(ns) = namespace
                && rec.key.namespace.as_deref().is_some_and(|rns| rns != ns)
            {
                continue;
            }
            if let Some(raw) = &rec.summary_json {
                out.push((**raw).clone());
            }
        }
    }
    out
}

fn mock_extract_group_json(
    cluster: &MockClusterState,
    group_name: &str,
    namespace: Option<&str>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for records in cluster.resources.values() {
        for rec in records {
            if rec.key.kind.group != group_name {
                continue;
            }
            if let Some(ns) = namespace
                && rec.key.namespace.as_deref().is_some_and(|rns| rns != ns)
            {
                continue;
            }
            if let Some(raw) = &rec.summary_json {
                out.push((**raw).clone());
            }
        }
    }
    out
}

fn mock_patch_record(
    cluster: &mut MockClusterState,
    kind_name: &str,
    namespace: Option<&str>,
    name: &str,
    patch: &Value,
) -> Option<Value> {
    for records in cluster.resources.values_mut() {
        for rec in records.iter_mut() {
            if rec.key.kind.kind != kind_name {
                continue;
            }
            if rec.key.name != name {
                continue;
            }
            if let Some(ns) = namespace
                && rec.key.namespace.as_deref() != Some(ns)
            {
                continue;
            }
            let raw = Arc::make_mut(rec.summary_json.get_or_insert_with(|| {
                Arc::new(json!({
                    "apiVersion": rec.key.kind.api_version(),
                    "kind": rec.key.kind.kind,
                    "metadata": {
                        "name": rec.key.name,
                        "namespace": rec.key.namespace,
                    }
                }))
            }));
            mock_merge_json_patch(raw, patch);
            if let Some(ann_map) = raw
                .pointer("/metadata/annotations")
                .and_then(Value::as_object)
            {
                rec.annotations = ann_map
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect();
            } else {
                rec.annotations.clear();
            }
            return Some(raw.clone());
        }
    }
    None
}

impl MockCoreBackend {
    #[inline(never)]
    pub(crate) fn execute_lens_2026_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        match cmd {
            CoreCommand::InspectAutoScaling {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.mock_inspect_autoscaling(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::PauseKedaScaledObject { ref key, paused } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.mock_pause_keda_scaled_object(&cmd_owned, &key_owned, paused, &events)
                        .await
                })
            }
            CoreCommand::InspectDeviceResources {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.mock_inspect_device_resources(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::InspectArgoCd {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.mock_inspect_argocd(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::ArgoRolloutMutate { ref key, action } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.mock_argo_rollout_mutate(&cmd_owned, &key_owned, action, &events)
                        .await
                })
            }
            ref cmd_ref @ CoreCommand::ArgoCdHardRefresh { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.mock_argocd_hard_refresh(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            ref cmd_ref @ CoreCommand::ArgoCdTerminateOperation { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.mock_argocd_terminate_operation(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            CoreCommand::InspectFluxCd {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.mock_inspect_fluxcd(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::FluxForceSync { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.mock_flux_force_sync(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            ref cmd_ref @ CoreCommand::FluxPullSource { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.mock_flux_pull_source(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            CoreCommand::LoadFavorites => {
                Box::pin(async move { self.mock_load_favorites(&events).await })
            }
            CoreCommand::ToggleFavorite(fav) => {
                Box::pin(async move { self.mock_toggle_favorite(*fav, &events).await })
            }
            CoreCommand::InspectExternalSecrets {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.mock_inspect_external_secrets(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::InspectCnpg {
                cluster_id,
                namespace,
            } => Box::pin(
                async move { self.mock_inspect_cnpg(cluster_id, namespace, &events).await },
            ),
            CoreCommand::InspectOpenEverest {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.mock_inspect_openeverest(cluster_id, namespace, &events)
                    .await
            }),
            ref cmd_ref @ CoreCommand::ExternalSecretForceRefresh { ref key } => {
                let cmd_owned = cmd_ref.clone();
                let key_owned = key.clone();
                Box::pin(async move {
                    self.mock_external_secret_force_refresh(&cmd_owned, &key_owned, &events)
                        .await
                })
            }
            _ => Box::pin(async {
                Err(AppError::internal(
                    "command unexpectedly routed to execute_lens_2026_command",
                ))
            }),
        }
    }

    pub(crate) async fn mock_inspect_autoscaling(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        let report = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let hpas = mock_extract_kind_json(cluster, "HorizontalPodAutoscaler", ns);
            let scaled_objects = mock_extract_kind_json(cluster, "ScaledObject", ns);
            let scaled_jobs = mock_extract_kind_json(cluster, "ScaledJob", ns);
            let node_pools = mock_extract_kind_json(cluster, "NodePool", None);
            let node_claims = mock_extract_kind_json(cluster, "NodeClaim", None);
            let vpas = mock_extract_kind_json(cluster, "VerticalPodAutoscaler", ns);
            let nodes = mock_extract_kind_json(cluster, "Node", None);
            let pods = mock_extract_kind_json(cluster, "Pod", ns);
            let evs = mock_extract_kind_json(cluster, "Event", ns);
            analyze_autoscaling_raw(
                &cluster_id,
                ns,
                now_ms,
                &hpas,
                &scaled_objects,
                &scaled_jobs,
                &node_pools,
                &node_claims,
                &vpas,
                None,
                &nodes,
                &pods,
                &evs,
            )
        };
        drop(
            events
                .send(CoreEvent::AutoScalingReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_pause_keda_scaled_object(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        paused: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let patch = json!({
            "metadata": {
                "annotations": {
                    "autoscaling.keda.sh/paused": if paused {
                        Value::String("true".to_owned())
                    } else {
                        Value::Null
                    }
                }
            }
        });
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let patched = mock_patch_record(
                cluster,
                "ScaledObject",
                key.namespace.as_deref(),
                &key.name,
                &patch,
            )
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "unknown ScaledObject `{}`",
                    key.display_qualified()
                ))
            })?;
            if let Some(records) = cluster.resources.values_mut().find(|rs| {
                rs.iter().any(|r| {
                    r.key.kind.kind == "ScaledObject"
                        && r.key.name == key.name
                        && r.key.namespace == key.namespace
                })
            }) {
                for rec in records.iter_mut() {
                    if rec.key.name == key.name && rec.key.namespace == key.namespace {
                        rec.status_phase = if paused { "Paused" } else { "Ready" }.to_owned();
                        rec.health = if paused {
                            HealthLevel::Warning
                        } else {
                            HealthLevel::Healthy
                        };
                        let mut next = patched.clone();
                        let cond = if paused {
                            json!([{ "type": "Paused", "status": "True", "reason": "ScaledObjectPaused", "message": "Autoscaling paused via annotation" }])
                        } else {
                            json!([{ "type": "Ready", "status": "True", "reason": "ScaledObjectReady" }, { "type": "Active", "status": "True", "reason": "ScalerActive" }])
                        };
                        if let Some(obj) = next.as_object_mut() {
                            obj.insert("status".to_owned(), json!({ "conditions": cond }));
                        }
                        rec.summary_json = Some(Arc::new(next));
                        break;
                    }
                }
            }
        }
        let summary = format!(
            "{} KEDA ScaledObject {}",
            if paused { "Paused" } else { "Resumed" },
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "keda_pause".to_owned(),
                    summary,
                })
                .await,
        );
        self.mock_inspect_autoscaling(key.cluster_id.clone(), None, events)
            .await
    }

    pub(crate) async fn mock_inspect_device_resources(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let nodes = mock_extract_kind_json(cluster, "Node", None);
            let pods = mock_extract_kind_json(cluster, "Pod", ns);
            let claims = mock_extract_kind_json(cluster, "ResourceClaim", ns);
            let templates = mock_extract_kind_json(cluster, "ResourceClaimTemplate", ns);
            let classes = mock_extract_kind_json(cluster, "DeviceClass", None);
            let slices = mock_extract_kind_json(cluster, "ResourceSlice", None);
            let dra_ver = cluster
                .discovered_kinds
                .iter()
                .find(|k| k.group == "resource.k8s.io")
                .map(|k| k.version.clone());
            analyze_device_resources_raw(
                &cluster_id,
                ns,
                dra_ver,
                &nodes,
                &pods,
                &claims,
                &templates,
                &classes,
                &slices,
            )
        };
        drop(
            events
                .send(CoreEvent::DeviceResourcesReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_argocd(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let apps = mock_extract_kind_json(cluster, "Application", ns);
            let app_sets = mock_extract_kind_json(cluster, "ApplicationSet", ns);
            let projects = mock_extract_kind_json(cluster, "AppProject", ns);
            let rollouts = mock_extract_kind_json(cluster, "Rollout", ns);
            let mut analyses = mock_extract_kind_json(cluster, "AnalysisRun", ns);
            analyses.extend(mock_extract_kind_json(cluster, "AnalysisTemplate", ns));
            analyses.extend(mock_extract_kind_json(
                cluster,
                "ClusterAnalysisTemplate",
                None,
            ));
            let experiments = mock_extract_kind_json(cluster, "Experiment", ns);
            let settings_secrets: Vec<Value> = mock_extract_kind_json(cluster, "Secret", None)
                .into_iter()
                .filter(|v| {
                    v.pointer("/metadata/labels/argocd.argoproj.io~1secret-type")
                        .and_then(Value::as_str)
                        .is_some()
                })
                .collect();
            let settings_cms: Vec<Value> = mock_extract_kind_json(cluster, "ConfigMap", None)
                .into_iter()
                .filter(|v| {
                    matches!(
                        v.pointer("/metadata/name").and_then(Value::as_str),
                        Some("argocd-cm" | "argocd-rbac-cm" | "argocd-gpg-keys-cm")
                    )
                })
                .collect();
            build_argo_cd_dashboard_report(
                &cluster_id,
                ns,
                &apps,
                &app_sets,
                &projects,
                &rollouts,
                &analyses,
                &experiments,
                &settings_secrets,
                &settings_cms,
            )
        };
        drop(
            events
                .send(CoreEvent::ArgoCdDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_argo_rollout_mutate(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: ArgoRolloutAction,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let (mut main_patch, status_patch_opt) = argo_rollout_action_patch(action, &now_rfc3339);
        if let Some(sp) = status_patch_opt {
            mock_merge_json_patch(&mut main_patch, &sp);
        }
        let phase_overlay = match action {
            ArgoRolloutAction::PromoteStep | ArgoRolloutAction::Retry => {
                json!({ "status": { "phase": "Progressing" } })
            }
            ArgoRolloutAction::PromoteFull => json!({ "status": { "phase": "Healthy" } }),
            ArgoRolloutAction::Abort => json!({ "status": { "phase": "Degraded" } }),
            ArgoRolloutAction::Restart => json!({ "status": { "phase": "Progressing" } }),
        };
        mock_merge_json_patch(&mut main_patch, &phase_overlay);
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let _ = mock_patch_record(
                cluster,
                "Rollout",
                key.namespace.as_deref(),
                &key.name,
                &main_patch,
            )
            .ok_or_else(|| {
                AppError::not_found(format!("unknown Rollout `{}`", key.display_qualified()))
            })?;
        }
        let summary = format!(
            "Argo Rollout `{}` on {}",
            action.as_str(),
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: format!("argo_rollout_{}", action.as_str()),
                    summary,
                })
                .await,
        );
        self.mock_inspect_argocd(key.cluster_id.clone(), None, events)
            .await
    }

    pub(crate) async fn mock_argocd_hard_refresh(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let patch = argocd_refresh_patch(true);
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let _ = mock_patch_record(
                cluster,
                "Application",
                key.namespace.as_deref(),
                &key.name,
                &patch,
            )
            .ok_or_else(|| {
                AppError::not_found(format!("unknown Application `{}`", key.display_qualified()))
            })?;
        }
        let summary = format!(
            "Triggered Argo CD hard refresh on {}",
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "argocd_hard_refresh".to_owned(),
                    summary,
                })
                .await,
        );
        self.mock_inspect_argocd(key.cluster_id.clone(), None, events)
            .await
    }

    pub(crate) async fn mock_argocd_terminate_operation(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let patch = argocd_terminate_patch();
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let _ = mock_patch_record(
                cluster,
                "Application",
                key.namespace.as_deref(),
                &key.name,
                &patch,
            )
            .ok_or_else(|| {
                AppError::not_found(format!("unknown Application `{}`", key.display_qualified()))
            })?;
        }
        let summary = format!(
            "Terminated Argo CD operation on {}",
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "argocd_terminate_operation".to_owned(),
                    summary,
                })
                .await,
        );
        self.mock_inspect_argocd(key.cluster_id.clone(), None, events)
            .await
    }

    pub(crate) async fn mock_inspect_fluxcd(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id).ok();
        let report = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let mut sources = mock_extract_group_json(cluster, "source.toolkit.fluxcd.io", ns);
            sources.extend(mock_extract_group_json(
                cluster,
                "source.extensions.fluxcd.io",
                ns,
            ));
            let kustomizations =
                mock_extract_group_json(cluster, "kustomize.toolkit.fluxcd.io", ns);
            let helm_releases = mock_extract_group_json(cluster, "helm.toolkit.fluxcd.io", ns);
            let notifications =
                mock_extract_group_json(cluster, "notification.toolkit.fluxcd.io", ns);
            let flux_instances = mock_extract_kind_json(cluster, "FluxInstance", ns);
            let flux_reports = mock_extract_kind_json(cluster, "FluxReport", ns);
            let resource_sets = mock_extract_kind_json(cluster, "ResourceSet", ns);
            let input_providers = mock_extract_kind_json(cluster, "ResourceSetInputProvider", ns);
            let image_automations = mock_extract_group_json(cluster, "image.toolkit.fluxcd.io", ns);
            let evs = mock_extract_kind_json(cluster, "Event", ns);
            build_flux_dashboard_report_full(
                &cluster_id,
                ns,
                &sources,
                &kustomizations,
                &helm_releases,
                &notifications,
                &evs,
                FluxExtendedInputs {
                    flux_instances_raw: &flux_instances,
                    flux_reports_raw: &flux_reports,
                    resource_sets_raw: &resource_sets,
                    input_providers_raw: &input_providers,
                    image_automations_raw: &image_automations,
                    snapshot: snap.as_ref(),
                },
            )
        };
        drop(
            events
                .send(CoreEvent::FluxCdDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_flux_pull_source(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let pulled_label = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let src_patch = flux_reconcile_patch(&now_rfc3339);
            if matches!(
                key.kind.kind.as_str(),
                "GitRepository" | "HelmRepository" | "HelmChart" | "OCIRepository" | "Bucket"
            ) {
                let _ = mock_patch_record(
                    cluster,
                    &key.kind.kind,
                    key.namespace.as_deref(),
                    &key.name,
                    &src_patch,
                )
                .ok_or_else(|| {
                    AppError::not_found(format!(
                        "unknown Flux source `{}`",
                        key.display_qualified()
                    ))
                })?;
                key.display_qualified()
            } else {
                let current_obj = cluster
                    .resources
                    .values()
                    .flat_map(|rs| rs.iter())
                    .find(|r| {
                        r.key.kind.kind == key.kind.kind
                            && r.key.namespace == key.namespace
                            && r.key.name == key.name
                    })
                    .and_then(|r| r.summary_json.as_deref().cloned());
                let Some(ref obj) = current_obj else {
                    return Err(AppError::not_found(format!(
                        "unknown Flux resource `{}`",
                        key.display_qualified()
                    )));
                };
                let Some((src_kind, src_ns_opt, src_name)) = extract_flux_source_ref(obj) else {
                    return Err(AppError::validation(format!(
                        "{} does not declare a spec.sourceRef",
                        key.display_qualified()
                    )));
                };
                if src_kind == "ExternalArtifact" {
                    return Err(AppError::validation(
                        "ExternalArtifact cannot be pulled directly",
                    ));
                }
                let src_ns = src_ns_opt.or_else(|| key.namespace.clone());
                let _ =
                    mock_patch_record(cluster, &src_kind, src_ns.as_deref(), &src_name, &src_patch)
                        .ok_or_else(|| {
                            AppError::not_found(format!(
                                "unknown upstream source `{src_kind}/{}/{src_name}`",
                                src_ns.as_deref().unwrap_or("")
                            ))
                        })?;
                format!("{src_kind}/{}/{src_name}", src_ns.as_deref().unwrap_or(""))
            }
        };
        let summary = format!("Pulled Flux source {pulled_label}");
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "flux_pull_source".to_owned(),
                    summary,
                })
                .await,
        );
        self.mock_inspect_fluxcd(key.cluster_id.clone(), None, events)
            .await
    }

    pub(crate) async fn mock_load_favorites(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let favs = self.store().list_favorites(None)?;
        drop(events.send(CoreEvent::FavoritesUpdated(favs)).await);
        Ok(())
    }

    pub(crate) async fn mock_toggle_favorite(
        &self,
        mut fav: clustivo_types::FavoriteResourceRef,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if fav.pinned_at_epoch_ms == 0 {
            fav.pinned_at_epoch_ms = current_epoch_ms();
        }
        let (_added, all) = self.store().toggle_favorite(&fav)?;
        drop(events.send(CoreEvent::FavoritesUpdated(all)).await);
        Ok(())
    }

    pub(crate) async fn mock_flux_force_sync(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let source_patched: Option<String> = {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let current_obj = cluster
                .resources
                .values()
                .flat_map(|rs| rs.iter())
                .find(|r| {
                    r.key.kind.kind == key.kind.kind
                        && r.key.namespace == key.namespace
                        && r.key.name == key.name
                })
                .and_then(|r| r.summary_json.as_deref().cloned());
            let mut src_label = None;
            if let Some(ref obj) = current_obj
                && let Some((src_kind, src_ns_opt, src_name)) = extract_flux_source_ref(obj)
            {
                let src_ns = src_ns_opt.or_else(|| key.namespace.clone());
                let src_patch = flux_reconcile_patch(&now_rfc3339);
                if mock_patch_record(cluster, &src_kind, src_ns.as_deref(), &src_name, &src_patch)
                    .is_some()
                {
                    src_label = Some(format!(
                        "{src_kind}/{}/{src_name}",
                        src_ns.as_deref().unwrap_or("")
                    ));
                }
            }
            let force_patch = flux_force_at_patch(&now_rfc3339);
            let _ = mock_patch_record(
                cluster,
                &key.kind.kind,
                key.namespace.as_deref(),
                &key.name,
                &force_patch,
            )
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "unknown Flux resource `{}`",
                    key.display_qualified()
                ))
            })?;
            src_label
        };
        let summary = match source_patched {
            Some(src) => format!(
                "Force-synced Flux {} (after reconciling source {src})",
                key.display_qualified()
            ),
            None => format!("Force-synced Flux {}", key.display_qualified()),
        };
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "flux_force_sync".to_owned(),
                    summary,
                })
                .await,
        );
        self.mock_inspect_fluxcd(key.cluster_id.clone(), None, events)
            .await
    }

    pub(crate) async fn mock_inspect_external_secrets(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let external_secrets = mock_extract_kind_json(cluster, "ExternalSecret", ns);
            let secret_stores = mock_extract_kind_json(cluster, "SecretStore", ns);
            let cluster_secret_stores = mock_extract_kind_json(cluster, "ClusterSecretStore", None);
            let cluster_external_secrets =
                mock_extract_kind_json(cluster, "ClusterExternalSecret", None);
            let push_secrets = mock_extract_kind_json(cluster, "PushSecret", ns);
            let generators = mock_extract_group_json(cluster, "generators.external-secrets.io", ns);
            let eso_ver = cluster
                .discovered_kinds
                .iter()
                .find(|k| k.group == "external-secrets.io" && k.kind == "ExternalSecret")
                .map(|k| k.version.clone());
            analyze_external_secrets_raw(
                &cluster_id,
                ns,
                eso_ver,
                &external_secrets,
                &secret_stores,
                &cluster_secret_stores,
                &cluster_external_secrets,
                &push_secrets,
                &generators,
            )
        };
        drop(
            events
                .send(CoreEvent::ExternalSecretsDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_cnpg(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let cnpg_all = mock_extract_group_json(cluster, "postgresql.cnpg.io", ns);
            let by_kind = |k: &str| -> Vec<serde_json::Value> {
                cnpg_all
                    .iter()
                    .filter(|v| v.get("kind").and_then(|x| x.as_str()) == Some(k))
                    .cloned()
                    .collect()
            };
            let clusters = by_kind("Cluster");
            let backups = by_kind("Backup");
            let scheduled_backups = by_kind("ScheduledBackup");
            let poolers = by_kind("Pooler");
            let databases = by_kind("Database");
            let mut catalogs = by_kind("ImageCatalog");
            catalogs.extend(
                mock_extract_group_json(cluster, "postgresql.cnpg.io", None)
                    .into_iter()
                    .filter(|v| {
                        v.get("kind").and_then(|x| x.as_str()) == Some("ClusterImageCatalog")
                    }),
            );
            let api_ver = cluster
                .discovered_kinds
                .iter()
                .find(|k| k.group == "postgresql.cnpg.io")
                .map(|k| k.version.clone());
            analyze_cnpg_raw(
                &cluster_id,
                ns,
                api_ver,
                &clusters,
                &backups,
                &scheduled_backups,
                &poolers,
                &databases,
                &catalogs,
            )
        };
        drop(
            events
                .send(CoreEvent::CnpgDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_inspect_openeverest(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let has_v2 = cluster
                .discovered_kinds
                .iter()
                .any(|k| k.group == "core.openeverest.io" || k.group == "backup.openeverest.io");
            let (instances, providers, backups, restores, storages, extensions, api_ver) = if has_v2
            {
                let mut stor = mock_extract_kind_json(cluster, "BackupStorage", ns);
                stor.extend(mock_extract_kind_json(cluster, "BackupStorageClass", None));
                let mut ext = mock_extract_group_json(cluster, "monitoring.openeverest.io", ns);
                ext.extend(mock_extract_group_json(
                    cluster,
                    "extensions.openeverest.io",
                    None,
                ));
                (
                    mock_extract_group_json(cluster, "core.openeverest.io", ns)
                        .into_iter()
                        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("Instance"))
                        .collect(),
                    mock_extract_group_json(cluster, "core.openeverest.io", None)
                        .into_iter()
                        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("Provider"))
                        .collect(),
                    mock_extract_group_json(cluster, "backup.openeverest.io", ns)
                        .into_iter()
                        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("Backup"))
                        .collect(),
                    mock_extract_group_json(cluster, "backup.openeverest.io", ns)
                        .into_iter()
                        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("Restore"))
                        .collect(),
                    stor,
                    ext,
                    Some("v1alpha1".to_owned()),
                )
            } else {
                (
                    mock_extract_kind_json(cluster, "DatabaseCluster", ns),
                    mock_extract_kind_json(cluster, "DatabaseEngine", ns),
                    mock_extract_kind_json(cluster, "DatabaseClusterBackup", ns),
                    mock_extract_kind_json(cluster, "DatabaseClusterRestore", ns),
                    mock_extract_group_json(cluster, "everest.percona.com", ns)
                        .into_iter()
                        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("BackupStorage"))
                        .collect(),
                    Vec::new(),
                    Some("v1alpha1".to_owned()),
                )
            };
            analyze_openeverest_raw(
                &cluster_id,
                ns,
                api_ver,
                has_v2,
                &instances,
                &providers,
                &backups,
                &restores,
                &storages,
                &extensions,
            )
        };
        drop(
            events
                .send(CoreEvent::OpenEverestDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_external_secret_force_refresh(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let unix_secs = (current_epoch_ms() / 1_000).max(0).to_string();
        let patch = json!({
            "metadata": {
                "annotations": {
                    "force-sync": unix_secs
                }
            }
        });
        {
            let mut world = self
                .world
                .write()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world.clusters.get_mut(&key.cluster_id).ok_or_else(|| {
                AppError::not_found(format!("unknown cluster `{}`", key.cluster_id))
            })?;
            let _ = mock_patch_record(
                cluster,
                "ExternalSecret",
                key.namespace.as_deref(),
                &key.name,
                &patch,
            )
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "unknown ExternalSecret `{}`",
                    key.display_qualified()
                ))
            })?;
        }
        let summary = format!(
            "Forced ExternalSecret refresh on {}",
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "external_secret_force_sync".to_owned(),
                    summary,
                })
                .await,
        );
        self.mock_inspect_external_secrets(key.cluster_id.clone(), None, events)
            .await
    }
}

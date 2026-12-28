//! Round 1 operational, observability, Helm CLI/GitOps, security, intelligence, FinOps,
//! plugin, preset, AI/ACP, and MCP handlers for [`RealCoreBackend`].

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clustivo_analysis::{
    DEFAULT_TLS_EXPIRY_WARN_DAYS, SanitizerOptions, TopologyOptions,
    analyze_attack_paths_with_scope, analyze_autoscaling_raw, analyze_cloud_iam, analyze_cnpg_raw,
    analyze_device_resources_raw, analyze_external_secrets_raw, analyze_openeverest_raw,
    analyze_webhook_objects_with_context, assess_drain_pdb_risks, build_change_timeline,
    build_correlated_incidents, build_node_topology, build_rbac_subject_tree, build_topology,
    compute_pod_startup_waterfall, compute_pvc_disk_usage, compute_reachability,
    compute_rightsizing_recommendations, compute_yaml_blame, correlate_timeline,
    default_pod_security_policy_pack, detect_local_dev_clusters, detect_operators,
    diff_cluster_snapshots, evaluate_policy_pack, export_sarif_2_1_0_string,
    extract_workload_idp_cards, global_search_snapshots, inspect_cluster_api, inspect_federation,
    inspect_pipelines, inspect_tls_certs, lint_helm_template_sources, lint_kustomization_yaml,
    lint_rendered_manifests, list_yaml_templates, parse_falco_event_json,
    parse_policy_reports_in_namespace, parse_tetragon_event_json, run_jsonpath_query,
    run_sanitizer_with_options, scan_orphaned_resources_with_verified_crds, scan_upgrade_readiness,
};
use clustivo_helm::{
    FluxExtendedInputs, HelmChartOptions, HelmCli, LocalDriftOptions, VersionSkewLevel,
    argo_rollout_action_patch, argocd_refresh_patch, argocd_sync_patch, argocd_terminate_patch,
    build_argo_cd_dashboard_report, build_flux_dashboard_report_full, build_gitops_fleet_matrix,
    compute_local_drift, detect_version_skew, extract_flux_source_ref, flux_force_at_patch,
    flux_reconcile_patch, flux_suspend_patch_at,
    parse_yaml_documents as parse_drift_yaml_documents, render_local_manifests,
    render_template_preview,
};
use clustivo_k8s::codec::json_to_yaml;
use clustivo_k8s::metrics::{
    ExternalPrometheusClientCert, promql_cpu_cfs_throttling, promql_oom_kills,
};
use clustivo_k8s::{
    ArgoCdRawSnapshot, AutoScalingRawSnapshot, CnpgRawSnapshot, DraRawSnapshot, EsoRawSnapshot,
    FluxRawSnapshot, OpenEverestRawSnapshot, RuntimeSecurityPodKind, apply_pod_resize,
    fetch_argocd_resources, fetch_autoscaling_resources, fetch_capi_resources,
    fetch_cnpg_resources, fetch_dra_resources, fetch_eso_resources, fetch_federation_resources,
    fetch_flux_resources_with_discovery, fetch_openeverest_resources, fetch_pipeline_resources,
    fetch_policy_reports, fetch_prometheus_volume_stats, fetch_runtime_security_resources,
    find_runtime_security_pods, preview_pod_resize, query_hubble_l7_metrics,
    update_pvc_volume_attributes_class,
};
use clustivo_platform::process::resolve_login_shell_path;
use clustivo_platform::{
    AliasesFile, CLUSTIVO_KEYCHAIN_SERVICE, KeymapsFile, LATEST_SCHEMA_VERSION, PromQlFile,
    clear_persisted_log_file, current_build_target, current_git_sha, current_session_id,
    global_breadcrumbs, global_diagnostic_ring, load_aliases_or_default, load_keymaps_or_default,
    load_logs_cleared_after, load_policies_or_default, load_promql_snippets_or_default,
    open_local_file_in_os, parse_ssh_config_hosts, read_bounded_local_file,
    read_recent_log_files_after, save_aliases_atomic, save_config_atomic, save_keymaps_atomic,
    save_promql_snippets_atomic, validate_external_url, write_orphan_backup_bundle,
};
use clustivo_terminal::{LocalPtyConfig, strip_and_parse_ansi};
use clustivo_types::{
    AiEvent, AiSessionId, AppError, AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin,
    AppErrorSeverity, AppErrorSource, AppProject, ArgoRolloutAction, ArgoSyncOptions,
    AuditHistoryItem, BreakGlassDuration, CloudProviderKind, ClusterId, ClusterSnapshot,
    ClusterWorkspaceDef, ConfigSnapshotMeta, CoreCommand, CoreEvent, DiagnosticBreadcrumb,
    DiagnosticBundleSummary, DiagnosticExportFormat, DiscoveredCloudCluster, DrainOptions,
    DrainReport, EphemeralContainerSpec, ErrorKind, ExternalPrometheusConfig, GitOpsPrRequest,
    GitOpsTool, GlobalSearchQuery, HelmChartSearchHit, HelmInstallSpec, HelmRepoEntry,
    HelmUpgradeSpec, HttpBenchmarkSpec, HubbleFlowBatch, HubbleStreamFilter, KeymapBinding,
    KubeletNodeStats, LocalClusterActionKind, LocalClusterActionSpec, LocalClusterProvider,
    LocalManifestSourceKind, LogChunk, LogStreamId, LogStreamSpec, LogTarget, MetricUnit,
    NodeTaintLabelPatch, ObjectKey, OrphanDeleteResult, PodContainerResizeSpec, PortForwardId,
    PortForwardSpec, PromQlQuerySpec, PrometheusAuthKind, RedactedSecret, ResourceCategory,
    ResourceKindRef, ResourceRecord, ResourceUid, RuntimeSecurityAlert, RuntimeSecuritySource,
    SavedPromQlSnippet, SecretPatchEntry, SweepAllFilter, SyncConflictResolution,
    TeamSyncBackendKind, TeamSyncConfig, TeamSyncStatusReport, TemplatePreviewReport,
    TemplatePreviewRequest, TerminalSessionId, TerminalSize, TrafficInterceptSpec,
    WasmExtensionInstallSpec, WasmHostDispatchRequest, WebServerConfig,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::{
    EphemeralMcpConfigGuard, attach_confirmation_name, discover_ai_agents, outcome_to_events,
    run_ai_prompt_with_options,
};
use crate::cloud_wizards::{discover_cloud_clusters, import_cloud_cluster_non_destructive};
use crate::diagnostics::{
    ClustivoDiagnosticEnv, describe_filter_summary, format_bundle_json_with_extras,
    format_bundle_markdown_with_extras, merge_error_log_sources, redact_diagnostic_text,
    save_diagnostic_report_to_dir, save_diagnostic_report_to_path,
};
use crate::gitops_pr::{execute_gitops_pr, orchestrate_optimization_plan};
use crate::hubble_bridge::HubbleBridgeHandle;
use crate::k8s_ro_proxy::{ClusterSessionUpstream, K8sReadOnlyProxyConfig, K8sReadOnlyProxyHandle};
use crate::local_clusters::{
    probe_local_cluster_providers, run_local_cluster_action_with_host_kubeconfig,
};
use crate::opencost::{
    IN_CLUSTER_OPENCOST_CANDIDATES, build_k8s_service_proxy_opencost_path,
    fetch_opencost_allocations, parse_k8s_proxy_opencost_response,
};
use crate::plugins::{
    DEFAULT_PLUGIN_TIMEOUT, PluginContext, execute_plugin_action, load_plugins_with_builtins,
};
use crate::presets::{export_workspace_preset, import_workspace_preset};
use crate::real::RealCoreBackend;
use crate::real_helpers::{
    RealMcpDataSource, build_helm_cli_scope, build_local_pty_env_and_path,
    collect_gitops_apps_from_snapshot, compute_node_cfs_throttled_percent, convert_node_topology,
    current_epoch_ms, decoded_secret_entries_to_event_fields, ensure_record_json,
    extract_all_snapshot_manifests, extract_snapshot_objects_of_kind, format_rfc3339_utc,
    label_prom_series, load_sanitizer_suppressions, normalize_keymap_bindings,
    redact_snapshot_for_storage, resolve_user_home_dir,
    secret_entries_to_base64_updates_and_removals,
};
use crate::runtime_sec::{FALCO_WEBHOOK_BIND_ADDR, build_runtime_security_report};
use crate::safety::{MutationAction, REDACTED_MARKER, SafetyGuard};
use crate::security::{extract_trivy_operator_reports, run_trivy_cli_scan_with_mode};
use crate::team_sync::{
    list_team_sync_spaces, preview_team_sync_diff, pull_team_sync_space, push_team_sync_space,
    resolve_team_sync_conflict, store_team_sync_secrets,
};
use crate::traffic_intercept::{
    preview_traffic_intercept, probe_traffic_intercept_tools, write_temp_intercept_config,
};
use crate::wasm_registry::{
    dispatch_wasm_extension_readonly, install_wasm_extension, list_wasm_extension_summaries,
    remove_wasm_extension, set_wasm_extension_enabled,
};

fn is_remote_helm_chart_ref(chart_ref: &str) -> bool {
    let trimmed = chart_ref.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("oci://")
    {
        return true;
    }
    if trimmed.starts_with('.')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
        || Path::new(trimmed).exists()
    {
        return false;
    }
    trimmed.contains('/')
}

impl RealCoreBackend {
    pub(crate) async fn handle_sweep_all_resources(
        &self,
        filter: SweepAllFilter,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let result = self.pool.sweep_all_resources(&filter).await?;
        drop(events.send(CoreEvent::SweepAllResourcesReady(result)).await);
        Ok(())
    }

    pub(crate) async fn handle_run_jsonpath_query(
        &self,
        cluster_id: ClusterId,
        kind: ResourceKindRef,
        namespace: Option<String>,
        expression: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let rows: Vec<_> = snap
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

    pub(crate) async fn handle_rollout_pause(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.pool.rollout_pause(key).await?;
        let summary = format!("Paused rollout for {}", key.display_qualified());
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "rollout_pause".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_rollout_resume(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.pool.rollout_resume(key).await?;
        let summary = format!("Resumed rollout for {}", key.display_qualified());
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "rollout_resume".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_rollout_rollback(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        to_revision: Option<u32>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let target_rev = self.pool.rollout_rollback(key, to_revision).await?;
        let summary = format!(
            "Rolled back {} to revision {target_rev}",
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "rollout_rollback".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_trigger_cronjob(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let job_name = self.pool.trigger_cronjob(key).await?;
        let summary = format!(
            "Triggered Job `{job_name}` from CronJob {}",
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "trigger_cronjob".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_suspend_job_or_cronjob(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        suspend: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let applied = self.pool.suspend_job_or_cronjob(key, suspend).await?;
        let summary = format!(
            "{} {}",
            if applied { "Suspended" } else { "Resumed" },
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "suspend_job_or_cronjob".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_evict_pod(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        grace_period_seconds: Option<i64>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.pool.evict_pod(key, grace_period_seconds).await?;
        let summary = format!("Evicted Pod {}", key.display_qualified());
        drop(self.audit_mutation_async(cmd, &summary).await);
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

    pub(crate) async fn handle_resize_pvc(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        new_size: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let applied = self.pool.resize_pvc(key, new_size).await?;
        let summary = format!("Resized PVC {} to {applied}", key.display_qualified());
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "resize_pvc".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_set_default_ingress_class(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.pool.set_default_ingress_class(key).await?;
        let summary = format!("Set IngressClass `{}` as cluster default", key.name);
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "set_default_ingress_class".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_patch_secret_data_cmd(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        entries: &[SecretPatchEntry],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (updates_b64, remove_keys) = secret_entries_to_base64_updates_and_removals(entries)?;
        let decoded_entries = self
            .pool
            .patch_secret_data_raw(key, &updates_b64, &remove_keys)
            .await?;
        let (decoded_keys, raw_base64, binary_keys) =
            decoded_secret_entries_to_event_fields(&decoded_entries);
        let summary = format!(
            "Updated Secret {} ({} updated, {} removed)",
            key.display_qualified(),
            updates_b64.len(),
            remove_keys.len()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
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

    pub(crate) async fn handle_cordon_node_cmd(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
        cordon: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if cordon {
            self.cordon_node(cluster_id, node_name).await?;
        } else {
            self.uncordon_node(cluster_id, node_name).await?;
        }
        let summary = if cordon {
            format!("Cordoned Node `{node_name}`")
        } else {
            format!("Uncordoned Node `{node_name}`")
        };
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

    pub(crate) async fn handle_drain_node_cmd(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
        options: &DrainOptions,
        confirmation_name: Option<&str>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(cluster_id);
        let risks = assess_drain_pdb_risks(&snap, node_name);
        if options.dry_run {
            // Combine live `pool.drain_node(dry_run=true)` (`evicted_pods`) with static
            // `assess_drain_pdb_risks` so Drain Preview shows real evictable pods (`T3-32`).
            let mut report = match self.pool.drain_node(cluster_id, node_name, options).await {
                Ok(live_report) => live_report,
                Err(_) => DrainReport {
                    node_name: node_name.to_owned(),
                    cordoned: false,
                    evicted_pods: Vec::new(),
                    skipped_pods: Vec::new(),
                    pdb_blocked_pods: Vec::new(),
                    risks: Vec::new(),
                    dry_run: true,
                },
            };
            for r in &risks {
                if r.pdb_name.is_some() {
                    let pod_ref = format!("{}/{}", r.namespace, r.pod_name);
                    if !report.pdb_blocked_pods.contains(&pod_ref) {
                        report.pdb_blocked_pods.push(pod_ref);
                    }
                }
            }
            report.risks = risks;
            report.dry_run = true;
            drop(events.send(CoreEvent::DrainCompleted(report)).await);
            return Ok(());
        }

        let mut report = self
            .drain_node(cluster_id, node_name, options, confirmation_name)
            .await?;
        report.risks = risks;
        let summary = format!(
            "Drained Node `{node_name}` (evicted={}, skipped={}, pdb_blocked={})",
            report.evicted_pods.len(),
            report.skipped_pods.len(),
            report.pdb_blocked_pods.len()
        );
        drop(events.send(CoreEvent::DrainCompleted(report)).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "drain_node".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_patch_node_taints_labels_cmd(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        node_name: &str,
        patch: &NodeTaintLabelPatch,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let before_yaml = self
            .cached_node_labels_taints_yaml(cluster_id, node_name)
            .unwrap_or_default();
        self.pool
            .patch_node_taints_labels(cluster_id, node_name, patch)
            .await?;
        let after_yaml = build_node_patch_after_yaml(&before_yaml, cluster_id, node_name, patch);
        let summary = format!(
            "Patched Node `{node_name}` (+{} labels, -{} labels, +{} taints, -{} taints)",
            patch.add_labels.len(),
            patch.remove_labels.len(),
            patch.add_taints.len(),
            patch.remove_taint_keys.len()
        );
        drop(
            self.audit_mutation_with_diff_async(
                cmd,
                &summary,
                Some(&before_yaml),
                Some(&after_yaml),
            )
            .await,
        );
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

    pub(crate) async fn handle_attach_ephemeral_container_cmd(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        spec: &EphemeralContainerSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let ns = key.namespace.as_deref().unwrap_or("default");
        let attached = self
            .pool
            .attach_ephemeral_container(
                &key.cluster_id,
                ns,
                &key.name,
                &spec.name,
                &spec.image,
                spec.target_container.as_deref(),
                &spec.command,
            )
            .await?;
        let summary = format!(
            "Attached ephemeral debug container `{attached}` ({}) to Pod {}",
            spec.image,
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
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

    pub(crate) async fn handle_list_container_files(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cmd = CoreCommand::ListContainerFiles {
            key: key.clone(),
            container: container.clone(),
            path: path.clone(),
        };
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(&key.cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            &cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(&cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }
        let entries = self
            .pool
            .list_container_files(&key, &container, &path)
            .await?;
        let summary = format!(
            "Listed {} container entries in {}:{path}",
            entries.len(),
            key.display_qualified()
        );
        drop(self.audit_mutation_async(&cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::ContainerFilesListed {
                    key: Box::new(key),
                    container,
                    path,
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_read_container_file(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        max_bytes: usize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cmd = CoreCommand::ReadContainerFile {
            key: key.clone(),
            container: container.clone(),
            path: path.clone(),
            max_bytes,
        };
        let cfg = self.config();
        let aliases = self.accepted_cluster_aliases(&key.cluster_id);
        let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            &cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(&cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }
        let content = self
            .pool
            .read_container_file(&key, &container, &path, max_bytes)
            .await?;
        let summary = format!(
            "Read {} bytes from {}:{path}",
            content.total_bytes,
            key.display_qualified()
        );
        drop(self.audit_mutation_async(&cmd, &summary).await);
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

    pub(crate) async fn handle_save_port_forward_preset(
        &self,
        spec: PortForwardSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let saved = tokio::task::spawn_blocking(move || {
            store.save_port_forward(&spec)?;
            store.list_port_forwards()
        })
        .await
        .map_err(|e| AppError::internal(format!("save_port_forward task failed: {e}")))??;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn handle_delete_port_forward_preset(
        &self,
        id: PortForwardId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let saved = tokio::task::spawn_blocking(move || {
            store.delete_port_forward(&id)?;
            store.list_port_forwards()
        })
        .await
        .map_err(|e| AppError::internal(format!("delete_port_forward task failed: {e}")))??;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn handle_load_saved_port_forwards(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let saved = tokio::task::spawn_blocking(move || store.list_port_forwards())
            .await
            .map_err(|e| AppError::internal(format!("load_port_forwards task failed: {e}")))??;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn handle_run_http_benchmark(
        &self,
        spec: HttpBenchmarkSpec,
        cancel: CancellationToken,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let res = self.pool.run_http_benchmark(&spec, cancel).await?;
        drop(events.send(CoreEvent::HttpBenchmarkCompleted(res)).await);
        Ok(())
    }

    pub(crate) async fn handle_build_change_timeline(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        since_epoch_ms: Option<i64>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let store = Arc::clone(self.store());
        let cid_bg = cluster_id.clone();
        let entries = tokio::task::spawn_blocking(move || {
            let live_entries = build_change_timeline(&snap, namespace.as_deref(), 60_000);
            if !live_entries.is_empty() {
                drop(store.upsert_timeline_events(&live_entries));
            }
            let persisted = store
                .list_timeline_events(&cid_bg, namespace.as_deref(), since_epoch_ms, 500)
                .unwrap_or_default();
            let base = if persisted.is_empty() {
                live_entries
                    .into_iter()
                    .filter(|e| since_epoch_ms.is_none_or(|s| e.timestamp_epoch_ms >= s))
                    .collect()
            } else {
                persisted
            };
            // Correlate failure entries with preceding rollout/config changes (`T3-31`, `F-11.8`).
            correlate_timeline(&base, 60_000, 300_000)
                .into_iter()
                .map(|item| {
                    let mut entry = item.entry;
                    if item.repeat_count > 1 {
                        entry.summary = format!("{} (x{})", entry.summary, item.repeat_count);
                    }
                    if let Some(note) = item.correlation_note {
                        entry.detail = Some(match entry.detail {
                            Some(existing) if !existing.trim().is_empty() => {
                                format!("{existing}\nCorrelation: {note}")
                            }
                            _ => note,
                        });
                    }
                    entry
                })
                .collect()
        })
        .await
        .map_err(|e| AppError::internal(format!("change timeline task failed: {e}")))?;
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

    pub(crate) async fn handle_build_node_topology(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let topo =
            tokio::task::spawn_blocking(move || convert_node_topology(build_node_topology(&snap)))
                .await
                .map_err(|e| AppError::internal(format!("node topology task failed: {e}")))?;
        drop(events.send(CoreEvent::NodeTopologyReady(topo)).await);
        Ok(())
    }

    pub(crate) async fn handle_load_audit_history(
        &self,
        cluster_id: Option<ClusterId>,
        limit: usize,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let rows = tokio::task::spawn_blocking(move || {
            store.list_audit_entries(cluster_id.as_ref(), limit.clamp(1, 1000))
        })
        .await
        .map_err(|e| AppError::internal(format!("audit history task failed: {e}")))??;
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

    pub(crate) async fn handle_save_config_snapshot(
        &self,
        cluster_id: ClusterId,
        label: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let raw_snap = self.snapshot_or_empty(&cluster_id);
        let store = Arc::clone(self.store());
        let meta = tokio::task::spawn_blocking(move || {
            let snap = redact_snapshot_for_storage(&raw_snap);
            let resource_count: usize = snap.resources_by_kind.values().map(|v| v.len()).sum();
            let now_ms = current_epoch_ms();
            let id = format!("snap-{}-{now_ms}", cluster_id.0);
            let meta = ConfigSnapshotMeta {
                id,
                cluster_id,
                label: if label.trim().is_empty() {
                    format!("snapshot-{now_ms}")
                } else {
                    label
                },
                resource_count,
                created_at_epoch_ms: now_ms,
            };
            let payload = serde_json::to_string(&snap)?;
            store.save_config_snapshot(&meta, &payload)?;
            Ok::<ConfigSnapshotMeta, AppError>(meta)
        })
        .await
        .map_err(|e| AppError::internal(format!("save_config_snapshot task failed: {e}")))??;
        drop(events.send(CoreEvent::ConfigSnapshotSaved(meta)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_config_snapshots(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let cid_bg = cluster_id.clone();
        let snapshots =
            tokio::task::spawn_blocking(move || store.list_config_snapshots(&cid_bg, 100))
                .await
                .map_err(|e| {
                    AppError::internal(format!("list_config_snapshots task failed: {e}"))
                })??;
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

    pub(crate) async fn handle_diff_config_snapshots(
        &self,
        left_id: String,
        right_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let diff = tokio::task::spawn_blocking(move || {
            let (left_meta, left_raw) = store.get_config_snapshot(&left_id)?.ok_or_else(|| {
                AppError::not_found(format!("config snapshot `{left_id}` not found"))
            })?;
            let (right_meta, right_raw) =
                store.get_config_snapshot(&right_id)?.ok_or_else(|| {
                    AppError::not_found(format!("config snapshot `{right_id}` not found"))
                })?;
            let left_snap: ClusterSnapshot = serde_json::from_str(&left_raw)?;
            let right_snap: ClusterSnapshot = serde_json::from_str(&right_raw)?;
            Ok::<_, AppError>(diff_cluster_snapshots(
                left_meta,
                &left_snap,
                right_meta,
                &right_snap,
            ))
        })
        .await
        .map_err(|e| AppError::internal(format!("diff_config_snapshots task failed: {e}")))??;
        drop(
            events
                .send(CoreEvent::ConfigSnapshotDiffReady(Box::new(diff)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_save_app_project(
        &self,
        mut project: AppProject,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        if project.created_at_epoch_ms == 0 {
            project.created_at_epoch_ms = now_ms;
        }
        project.updated_at_epoch_ms = now_ms;
        let store = Arc::clone(self.store());
        let projects = tokio::task::spawn_blocking(move || {
            store.upsert_app_project(&project)?;
            store.list_app_projects()
        })
        .await
        .map_err(|e| AppError::internal(format!("save_app_project task failed: {e}")))??;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_app_projects(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let projects = tokio::task::spawn_blocking(move || store.list_app_projects())
            .await
            .map_err(|e| AppError::internal(format!("list_app_projects task failed: {e}")))??;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn handle_delete_app_project(
        &self,
        project_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let projects = tokio::task::spawn_blocking(move || {
            store.delete_app_project(&project_id)?;
            store.list_app_projects()
        })
        .await
        .map_err(|e| AppError::internal(format!("delete_app_project task failed: {e}")))??;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    // --- Helm CLI & GitOps ---

    fn helm_cli_for_cluster(&self, cluster_id: Option<&ClusterId>) -> HelmCli {
        let cfg = self.config();
        let override_path = cluster_id
            .and_then(|cid| cfg.kube_binary_overrides.get(cid))
            .and_then(|ov| ov.helm_path.as_deref())
            .map(str::trim)
            .filter(|bin| !bin.is_empty())
            .map(PathBuf::from);
        self.cached_helm_cli(override_path)
    }

    pub(crate) async fn handle_helm_list_repos(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cli = self.helm_cli_for_cluster(None);
        let entries = cli.repo_list().await?;
        let mapped: Vec<HelmRepoEntry> = entries
            .into_iter()
            .map(|e| {
                let is_oci = e.url.starts_with("oci://");
                HelmRepoEntry {
                    name: e.name,
                    url: e.url,
                    is_oci,
                }
            })
            .collect();
        drop(events.send(CoreEvent::HelmReposListed(mapped)).await);
        Ok(())
    }

    pub(crate) async fn handle_helm_add_repo(
        &self,
        name: String,
        url: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        SafetyGuard::check_network_egress("Helm repo add", &self.config())?;
        let cli = self.helm_cli_for_cluster(None);
        let _ = cli.repo_add(&name, &url, true).await?;
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_add_repo".to_owned(),
                    summary: format!("Added Helm repo `{name}` ({url})"),
                })
                .await,
        );
        self.handle_helm_list_repos(events).await
    }

    pub(crate) async fn handle_helm_update_repos(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        SafetyGuard::check_network_egress("Helm repo update", &self.config())?;
        let cli = self.helm_cli_for_cluster(None);
        let out = cli.repo_update(None).await?;
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_update_repos".to_owned(),
                    summary: out.stdout.trim().to_owned(),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_helm_search_charts(
        &self,
        query: String,
        repo: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cli = self.helm_cli_for_cluster(None);
        let search_term = match repo.as_deref().filter(|r| !r.trim().is_empty()) {
            Some(r) if !query.contains('/') => format!("{r}/{query}"),
            _ => query.clone(),
        };
        let raw_hits = cli.search_repo(&search_term, false).await?;
        let hits: Vec<HelmChartSearchHit> = raw_hits
            .into_iter()
            .map(|h| {
                let (repo_name, chart_name) = match h.name.split_once('/') {
                    Some((r, c)) => (r.to_owned(), c.to_owned()),
                    None => (String::new(), h.name),
                };
                HelmChartSearchHit {
                    repo_name,
                    chart_name,
                    chart_version: h.version,
                    app_version: h.app_version,
                    description: h.description,
                }
            })
            .collect();
        drop(
            events
                .send(CoreEvent::HelmChartsSearched { query, hits })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_helm_fetch_chart_readme(
        &self,
        chart_ref: String,
        version: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cli = self.helm_cli_for_cluster(None);
        let readme = cli
            .show_chart_readme(&chart_ref, version.as_deref())
            .await?;
        drop(events.send(CoreEvent::HelmChartReadmeLoaded(readme)).await);
        Ok(())
    }

    pub(crate) async fn handle_helm_install_cmd(
        &self,
        cmd: &CoreCommand,
        spec: &HelmInstallSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        if is_remote_helm_chart_ref(&spec.chart_ref) {
            SafetyGuard::check_network_egress("Helm install from remote chart", &cfg)?;
        }
        let imp_spec = self
            .impersonation()
            .get(&spec.cluster_id)
            .and_then(|s| s.spec);
        let scope = build_helm_cli_scope(
            &cfg,
            &self.cached_catalog_entries(),
            &spec.cluster_id,
            &spec.namespace,
            imp_spec.as_ref(),
        );
        let opts = HelmChartOptions {
            version: spec.version.clone(),
            values_yaml: (!spec.values_yaml.trim().is_empty()).then(|| spec.values_yaml.clone()),
            create_namespace: spec.create_namespace,
            dry_run: spec.dry_run,
            ..HelmChartOptions::default()
        };
        let cli = self.helm_cli_for_cluster(Some(&spec.cluster_id));
        let out = cli
            .install(&scope, &spec.release_name, &spec.chart_ref, &opts)
            .await?;
        let summary = format!(
            "{} Helm release `{}/{}` from `{}`",
            if spec.dry_run {
                "Dry-run installed"
            } else {
                "Installed"
            },
            spec.namespace,
            spec.release_name,
            spec.chart_ref
        );
        if !spec.dry_run {
            drop(self.audit_mutation_async(cmd, &summary).await);
        } else {
            drop(
                events
                    .send(CoreEvent::DryRunResult {
                        cluster_id: spec.cluster_id.clone(),
                        ok: true,
                        diff_left: String::new(),
                        diff_right: SafetyGuard::redact_yaml_secrets(&out.stdout),
                        warnings: Vec::new(),
                        error: None,
                    })
                    .await,
            );
        }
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

    pub(crate) async fn handle_helm_upgrade_cmd(
        &self,
        cmd: &CoreCommand,
        spec: &HelmUpgradeSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        if is_remote_helm_chart_ref(&spec.chart_ref) {
            SafetyGuard::check_network_egress("Helm upgrade from remote chart", &cfg)?;
        }
        let imp_spec = self
            .impersonation()
            .get(&spec.cluster_id)
            .and_then(|s| s.spec);
        let scope = build_helm_cli_scope(
            &cfg,
            &self.cached_catalog_entries(),
            &spec.cluster_id,
            &spec.namespace,
            imp_spec.as_ref(),
        );
        let opts = HelmChartOptions {
            version: spec.version.clone(),
            values_yaml: (!spec.values_yaml.trim().is_empty()).then(|| spec.values_yaml.clone()),
            atomic: spec.atomic,
            dry_run: spec.dry_run,
            ..HelmChartOptions::default()
        };
        let cli = self.helm_cli_for_cluster(Some(&spec.cluster_id));
        let out = cli
            .upgrade(&scope, &spec.release_name, &spec.chart_ref, &opts)
            .await?;
        let summary = format!(
            "{} Helm release `{}/{}` to `{}`",
            if spec.dry_run {
                "Dry-run upgraded"
            } else {
                "Upgraded"
            },
            spec.namespace,
            spec.release_name,
            spec.chart_ref
        );
        if !spec.dry_run {
            drop(self.audit_mutation_async(cmd, &summary).await);
        } else {
            drop(
                events
                    .send(CoreEvent::DryRunResult {
                        cluster_id: spec.cluster_id.clone(),
                        ok: true,
                        diff_left: String::new(),
                        diff_right: SafetyGuard::redact_yaml_secrets(&out.stdout),
                        warnings: Vec::new(),
                        error: None,
                    })
                    .await,
            );
        }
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

    pub(crate) async fn handle_helm_rollback_cmd(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        release_name: &str,
        revision: u32,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let imp_spec = self.impersonation().get(cluster_id).and_then(|s| s.spec);
        let scope = build_helm_cli_scope(
            &self.config(),
            &self.cached_catalog_entries(),
            cluster_id,
            namespace,
            imp_spec.as_ref(),
        );
        let _ = self
            .helm_rollback(cluster_id, &scope, release_name, revision)
            .await?;
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_rollback".to_owned(),
                    summary: format!(
                        "Rolled back Helm release `{namespace}/{release_name}` to rev {revision}"
                    ),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_helm_uninstall_cmd(
        &self,
        cluster_id: &ClusterId,
        namespace: &str,
        release_name: &str,
        keep_history: bool,
        confirmation_name: Option<&str>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let imp_spec = self.impersonation().get(cluster_id).and_then(|s| s.spec);
        let scope = build_helm_cli_scope(
            &self.config(),
            &self.cached_catalog_entries(),
            cluster_id,
            namespace,
            imp_spec.as_ref(),
        );
        let _ = self
            .helm_uninstall(
                cluster_id,
                &scope,
                release_name,
                keep_history,
                confirmation_name,
            )
            .await?;
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "helm_uninstall".to_owned(),
                    summary: format!("Uninstalled Helm release `{namespace}/{release_name}`"),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_helm_template_dry_run(
        &self,
        release_name: String,
        namespace: String,
        chart_ref: String,
        values_yaml: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if is_remote_helm_chart_ref(&chart_ref) {
            SafetyGuard::check_network_egress(
                "Helm template dry-run from remote chart",
                &self.config(),
            )?;
        }
        let cli = self.helm_cli_for_cluster(None);
        let scope = clustivo_helm::HelmCliScope {
            namespace: (!namespace.is_empty()).then_some(namespace),
            ..clustivo_helm::HelmCliScope::default()
        };
        let opts = HelmChartOptions {
            values_yaml: (!values_yaml.trim().is_empty()).then_some(values_yaml),
            dry_run: true,
            ..HelmChartOptions::default()
        };
        let mut res = cli
            .template_dry_run_result(&scope, &release_name, &chart_ref, &opts)
            .await?;
        res.rendered_yaml = SafetyGuard::redact_yaml_secrets(&res.rendered_yaml);
        drop(events.send(CoreEvent::HelmTemplateDryRunReady(res)).await);
        Ok(())
    }

    pub(crate) async fn handle_gitops_sync(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        options: &ArgoSyncOptions,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let patch = argocd_sync_patch(options, &[]);
        // Submit `operation.sync.dryRun = true` with K8s `dry_run = false` so the Argo CD
        // controller actually executes the dry-run sync and reports diff status (`BUG-08`).
        self.apply_gitops_patch_object(key, patch, false).await?;
        let summary = format!(
            "{} Argo CD Application {}",
            if options.dry_run {
                "Dry-run synced"
            } else {
                "Triggered sync on"
            },
            key.display_qualified()
        );
        if !options.dry_run {
            drop(self.audit_mutation_async(cmd, &summary).await);
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "gitops_sync".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_gitops_reconcile(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        tool: GitOpsTool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let patch = match tool {
            GitOpsTool::ArgoCd => argocd_refresh_patch(false),
            GitOpsTool::FluxKustomization
            | GitOpsTool::FluxHelmRelease
            | GitOpsTool::FluxSource
            | GitOpsTool::FluxResourceSet
            | GitOpsTool::FluxImageAutomation => flux_reconcile_patch(&now_rfc3339),
        };
        self.apply_gitops_patch_object(key, patch, false).await?;
        let summary = format!("Triggered GitOps reconcile on {}", key.display_qualified());
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "gitops_reconcile".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_gitops_suspend(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        tool: GitOpsTool,
        suspend: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let patch = match tool {
            GitOpsTool::ArgoCd => {
                // Only toggle `spec.syncPolicy.automated` so `syncOptions` & `retry` survive (`BUG-08`).
                json!({
                    "spec": {
                        "syncPolicy": {
                            "automated": if suspend { Value::Null } else { json!({}) }
                        }
                    }
                })
            }
            GitOpsTool::FluxKustomization
            | GitOpsTool::FluxHelmRelease
            | GitOpsTool::FluxSource
            | GitOpsTool::FluxResourceSet
            | GitOpsTool::FluxImageAutomation => flux_suspend_patch_at(suspend, &now_rfc3339),
        };
        self.apply_gitops_patch_object(key, patch, false).await?;
        let summary = format!(
            "{} GitOps resource {}",
            if suspend { "Suspended" } else { "Resumed" },
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "gitops_suspend".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn apply_gitops_patch_object(
        &self,
        key: &ObjectKey,
        patch_body: Value,
        dry_run: bool,
    ) -> Result<(), AppError> {
        // Use RFC 7396 JSON Merge Patch directly (`T3-20`, `F-12.3`, `F-12.4`) instead of SSA.
        let _ = self
            .pool
            .merge_patch_object(key, patch_body, dry_run)
            .await?;
        Ok(())
    }

    pub(crate) async fn handle_build_gitops_fleet_matrix(
        &self,
        cluster_ids: Vec<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snaps = self.collect_snapshots(&cluster_ids);
        let mut apps = Vec::new();
        for snap in &snaps {
            apps.extend(collect_gitops_apps_from_snapshot(snap));
        }
        let matrix = build_gitops_fleet_matrix(&apps);
        drop(events.send(CoreEvent::GitOpsFleetMatrixReady(matrix)).await);
        Ok(())
    }

    // --- Observability, Intelligence, Security, OpenAPI, Templates & FinOps ---

    /// Loads saved PromQL snippets from `promql.toml` (`T3-18`, `F-10.7`).
    pub fn load_promql_snippets(&self) -> Result<Vec<SavedPromQlSnippet>, AppError> {
        Ok(load_promql_snippets_or_default(&self.paths())?.snippets)
    }

    /// Saves PromQL snippets atomically to `promql.toml` (`T3-18`, `F-10.7`).
    pub fn save_promql_snippets(&self, snippets: Vec<SavedPromQlSnippet>) -> Result<(), AppError> {
        save_promql_snippets_atomic(&self.paths(), &PromQlFile { snippets })
    }

    pub(crate) async fn handle_load_promql_snippets(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let snippets = tokio::task::spawn_blocking(move || {
            load_promql_snippets_or_default(&paths).map(|f| f.snippets)
        })
        .await
        .map_err(|e| AppError::internal(format!("load_promql_snippets task failed: {e}")))??;
        drop(events.send(CoreEvent::PromQlSnippetsLoaded(snippets)).await);
        Ok(())
    }

    pub(crate) async fn handle_save_promql_snippets(
        &self,
        snippets: Vec<SavedPromQlSnippet>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let to_save = snippets.clone();
        tokio::task::spawn_blocking(move || {
            save_promql_snippets_atomic(&paths, &PromQlFile { snippets: to_save })
        })
        .await
        .map_err(|e| AppError::internal(format!("save_promql_snippets task failed: {e}")))??;
        drop(events.send(CoreEvent::PromQlSnippetsLoaded(snippets)).await);
        Ok(())
    }

    pub(crate) async fn handle_run_promql_query(
        &self,
        mut spec: PromQlQuerySpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        // Resolve saved snippet name/id from `promql.toml` when query starts with `@` (`T3-18`).
        let mut unit = MetricUnit::Raw;
        if let Some(snippet_ref) = spec.query.trim().strip_prefix('@') {
            let paths = self.paths();
            let wanted = snippet_ref.trim().to_owned();
            if let Ok(Ok(file)) =
                tokio::task::spawn_blocking(move || load_promql_snippets_or_default(&paths)).await
                && let Some(found) = file
                    .snippets
                    .into_iter()
                    .find(|s| s.id == wanted || s.name.eq_ignore_ascii_case(&wanted))
            {
                spec.query = found.query;
                unit = found.unit;
            }
        }
        let res = self.pool.run_promql_query(&spec, unit).await?;
        drop(events.send(CoreEvent::PromQlQueryReady(res)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_prometheus_alerts(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let alerts = self.pool.list_prometheus_alerts(&cluster_id).await?;
        drop(
            events
                .send(CoreEvent::PrometheusAlertsReady { cluster_id, alerts })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_fetch_kubelet_node_stats(
        &self,
        cluster_id: ClusterId,
        node_name: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        // Ensure cluster session exists (surfaces genuine unknown/disconnected cluster errors).
        let _ = self.pool.session(&cluster_id)?;

        let mut stats = match self
            .pool
            .fetch_kubelet_node_stats(&cluster_id, &node_name)
            .await
        {
            Ok(stats) => stats,
            Err(err)
                if matches!(
                    err.kind,
                    ErrorKind::Forbidden
                        | ErrorKind::NotFound
                        | ErrorKind::Network
                        | ErrorKind::Unsupported
                        | ErrorKind::Auth
                ) =>
            {
                let reason = match err.kind {
                    ErrorKind::Forbidden => "RBAC denied (nodes/proxy GET)".to_owned(),
                    ErrorKind::NotFound => "Kubelet stats endpoint unavailable".to_owned(),
                    _ => "Kubelet stats proxy unavailable".to_owned(),
                };
                tracing::debug!(
                    cluster = %cluster_id,
                    node = %node_name,
                    kind = ?err.kind,
                    "kubelet stats/summary unavailable; falling back to Node ephemeral-storage"
                );
                let fallback = KubeletNodeStats {
                    cluster_id,
                    node_name,
                    stats_unavailable_reason: Some(reason),
                    collected_at_epoch_ms: crate::real_helpers::current_epoch_ms(),
                    ..KubeletNodeStats::default()
                };
                drop(
                    events
                        .send(CoreEvent::KubeletNodeStatsReady(Box::new(fallback)))
                        .await,
                );
                return Ok(());
            }
            Err(err) => return Err(err),
        };

        let snap = self.snapshot_or_empty(&cluster_id);
        let mut extra_series = Vec::new();

        // Gracefully enrich with live CFS throttling %, OOMKill wall, and DCGM GPU telemetry
        // when Prometheus / DCGM is present, keeping `None` silently when unavailable (`F-10.5`, `F-04.4`).
        if let Ok(session) = self.pool.session(&cluster_id) {
            if let Some(ext) = session.external_prometheus() {
                let cfs_query = promql_cpu_cfs_throttling(None, None);
                let oom_query = promql_oom_kills(None, None);
                let (cfs_res, oom_res) = tokio::join!(
                    ext.query_instant(&cfs_query, MetricUnit::Percent),
                    ext.query_instant(&oom_query, MetricUnit::CountPerSec),
                );
                if let Ok(cfs_series) = cfs_res {
                    stats.cpu_cfs_throttled_percent =
                        compute_node_cfs_throttled_percent(&snap, &node_name, &cfs_series);
                    extra_series.extend(label_prom_series(cfs_series, "cpu_cfs_throttled_percent"));
                }
                if let Ok(oom_series) = oom_res {
                    extra_series.extend(label_prom_series(oom_series, "oom_kills"));
                }
            } else {
                let prom_cfg = session.prometheus_config();
                if let Ok(Some(svc)) = session
                    .metrics
                    .discover_prometheus_service(&session.effective_client(), prom_cfg.as_ref())
                    .await
                    && let Ok(cfs_oom) = session
                        .metrics
                        .query_cfs_throttling_and_oom(&session.effective_client(), &svc, None, None)
                        .await
                {
                    stats.cpu_cfs_throttled_percent = compute_node_cfs_throttled_percent(
                        &snap,
                        &node_name,
                        &cfs_oom.cfs_throttling,
                    );
                    extra_series.extend(label_prom_series(
                        cfs_oom.cfs_throttling,
                        "cpu_cfs_throttled_percent",
                    ));
                    extra_series.extend(label_prom_series(cfs_oom.oom_kills, "oom_kills"));
                }
            }

            if let Ok(dcgm) = self
                .pool
                .query_dcgm_gpu_utilization(&cluster_id, Some(&node_name), None, None)
                .await
            {
                extra_series.extend(label_prom_series(
                    dcgm.gpu_utilization,
                    "dcgm_gpu_utilization_percent",
                ));
                extra_series.extend(label_prom_series(
                    dcgm.fb_used_bytes,
                    "dcgm_gpu_fb_used_bytes",
                ));
                extra_series.extend(label_prom_series(
                    dcgm.fb_free_bytes,
                    "dcgm_gpu_fb_free_bytes",
                ));
            }
        }

        drop(
            events
                .send(CoreEvent::KubeletNodeStatsReady(Box::new(stats)))
                .await,
        );

        if !extra_series.is_empty() {
            let merged = self.merge_and_store_metrics(&cluster_id, extra_series);
            drop(
                events
                    .send(CoreEvent::MetricsUpdated {
                        cluster_id,
                        series: merged,
                    })
                    .await,
            );
        }
        Ok(())
    }

    pub(crate) async fn handle_configure_external_prometheus(
        &self,
        cluster_id: ClusterId,
        mut prom_config: ExternalPrometheusConfig,
        secret_token: Option<clustivo_types::RedactedSecret>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        // Store any secret token strictly in OS Keychain via `spawn_blocking` (`CONC-14`).
        let effective_token = if let Some(tok) = secret_token
            .map(clustivo_types::RedactedSecret::into_inner)
            .filter(|s| !s.is_empty())
        {
            let key_ref = prom_config
                .keychain_secret_ref
                .clone()
                .unwrap_or_else(|| format!("prom-token-{}", cluster_id.0));
            let keychain = Arc::clone(self.keychain());
            let key_ref_bg = key_ref.clone();
            let tok_bg = tok.clone();
            tokio::task::spawn_blocking(move || {
                keychain.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &key_ref_bg, &tok_bg)
            })
            .await
            .map_err(|e| AppError::internal(format!("keychain store task failed: {e}")))??;
            prom_config.keychain_secret_ref = Some(key_ref);
            Some(tok)
        } else if let Some(key_ref) = prom_config.keychain_secret_ref.clone() {
            let keychain = Arc::clone(self.keychain());
            tokio::task::spawn_blocking(move || {
                keychain
                    .get_secret(CLUSTIVO_KEYCHAIN_SERVICE, &key_ref)
                    .ok()
                    .flatten()
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };

        let (net_prof, proxy_secret) = self.resolve_network_profile_and_secret(&cluster_id).await;
        // Parse optional mTLS client certificate + key PEM when `auth_kind == ClientCert` (`T3-17`).
        let client_cert = if prom_config.auth_kind == PrometheusAuthKind::ClientCert {
            let tok_bg = effective_token.clone();
            tokio::task::spawn_blocking(move || parse_external_prom_client_cert(tok_bg.as_deref()))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let bearer_or_basic_token = if prom_config.auth_kind == PrometheusAuthKind::ClientCert {
            None
        } else {
            effective_token.as_deref()
        };
        if self.pool.session(&cluster_id).is_ok() {
            self.pool.configure_external_prometheus(
                &cluster_id,
                prom_config.clone(),
                bearer_or_basic_token,
                client_cert.as_ref(),
                net_prof.as_ref(),
                proxy_secret.as_deref(),
            )?;
        }

        // Persist non-secret Prometheus endpoint metadata into AppConfig without downgrading
        // inferred Production/read-only cluster defaults (`SEC-02`).
        let mut cfg = self.config();
        let entry = cfg.cluster_override_or_inferred_mut(&cluster_id);
        entry.prometheus = Some(clustivo_types::PrometheusConfig {
            service_namespace: None,
            service_name: None,
            service_port: None,
            external_url: Some(prom_config.external_url.clone()),
            tenant_org_id: prom_config.tenant_org_id.clone(),
            allow_insecure_http: prom_config.allow_insecure_http,
            ..clustivo_types::PrometheusConfig::default()
        });
        let paths = self.paths();
        let cfg_save = cfg.clone();
        tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
            .await
            .map_err(|e| AppError::internal(format!("save_config task failed: {e}")))??;
        self.replace_in_memory_config(cfg);

        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "configure_external_prometheus".to_owned(),
                    summary: format!(
                        "Configured external Prometheus `{}` for `{cluster_id}`",
                        prom_config.external_url
                    ),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_run_upgrade_readiness_scan(
        &self,
        cluster_id: ClusterId,
        target_version: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let report = tokio::task::spawn_blocking(move || {
            scan_upgrade_readiness(&snap, &target_version, current_epoch_ms())
        })
        .await
        .map_err(|e| AppError::internal(format!("upgrade readiness task failed: {e}")))?;
        drop(events.send(CoreEvent::UpgradeReadinessReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_inspect_tls_certs(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let certs = tokio::task::spawn_blocking(move || {
            inspect_tls_certs(
                &snap,
                namespace.as_deref(),
                current_epoch_ms(),
                DEFAULT_TLS_EXPIRY_WARN_DAYS,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("tls certs inspection task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::TlsCertsReady { cluster_id, certs })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_analyze_cloud_iam(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let report =
            tokio::task::spawn_blocking(move || analyze_cloud_iam(&snap, current_epoch_ms()))
                .await
                .map_err(|e| AppError::internal(format!("cloud IAM analysis task failed: {e}")))?;
        drop(events.send(CoreEvent::CloudIamReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_export_sa_kubeconfig(
        &self,
        cluster_id: ClusterId,
        namespace: String,
        service_account: String,
        expiration_seconds: u64,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let kubeconfig_yaml = self
            .pool
            .export_service_account_kubeconfig(
                &cluster_id,
                &namespace,
                &service_account,
                expiration_seconds,
            )
            .await?;
        let store = Arc::clone(self.store());
        let cid_bg = cluster_id.clone();
        let obj_ref = format!("ServiceAccount/{namespace}/{service_account}");
        let detail = format!(
            "Exported ServiceAccount kubeconfig (expiration_seconds={expiration_seconds}, token={REDACTED_MARKER})"
        );
        let now_ms = current_epoch_ms();
        let imp = self.impersonation().impersonated_as_label(&cluster_id);
        drop(
            tokio::task::spawn_blocking(move || {
                SafetyGuard::record_action_audit_with_impersonation(
                    &store,
                    &cid_bg,
                    MutationAction::ExportServiceAccountKubeconfig,
                    &obj_ref,
                    &detail,
                    now_ms,
                    imp.as_deref(),
                )
            })
            .await,
        );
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

    pub(crate) async fn handle_run_trivy_scan(
        &self,
        cluster_id: ClusterId,
        target_image: Option<String>,
        manifest_yaml: Option<String>,
        include_sbom: bool,
        skip_cve: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = run_trivy_cli_scan_with_mode(
            &cluster_id,
            target_image.as_deref(),
            manifest_yaml.as_deref(),
            include_sbom,
            skip_cve,
            None,
            current_epoch_ms(),
        )
        .await?;
        self.record_security_report(&cluster_id, report.clone());
        let reports = self.all_security_reports(&cluster_id, None);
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

    pub(crate) async fn handle_list_security_reports(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let reports = self.all_security_reports(&cluster_id, namespace.as_deref());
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

    pub(crate) async fn handle_run_custom_policy_pack(
        &self,
        cluster_id: ClusterId,
        pack_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let paths = self.paths();
        let report = tokio::task::spawn_blocking(move || {
            let builtin = default_pod_security_policy_pack();
            let normalized_id = normalize_policy_pack_id(&pack_id, &builtin.id).to_owned();
            let packs = load_policies_or_default(&paths)
                .map(|f| f.packs)
                .unwrap_or_default();
            let pack = packs
                .into_iter()
                .find(|p| p.id == normalized_id)
                .or_else(|| (normalized_id == builtin.id).then_some(builtin))
                .ok_or_else(|| AppError::not_found(format!("policy pack `{pack_id}` not found")))?;
            Ok::<_, AppError>(evaluate_policy_pack(&snap, &pack, current_epoch_ms()))
        })
        .await
        .map_err(|e| AppError::internal(format!("policy evaluation task failed: {e}")))??;
        drop(events.send(CoreEvent::PolicyEvaluationReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_export_sarif(
        &self,
        cluster_id: ClusterId,
        pack_id: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let store = Arc::clone(self.store());
        let paths = self.paths();
        let cid_bg = cluster_id.clone();
        let sarif_json = tokio::task::spawn_blocking(move || {
            let now_ms = current_epoch_ms();
            let (suppressed_rule_ids, suppressed_targets) =
                load_sanitizer_suppressions(&store, &cid_bg);
            let sanitizer = run_sanitizer_with_options(
                &snap,
                &SanitizerOptions {
                    now_epoch_ms: now_ms,
                    tls_expiry_warn_days: 30,
                    suppressed_rule_ids,
                    suppressed_targets,
                },
            );
            let builtin = default_pod_security_policy_pack();
            let normalized_wanted = pack_id
                .as_deref()
                .map(|id| normalize_policy_pack_id(id, &builtin.id).to_owned());
            let mut packs = load_policies_or_default(&paths)
                .map(|f| f.packs)
                .unwrap_or_default();
            if !packs.iter().any(|p| p.id == builtin.id) {
                packs.push(builtin);
            }
            let policy_reports: Vec<_> = packs
                .iter()
                .filter(|p| {
                    normalized_wanted
                        .as_deref()
                        .is_none_or(|wanted| p.id == wanted)
                })
                .map(|p| evaluate_policy_pack(&snap, p, now_ms))
                .collect();
            let refs: Vec<_> = policy_reports.iter().collect();
            export_sarif_2_1_0_string(Some(&sanitizer), &refs)
        })
        .await
        .map_err(|e| AppError::internal(format!("SARIF export task failed: {e}")))?;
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

    pub(crate) async fn handle_fetch_openapi_schema(
        &self,
        cluster_id: ClusterId,
        api_version: String,
        kind: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let doc = self
            .pool
            .fetch_openapi_schema(&cluster_id, &api_version, &kind)
            .await?;
        drop(events.send(CoreEvent::OpenApiSchemaReady(doc)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_yaml_templates(
        &self,
        cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let discovered = cluster_id.as_ref().and_then(|cid| {
            let snap = self.cached_snapshot(cid)?;
            (!snap.discovered_kinds.is_empty()).then_some(snap.discovered_kinds)
        });
        let templates = list_yaml_templates(discovered.as_deref());
        drop(events.send(CoreEvent::YamlTemplatesListed(templates)).await);
        Ok(())
    }

    pub(crate) async fn handle_compute_rightsizing(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let pricing = self.config().pricing;
        let recommendations = tokio::task::spawn_blocking(move || {
            let mut recs = compute_rightsizing_recommendations(&[&snap], &pricing);
            if let Some(ref ns) = namespace {
                recs.retain(|r| &r.namespace == ns);
            }
            recs
        })
        .await
        .map_err(|e| AppError::internal(format!("rightsizing task failed: {e}")))?;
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

    pub(crate) async fn handle_fetch_opencost_allocation(
        &self,
        cluster_id: ClusterId,
        window: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let cfg = self.config();

        // Auto-discover & probe in-cluster OpenCost / Kubecost Services via Kubernetes API
        // Service Proxy before falling back to external URL / local estimates (`T3-23`, `F-14.2`).
        if let Some(proxied) = self
            .probe_in_cluster_opencost_proxy(&cluster_id, &window, &snap)
            .await
            && !proxied.is_empty()
        {
            drop(
                events
                    .send(CoreEvent::OpenCostReady {
                        cluster_id,
                        allocations: proxied,
                    })
                    .await,
            );
            return Ok(());
        }

        let allocations =
            fetch_opencost_allocations(&cluster_id, &window, None, &snap, &cfg.pricing).await?;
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

    async fn probe_in_cluster_opencost_proxy(
        &self,
        cluster_id: &ClusterId,
        window: &str,
        snap: &ClusterSnapshot,
    ) -> Option<Vec<clustivo_types::OpenCostAllocation>> {
        // Verify cluster session exists before probing in-cluster OpenCost/Kubecost Services via
        // authenticated `kube::Client` (`BUG-15`, inheriting CA/mTLS/exec-plugin/proxy auth).
        if self.pool.session(cluster_id).is_err() {
            return None;
        }

        let svc_kind = ResourceKindRef::service();
        let cached_svcs: HashSet<(String, String)> =
            extract_snapshot_objects_of_kind(snap, "Service")
                .into_iter()
                .filter_map(|v| {
                    let name = v
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)?
                        .to_owned();
                    let ns = v
                        .pointer("/metadata/namespace")
                        .and_then(Value::as_str)
                        .unwrap_or("default")
                        .to_owned();
                    Some((ns, name))
                })
                .collect();

        for &(ns, svc_name, port, ep_path) in IN_CLUSTER_OPENCOST_CANDIDATES {
            let svc_exists = cached_svcs.contains(&(ns.to_owned(), svc_name.to_owned())) || {
                let svc_key = ObjectKey {
                    cluster_id: cluster_id.clone(),
                    kind: svc_kind.clone(),
                    namespace: Some(ns.to_owned()),
                    name: svc_name.to_owned(),
                    uid: ResourceUid::default(),
                };
                self.pool.fetch_resource_yaml(&svc_key, false).await.is_ok()
            };
            if !svc_exists {
                continue;
            }
            let Ok(proxy_path) =
                build_k8s_service_proxy_opencost_path(ns, svc_name, port, ep_path, window)
            else {
                continue;
            };
            if let Ok(body) = self.pool.proxy_http_get(cluster_id, &proxy_path).await
                && let Ok(parsed) =
                    parse_k8s_proxy_opencost_response(cluster_id, window, body.as_bytes())
                && !parsed.is_empty()
            {
                return Some(parsed);
            }
        }
        None
    }

    // --- Cloud Wizards, SSH Hosts, Local Dev, Plugins, Presets, AI & MCP ---

    pub(crate) async fn handle_discover_cloud_clusters(
        &self,
        provider: CloudProviderKind,
        region: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let existing: HashSet<String> = self
            .cached_catalog_entries()
            .into_iter()
            .map(|e| e.context_name)
            .collect();
        let clusters =
            discover_cloud_clusters(provider, region.as_deref(), &existing, None).await?;
        drop(
            events
                .send(CoreEvent::CloudClustersDiscovered { provider, clusters })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_import_cloud_cluster(
        &self,
        cluster: DiscoveredCloudCluster,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let imported_path =
            import_cloud_cluster_non_destructive(&cluster, &self.paths(), None).await?;
        let path_str = imported_path.display().to_string();
        let mut cfg = self.config();
        if !cfg.kubeconfig_paths.contains(&path_str) {
            cfg.kubeconfig_paths.push(path_str.clone());
            let paths = self.paths();
            let cfg_save = cfg.clone();
            tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
                .await
                .map_err(|e| AppError::internal(format!("save_config task failed: {e}")))??;
            self.replace_in_memory_config(cfg);
        }
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "import_cloud_cluster".to_owned(),
                    summary: format!(
                        "Imported `{}` non-destructively into `{path_str}`",
                        cluster.name
                    ),
                })
                .await,
        );
        self.handle_reload_kubeconfigs(events).await
    }

    pub(crate) async fn handle_list_ssh_config_hosts(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let hosts = tokio::task::spawn_blocking(|| {
            let home = resolve_user_home_dir();
            parse_ssh_config_hosts(&home)
        })
        .await
        .map_err(|e| AppError::internal(format!("ssh config parse task failed: {e}")))?;
        drop(events.send(CoreEvent::SshConfigHostsListed(hosts)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_local_dev_clusters(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let entries = self.cached_catalog_entries();
        let snap_map = self.snapshot_map_clone();
        let detected =
            tokio::task::spawn_blocking(move || detect_local_dev_clusters(&entries, &snap_map))
                .await
                .map_err(|e| {
                    AppError::internal(format!("local dev cluster detection task failed: {e}"))
                })?;
        drop(
            events
                .send(CoreEvent::LocalDevClustersListed(detected))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_run_plugin_action(
        &self,
        plugin_id: String,
        cluster_id: Option<ClusterId>,
        target: Option<ObjectKey>,
        container: Option<String>,
        confirmation_name: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        // Load user plugins merged with built-in fallbacks (`kubectl-neat`, `kubeshark-tap`, `T3-24`).
        let plugins = tokio::task::spawn_blocking(move || load_plugins_with_builtins(&paths))
            .await
            .map_err(|e| AppError::internal(format!("load_plugins task failed: {e}")))??;
        let def = plugins
            .into_iter()
            .find(|p| p.id == plugin_id)
            .ok_or_else(|| AppError::not_found(format!("plugin `{plugin_id}` not found")))?;
        let cfg = self.config();
        let effective_cid = cluster_id
            .clone()
            .or_else(|| target.as_ref().map(|k| k.cluster_id.clone()));
        let mut ctx = PluginContext::from_target(
            effective_cid.as_ref(),
            target.as_ref(),
            container.as_deref(),
        );
        if let Some(ref cid) = effective_cid
            && let Some(entry) = self
                .cached_catalog_entries()
                .into_iter()
                .find(|e| &e.cluster_id == cid)
        {
            ctx.context = Some(entry.context_name);
            ctx.kubeconfig_path = Some(PathBuf::from(entry.kubeconfig_path));
        }
        let is_break_glass_unlocked = effective_cid.as_ref().is_some_and(|cid| {
            !self.impersonation().is_forcing_read_only(cid)
                && self.break_glass().is_unlocked_at(cid, current_epoch_ms())
        });
        let result = execute_plugin_action(
            &def,
            &ctx,
            &cfg,
            effective_cid.as_ref(),
            confirmation_name.as_deref(),
            is_break_glass_unlocked,
            DEFAULT_PLUGIN_TIMEOUT,
        )
        .await?;
        if let Some(cid) = effective_cid {
            let store = Arc::clone(self.store());
            let obj_ref = format!("Plugin/{}", def.id);
            let detail = format!("Executed plugin `{}` (exit={})", def.name, result.exit_code);
            let now_ms = current_epoch_ms();
            let imp = self.impersonation().impersonated_as_label(&cid);
            drop(
                tokio::task::spawn_blocking(move || {
                    SafetyGuard::record_action_audit_with_impersonation(
                        &store,
                        &cid,
                        MutationAction::RunPlugin,
                        &obj_ref,
                        &detail,
                        now_ms,
                        imp.as_deref(),
                    )
                })
                .await,
            );
        }
        drop(events.send(CoreEvent::PluginActionCompleted(result)).await);
        Ok(())
    }

    pub(crate) async fn handle_export_workspace_preset(
        &self,
        name: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let paths = self.paths();
        let store = Arc::clone(self.store());
        let (bundle, toml_content) = tokio::task::spawn_blocking(move || {
            export_workspace_preset(&name, &cfg, &paths, &store, current_epoch_ms())
        })
        .await
        .map_err(|e| AppError::internal(format!("export_workspace_preset task failed: {e}")))??;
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

    pub(crate) async fn handle_import_workspace_preset(
        &self,
        toml_content: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let paths = self.paths();
        let store = Arc::clone(self.store());
        let (cfg, bundle, summary) = tokio::task::spawn_blocking(move || {
            let (bundle, summary) =
                import_workspace_preset(&toml_content, &mut cfg, &paths, &store, true)?;
            Ok::<_, AppError>((cfg, bundle, summary))
        })
        .await
        .map_err(|e| AppError::internal(format!("import_workspace_preset task failed: {e}")))??;
        self.replace_in_memory_config(cfg);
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

    pub(crate) async fn handle_list_ai_agents(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let agents = discover_ai_agents(&cfg.ai_config).await;
        drop(events.send(CoreEvent::AiAgentsListed(agents)).await);
        Ok(())
    }

    pub(crate) async fn handle_send_ai_prompt(
        &self,
        session_id: AiSessionId,
        agent_id: String,
        cluster_id: Option<ClusterId>,
        context_key: Option<ObjectKey>,
        prompt: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let effective_cid = cluster_id
            .clone()
            .or_else(|| context_key.as_ref().map(|k| k.cluster_id.clone()));
        let snapshot = effective_cid
            .as_ref()
            .and_then(|cid| self.cached_snapshot(cid));

        // 1. Prefer Read-Only Loopback K8s API Proxy (`127.0.0.1:0`) so CLI agents get real
        //    authenticated K8s access (EKS/GKE/OIDC/client-cert) with zero real credentials on
        //    disk and physical GET/HEAD/OPTIONS enforcement (`G1`).
        let mut ro_proxy_guard: Option<K8sReadOnlyProxyHandle> = None;
        let mut ro_proxy_used = false;
        let mut fallback_ephemeral_kc: Option<Arc<clustivo_terminal::EphemeralKubeconfigGuard>> =
            None;
        if let Some(ref cid) = effective_cid {
            let target_ns = context_key.as_ref().and_then(|k| k.namespace.clone());
            if cfg.ai_config.use_ro_proxy
                && let Ok(sess) = self.pool.session(cid)
            {
                let upstream = Arc::new(ClusterSessionUpstream::new(sess));
                if let Ok(handle) = K8sReadOnlyProxyHandle::start(
                    K8sReadOnlyProxyConfig {
                        cluster_id: cid.clone(),
                        default_namespace: target_ns.clone(),
                        allowed_namespaces: cfg.ai_config.allowed_namespaces.clone(),
                        io_timeout: None,
                        audit_sink: Some(self.ro_proxy_audit_sink()),
                    },
                    upstream,
                )
                .await
                {
                    ro_proxy_guard = Some(handle);
                    ro_proxy_used = true;
                }
            }
            if ro_proxy_guard.is_none() {
                if cfg.ai_config.use_ro_proxy {
                    return Err(AppError::internal(
                        "refusing to run AI prompt without read-only K8s proxy",
                    ));
                }
                // Hydrate full cluster auth (`token`, client certs, `exec` plugin) instead of
                // empty default auth (`G1`). Fails closed on error.
                fallback_ephemeral_kc = Some(
                    self.build_scoped_ephemeral_kubeconfig(cid, target_ns)
                        .await?,
                );
            }
        }
        let scoped_kc_ref = ro_proxy_guard
            .as_ref()
            .map(|h| h.kubeconfig_guard().as_ref())
            .or(fallback_ephemeral_kc.as_deref());

        // 2. Auto-wire ephemeral `--mcp-config` (`0o600`) when LocalMcpServer is running (`G3`).
        let mcp_guard = if cfg.ai_config.auto_mcp_config {
            let mcp_status = self.mcp_server().status();
            if mcp_status.running && mcp_status.port > 0 {
                self.mcp_server().active_auth_token().and_then(|tok| {
                    EphemeralMcpConfigGuard::for_http_mcp(mcp_status.port, &tok).ok()
                })
            } else {
                None
            }
        } else {
            None
        };

        // 3. Collect buffered pod logs & cluster environment label for DiagnosticBundle (`G4`).
        let recent_logs = match (&effective_cid, &context_key) {
            (Some(cid), Some(key)) if key.kind.kind.eq_ignore_ascii_case("Pod") => {
                if let Some(ref ns) = key.namespace {
                    let ds = RealMcpDataSource {
                        snapshots: self.snapshots_arc(),
                        logs: self.logs_arc(),
                        log_streams: self.log_streams_arc(),
                    };
                    crate::mcp::McpDataSource::get_recent_logs(&ds, cid, ns, &key.name)
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        let env_label = effective_cid
            .as_ref()
            .and_then(|cid| cfg.cluster_overrides.get(cid))
            .map(|ov| format!("{:?}", ov.environment));

        let res = run_ai_prompt_with_options(
            &session_id,
            &agent_id,
            &prompt,
            effective_cid.as_ref(),
            snapshot.as_ref(),
            context_key.as_ref(),
            &cfg.ai_config,
            Arc::clone(self.keychain()),
            scoped_kc_ref,
            mcp_guard.as_ref(),
            &recent_logs,
            env_label.as_deref(),
        )
        .await;

        if let Some(proxy) = ro_proxy_guard {
            proxy.stop_async().await;
        }
        if ro_proxy_used {
            let audit_summary = self.ro_proxy_audit_sink().snapshot();
            drop(
                events
                    .send(CoreEvent::AiRoProxyAuditUpdated(audit_summary))
                    .await,
            );
        }

        match res {
            Ok(outcome) => {
                for ev in outcome_to_events(&session_id, outcome, self.ai_approvals()) {
                    drop(events.send(CoreEvent::AiEvent(Box::new(ev))).await);
                }
                Ok(())
            }
            Err(err) => {
                drop(
                    events
                        .send(CoreEvent::AiEvent(Box::new(AiEvent::Error {
                            session_id,
                            message: err.message.clone(),
                        })))
                        .await,
                );
                Err(err)
            }
        }
    }

    pub(crate) async fn handle_approve_ai_action(
        &self,
        proposal_id: String,
        confirmation_name: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        // Peek first so failed SafetyGuard / Production confirmation never destroys the pending
        // proposal before the operator can retry (`BUG-19`).
        let mut pending = self.ai_approvals().get(&proposal_id).ok_or_else(|| {
            AppError::not_found(format!(
                "AI proposal `{proposal_id}` not found or already handled"
            ))
        })?;
        attach_confirmation_name(&mut pending, confirmation_name);

        let summary = if let Some(proposed_cmd) = pending.command {
            // Re-enforce SafetyGuard (RO locks + Break-Glass + Prod confirmation) BEFORE `take()`.
            let cfg = self.config();
            let aliases = proposed_cmd
                .target_cluster_id()
                .map(|cid| self.accepted_cluster_aliases(cid))
                .unwrap_or_default();
            let alias_refs: Vec<&str> = aliases.iter().map(String::as_str).collect();
            SafetyGuard::check_command_full(
                &proposed_cmd,
                &cfg,
                self.break_glass(),
                self.impersonation(),
                current_epoch_ms(),
                &alias_refs,
            )?;
            let _ = self.ai_approvals().take(&proposal_id);
            self.execute(proposed_cmd, events.clone(), cancel).await?;
            format!("Approved and executed `{}`", pending.proposal.title)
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

    pub(crate) async fn handle_deny_ai_action(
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

    pub(crate) async fn handle_start_mcp_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let ds = Arc::new(RealMcpDataSource {
            snapshots: self.snapshots_arc(),
            logs: self.logs_arc(),
            log_streams: self.log_streams_arc(),
        });
        let status = self.mcp_server().start(cfg.mcp_config, ds).await?;
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    pub(crate) async fn handle_stop_mcp_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let status = self.mcp_server().stop_async().await;
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    pub(crate) async fn handle_mcp_server_status(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let status = self.mcp_server().status();
        drop(events.send(CoreEvent::McpServerStatus(status)).await);
        Ok(())
    }

    // --- Round 2 Handlers: WASM Extensions, Keymaps, Traffic Overlay, Local Drift,
    //     Admission Webhooks, Ecosystem Operators & Persisted UI Workspace State ---

    pub(crate) async fn handle_list_wasm_extensions(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let cfg = self.config();
        let extensions =
            tokio::task::spawn_blocking(move || list_wasm_extension_summaries(&paths, &cfg))
                .await
                .map_err(|e| {
                    AppError::internal(format!("wasm extensions discovery task failed: {e}"))
                })?;
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_get_ephemeral_auth_token(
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
            "web" => self
                .web_server()
                .active_auth_token()
                .map(RedactedSecret::new),
            "falco" => self
                .falco_webhook()
                .active_auth_token()
                .map(RedactedSecret::new),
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

    pub(crate) async fn handle_load_aliases(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let file = tokio::task::spawn_blocking(move || load_aliases_or_default(&paths))
            .await
            .map_err(|e| AppError::internal(format!("load_aliases task failed: {e}")))??;
        drop(
            events
                .send(CoreEvent::AliasesLoaded {
                    global: file.aliases,
                    clusters: file.clusters,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_save_aliases(
        &self,
        aliases: BTreeMap<String, String>,
        cluster_aliases: BTreeMap<String, BTreeMap<String, String>>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let file = AliasesFile {
            aliases: aliases.clone(),
            clusters: cluster_aliases.clone(),
        };
        tokio::task::spawn_blocking(move || save_aliases_atomic(&paths, &file))
            .await
            .map_err(|e| AppError::internal(format!("save_aliases task failed: {e}")))??;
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

    pub(crate) async fn handle_save_keymaps(
        &self,
        bindings: Vec<KeymapBinding>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let normalized = normalize_keymap_bindings(bindings);
        let paths = self.paths();
        let store = Arc::clone(self.store());
        let to_save = normalized.clone();
        tokio::task::spawn_blocking(move || {
            save_keymaps_atomic(
                &paths,
                &KeymapsFile {
                    keymaps: to_save.clone(),
                },
            )?;
            let json_payload = serde_json::to_string(&to_save)?;
            store.set_kv_json("keymaps", &json_payload, current_epoch_ms())?;
            Ok::<(), AppError>(())
        })
        .await
        .map_err(|e| AppError::internal(format!("save_keymaps task failed: {e}")))??;
        drop(
            events
                .send(CoreEvent::KeymapsLoaded {
                    bindings: normalized,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_load_keymaps(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let store = Arc::clone(self.store());
        let bindings = tokio::task::spawn_blocking(move || {
            let file = load_keymaps_or_default(&paths)?;
            let bindings = if !file.keymaps.is_empty() {
                file.keymaps
            } else if let Some(raw) = store.get_kv_json("keymaps")? {
                serde_json::from_str::<Vec<KeymapBinding>>(&raw).unwrap_or_default()
            } else {
                Vec::new()
            };
            Ok::<Vec<KeymapBinding>, AppError>(bindings)
        })
        .await
        .map_err(|e| AppError::internal(format!("load_keymaps task failed: {e}")))??;
        drop(events.send(CoreEvent::KeymapsLoaded { bindings }).await);
        Ok(())
    }

    pub(crate) async fn handle_fetch_traffic_overlay(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _session = self.pool.session(&cluster_id)?;
        let edges = match self
            .pool
            .query_hubble_istio_edges(&cluster_id, namespace.as_deref())
            .await
        {
            Ok(edges) => edges,
            Err(err)
                if matches!(
                    err.kind,
                    clustivo_types::ErrorKind::NotFound | clustivo_types::ErrorKind::Unsupported
                ) =>
            {
                tracing::debug!(%err, "Hubble/Istio traffic overlay metrics unavailable on cluster");
                Vec::new()
            }
            Err(err) => return Err(err),
        };
        drop(
            events
                .send(CoreEvent::TrafficOverlayReady { cluster_id, edges })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_diff_local_manifests(
        &self,
        cluster_id: ClusterId,
        local_path: String,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed_path = local_path.trim();
        if trimmed_path.is_empty() {
            return Err(AppError::validation("local_path must not be empty"));
        }
        let cfg = self.config();
        let catalog_entries = self.cached_catalog_entries();
        let imp_spec = self.impersonation().get(&cluster_id).and_then(|s| s.spec);
        let mut opts = LocalDriftOptions {
            scope: build_helm_cli_scope(
                &cfg,
                &catalog_entries,
                &cluster_id,
                namespace.as_deref().unwrap_or(""),
                imp_spec.as_ref(),
            ),
            include_cluster_only: false,
            ..LocalDriftOptions::default()
        };
        if let Some(ov) = cfg.kube_binary_overrides.get(&cluster_id) {
            if let Some(ref helm) = ov.helm_path
                && !helm.trim().is_empty()
            {
                opts.helm_binary = PathBuf::from(helm.trim());
            }
            if let Some(ref kubectl) = ov.kubectl_path
                && !kubectl.trim().is_empty()
            {
                opts.kubectl_binary = PathBuf::from(kubectl.trim());
            }
        }

        let rendered = render_local_manifests(std::path::Path::new(trimmed_path), &opts)
            .await
            .map_err(|err| {
                AppError::internal(format!("failed rendering local manifests: {err}"))
            })?;

        let snap = self.snapshot_or_empty(&cluster_id);
        let mut live_manifests = extract_all_snapshot_manifests(&snap, namespace.as_deref());

        // If connected, fetch any rendered local manifest targets that aren't already cached in snapshot.
        if self.pool.session(&cluster_id).is_ok() {
            let mut present_keys: HashSet<(String, Option<String>, String)> = live_manifests
                .iter()
                .filter_map(|v| {
                    let kind = v.get("kind").and_then(Value::as_str)?.to_owned();
                    let name = v
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)?
                        .to_owned();
                    let ns = v
                        .pointer("/metadata/namespace")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    Some((kind, ns, name))
                })
                .collect();

            for (_, raw_yaml) in &rendered.documents {
                let Ok(docs) = parse_drift_yaml_documents(raw_yaml) else {
                    continue;
                };
                for doc in docs {
                    let Some(api_version) = doc.get("apiVersion").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(kind_name) = doc.get("kind").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(obj_name) = doc.pointer("/metadata/name").and_then(Value::as_str)
                    else {
                        continue;
                    };
                    let obj_ns = doc
                        .pointer("/metadata/namespace")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| namespace.clone());
                    let lookup_key = (kind_name.to_owned(), obj_ns.clone(), obj_name.to_owned());
                    if present_keys.contains(&lookup_key) {
                        continue;
                    }
                    let Some(kind_ref) = resolve_kind_ref_for_manifest(
                        &snap.discovered_kinds,
                        api_version,
                        kind_name,
                    ) else {
                        continue;
                    };
                    let key = ObjectKey {
                        cluster_id: cluster_id.clone(),
                        kind: kind_ref.clone(),
                        namespace: if kind_ref.namespaced {
                            obj_ns.clone().or_else(|| Some("default".to_owned()))
                        } else {
                            None
                        },
                        name: obj_name.to_owned(),
                        uid: ResourceUid::default(),
                    };
                    if let Ok((_, mut live_json)) = self.pool.fetch_resource_yaml(&key, false).await
                    {
                        if kind_name == "Secret" {
                            live_json = SafetyGuard::redact_json_secrets(&live_json);
                        }
                        present_keys.insert(lookup_key);
                        live_manifests.push(live_json);
                    }
                }
            }
        }

        // Unconditionally redact both local and live manifests before diffing (`SEC-10`).
        let redacted_local_docs: Vec<(String, String)> = rendered
            .documents
            .iter()
            .map(|(source, yaml)| (source.clone(), SafetyGuard::redact_yaml_secrets(yaml)))
            .collect();
        let redacted_live_manifests: Vec<Value> = live_manifests
            .iter()
            .map(SafetyGuard::redact_json_secrets)
            .collect();

        let mut entries = compute_local_drift(
            rendered.source_kind,
            &redacted_local_docs,
            &redacted_live_manifests,
            namespace.as_deref(),
            false,
        );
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

    pub(crate) async fn handle_inspect_webhooks(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let webhook_snap = self.pool.fetch_admission_webhooks(&cluster_id).await?;
        let mut webhook_objs = Vec::with_capacity(
            webhook_snap.mutating_webhooks.len()
                + webhook_snap.validating_webhooks.len()
                + webhook_snap.validating_admission_policies.len()
                + webhook_snap.validating_admission_policy_bindings.len()
                + webhook_snap.mutating_admission_policies.len()
                + webhook_snap.mutating_admission_policy_bindings.len(),
        );
        webhook_objs.extend(webhook_snap.mutating_webhooks);
        webhook_objs.extend(webhook_snap.validating_webhooks);
        webhook_objs.extend(webhook_snap.validating_admission_policies);
        webhook_objs.extend(webhook_snap.validating_admission_policy_bindings);
        // Append K8s 1.32–1.34 MutatingAdmissionPolicy & Binding objects (`T3-14`, `F-05.8`, `F-20.3`).
        webhook_objs.extend(webhook_snap.mutating_admission_policies);
        webhook_objs.extend(webhook_snap.mutating_admission_policy_bindings);

        let snap = self.snapshot_or_empty(&cluster_id);
        let mut services = extract_snapshot_objects_of_kind(&snap, "Service");
        let mut endpoint_slices = extract_snapshot_objects_of_kind(&snap, "EndpointSlice");
        let mut endpoints = extract_snapshot_objects_of_kind(&snap, "Endpoints");

        // Ensure every webhook-referenced Service and its backing EndpointSlice (preferred) or
        // Endpoints (fallback) are probed live even if not yet watched (`T3-14`, `F-05.8`).
        let mut known_services: HashSet<(String, String)> = services
            .iter()
            .filter_map(|v| {
                let name = v.pointer("/metadata/name").and_then(Value::as_str)?;
                let ns = v
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                Some((ns.to_owned(), name.to_owned()))
            })
            .collect();
        let mut known_ep_targets: HashSet<(String, String)> = endpoints
            .iter()
            .filter_map(|v| {
                let name = v.pointer("/metadata/name").and_then(Value::as_str)?;
                let ns = v
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                Some((ns.to_owned(), name.to_owned()))
            })
            .collect();
        for slice in &endpoint_slices {
            if let Some(svc_name) = slice
                .pointer("/metadata/labels/kubernetes.io~1service-name")
                .and_then(Value::as_str)
            {
                let ns = slice
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                known_ep_targets.insert((ns.to_owned(), svc_name.to_owned()));
            }
        }

        let svc_kind = ResourceKindRef::service();
        let ep_slice_kind = ResourceKindRef {
            group: "discovery.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "EndpointSlice".to_owned(),
            plural: "endpointslices".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Networking,
        };
        let ep_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Endpoints".to_owned(),
            plural: "endpoints".to_owned(),
            namespaced: true,
            short_names: vec!["ep".to_owned()],
            category: ResourceCategory::Networking,
        };

        let mut referenced_svcs: HashSet<(String, String)> = HashSet::new();
        for obj in &webhook_objs {
            if let Some(hooks) = obj.get("webhooks").and_then(Value::as_array) {
                for hook in hooks {
                    if let Some(svc) = hook.pointer("/clientConfig/service")
                        && let Some(name) = svc.get("name").and_then(Value::as_str)
                        && !name.is_empty()
                    {
                        let ns = svc
                            .get("namespace")
                            .and_then(Value::as_str)
                            .unwrap_or("default");
                        referenced_svcs.insert((ns.to_owned(), name.to_owned()));
                    }
                }
            }
        }

        // First probe EndpointSlices across namespaces missing backing endpoint info (`T3-14`).
        let missing_ep_namespaces: Vec<String> = referenced_svcs
            .iter()
            .filter(|pair| !known_ep_targets.contains(*pair))
            .map(|(ns, _)| ns.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !missing_ep_namespaces.is_empty()
            && let Ok(session) = self.pool.session(&cluster_id)
            && let Ok(slice_records) = session
                .watches
                .list_namespaces_fallback(
                    &session.effective_client(),
                    &session.discovery,
                    &ep_slice_kind,
                    &missing_ep_namespaces,
                )
                .await
        {
            for rec in slice_records {
                let svc_label = rec
                    .labels
                    .get("kubernetes.io/service-name")
                    .cloned()
                    .or_else(|| {
                        rec.summary_json
                            .as_ref()
                            .and_then(|j| j.pointer("/metadata/labels/kubernetes.io~1service-name"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    });
                if let Some(svc_name) = svc_label {
                    let ns = rec
                        .key
                        .namespace
                        .clone()
                        .unwrap_or_else(|| "default".to_owned());
                    // Use `ensure_record_json` so `metadata.name`, `metadata.namespace`, and
                    // `metadata.labels["kubernetes.io/service-name"]` survive DynamicObject
                    // projection when analyzed by `analyze_webhook_objects_with_context`.
                    if referenced_svcs.contains(&(ns.clone(), svc_name.clone()))
                        && let Some(val) = ensure_record_json(&rec)
                    {
                        known_ep_targets.insert((ns, svc_name));
                        endpoint_slices.push(val);
                    }
                }
            }
        }

        for (ns, name) in referenced_svcs {
            if !known_services.contains(&(ns.clone(), name.clone())) {
                let svc_key = ObjectKey {
                    cluster_id: cluster_id.clone(),
                    kind: svc_kind.clone(),
                    namespace: Some(ns.clone()),
                    name: name.clone(),
                    uid: ResourceUid::default(),
                };
                if let Ok((_, svc_json)) = self.pool.fetch_resource_yaml(&svc_key, false).await {
                    known_services.insert((ns.clone(), name.clone()));
                    services.push(svc_json);
                }
            }
            if !known_ep_targets.contains(&(ns.clone(), name.clone())) {
                let ep_key = ObjectKey {
                    cluster_id: cluster_id.clone(),
                    kind: ep_kind.clone(),
                    namespace: Some(ns.clone()),
                    name: name.clone(),
                    uid: ResourceUid::default(),
                };
                if let Ok((_, ep_json)) = self.pool.fetch_resource_yaml(&ep_key, false).await {
                    known_ep_targets.insert((ns, name));
                    endpoints.push(ep_json);
                }
            }
        }

        let critical_namespaces = self.config().webhook_critical_namespaces;
        let audit_context = self
            .pool
            .probe_webhook_audit_context(&cluster_id, &webhook_objs, &critical_namespaces)
            .await;
        let report = analyze_webhook_objects_with_context(
            &cluster_id,
            &webhook_objs,
            &services,
            &endpoint_slices,
            &endpoints,
            &audit_context,
            current_epoch_ms(),
        );
        drop(
            events
                .send(CoreEvent::WebhooksReady { cluster_id, report })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_operators(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snap = self.snapshot_or_empty(&cluster_id);
        if snap.discovered_kinds.is_empty()
            && let Ok(kinds) = self.pool.list_discovered_kinds(&cluster_id).await
        {
            snap.discovered_kinds = kinds;
        }
        // Hydrate live operator CRs for installed families when not already watched.
        if let Ok(session) = self.pool.session(&cluster_id) {
            let mut extra_recs = Vec::new();
            let has_group = |grp: &str| snap.discovered_kinds.iter().any(|k| k.group.contains(grp));
            if (has_group("keda.sh") || has_group("karpenter.sh"))
                && let Ok(raw) =
                    clustivo_k8s::fetch_autoscaling_resources(&session.effective_client(), None)
                        .await
            {
                extra_recs.extend(raw.scaled_objects);
                extra_recs.extend(raw.scaled_jobs);
                extra_recs.extend(raw.node_pools);
                extra_recs.extend(raw.node_claims);
            }
            if has_group("external-secrets.io")
                && let Ok(raw) = clustivo_k8s::fetch_eso_resources(
                    &session.effective_client(),
                    None,
                    Some(&session.discovery),
                )
                .await
            {
                extra_recs.extend(raw.external_secrets);
                extra_recs.extend(raw.secret_stores);
                extra_recs.extend(raw.cluster_secret_stores);
                extra_recs.extend(raw.cluster_external_secrets);
                extra_recs.extend(raw.push_secrets);
            }
            if has_group("velero.io")
                && let Ok(raw) =
                    clustivo_k8s::fetch_velero_resources(&session.effective_client(), None).await
            {
                extra_recs.extend(raw.backups);
                extra_recs.extend(raw.restores);
                extra_recs.extend(raw.schedules);
            }
            if has_group("flagger.app")
                && let Ok(raw) =
                    clustivo_k8s::fetch_flagger_resources(&session.effective_client(), None).await
            {
                extra_recs.extend(raw.canaries);
            }
            if (has_group("inference.networking")
                || has_group("leaderworkerset")
                || has_group("ray.io"))
                && let Ok(raw) =
                    clustivo_k8s::fetch_ai_workload_resources(&session.effective_client(), None)
                        .await
            {
                extra_recs.extend(raw.inference_pools);
                extra_recs.extend(raw.leader_worker_sets);
                extra_recs.extend(raw.ray_clusters);
                extra_recs.extend(raw.ray_services);
            }
            for val in extra_recs {
                let api_ver = val.get("apiVersion").and_then(Value::as_str).unwrap_or("");
                let kind_name = val.get("kind").and_then(Value::as_str).unwrap_or("");
                let name = val
                    .pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if kind_name.is_empty() || name.is_empty() {
                    continue;
                }
                let ns = val
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let uid = val
                    .pointer("/metadata/uid")
                    .and_then(Value::as_str)
                    .unwrap_or(name);
                let rv = val
                    .pointer("/metadata/resourceVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let (grp, ver) = api_ver.split_once('/').unwrap_or(("", api_ver));
                let gvk_key = if grp.is_empty() {
                    format!("/{ver}/{kind_name}")
                } else {
                    format!("{grp}/{ver}/{kind_name}")
                };
                let rec = ResourceRecord {
                    key: ObjectKey {
                        cluster_id: cluster_id.clone(),
                        kind: ResourceKindRef {
                            group: grp.to_owned(),
                            version: ver.to_owned(),
                            kind: kind_name.to_owned(),
                            plural: format!("{}s", kind_name.to_ascii_lowercase()),
                            namespaced: ns.is_some(),
                            short_names: Vec::new(),
                            category: ResourceCategory::Custom,
                        },
                        namespace: ns,
                        name: name.to_owned(),
                        uid: ResourceUid::from(uid),
                    },
                    resource_version: rv,
                    summary_json: Some(Arc::new(val)),
                    ..ResourceRecord::default()
                };
                let bucket = snap.kind_records_mut(gvk_key);
                if !bucket
                    .iter()
                    .any(|r| r.key.name == rec.key.name && r.key.namespace == rec.key.namespace)
                {
                    bucket.push(rec);
                }
            }
        }
        let summaries = detect_operators(&snap, current_epoch_ms());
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

    pub(crate) async fn handle_save_ui_workspace_state(
        &self,
        cluster_id: ClusterId,
        state_json: String,
    ) -> Result<(), AppError> {
        let _: Value = serde_json::from_str(&state_json).map_err(|err| {
            AppError::validation(format!("invalid UI workspace state JSON: {err}"))
        })?;
        let store = Arc::clone(self.store());
        tokio::task::spawn_blocking(move || {
            store.save_ui_workspace_state(&cluster_id, &state_json, current_epoch_ms())
        })
        .await
        .map_err(|e| AppError::internal(format!("save_ui_workspace_state task failed: {e}")))??;
        Ok(())
    }

    pub(crate) async fn handle_load_ui_workspace_state(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let cid_bg = cluster_id.clone();
        let state_json =
            tokio::task::spawn_blocking(move || store.load_ui_workspace_state(&cid_bg))
                .await
                .map_err(|e| {
                    AppError::internal(format!("load_ui_workspace_state task failed: {e}"))
                })??;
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

    // --- Application Error Logs & Diagnostics ---

    pub(crate) fn classify_command_for_error_log(
        cmd: &CoreCommand,
    ) -> (AppErrorSource, &'static str, Option<ClusterId>) {
        let cluster_id = cmd.target_cluster_id().cloned();
        let (source, target) = match cmd {
            CoreCommand::ListHelmReleases { .. }
            | CoreCommand::InspectHelmRelease { .. }
            | CoreCommand::DiffHelmRevisions { .. }
            | CoreCommand::HelmListRepos
            | CoreCommand::HelmAddRepo { .. }
            | CoreCommand::HelmUpdateRepos
            | CoreCommand::HelmSearchCharts { .. }
            | CoreCommand::HelmFetchChartReadme { .. }
            | CoreCommand::HelmInstall(_)
            | CoreCommand::HelmUpgrade(_)
            | CoreCommand::HelmRollback { .. }
            | CoreCommand::HelmUninstall { .. }
            | CoreCommand::HelmTemplateDryRun { .. }
            | CoreCommand::GitOpsSync { .. }
            | CoreCommand::GitOpsReconcile { .. }
            | CoreCommand::GitOpsSuspend { .. }
            | CoreCommand::BuildGitOpsFleetMatrix { .. }
            | CoreCommand::InspectArgoCd { .. }
            | CoreCommand::ArgoRolloutMutate { .. }
            | CoreCommand::ArgoCdHardRefresh { .. }
            | CoreCommand::ArgoCdTerminateOperation { .. }
            | CoreCommand::InspectFluxCd { .. }
            | CoreCommand::FluxForceSync { .. }
            | CoreCommand::FluxPullSource { .. }
            | CoreCommand::DiffLocalManifests { .. } => (AppErrorSource::Helm, "clustivo_helm"),
            CoreCommand::OpenTerminal { .. }
            | CoreCommand::AttachPod { .. }
            | CoreCommand::TerminalInput { .. }
            | CoreCommand::TerminalResize { .. }
            | CoreCommand::CloseTerminal { .. }
            | CoreCommand::StartLogStream(_)
            | CoreCommand::StopLogStream { .. } => (AppErrorSource::Terminal, "clustivo_terminal"),
            CoreCommand::CheckForUpdates { .. }
            | CoreCommand::DownloadAndStageUpdate
            | CoreCommand::ApplyStagedUpdate
            | CoreCommand::CancelUpdate
            | CoreCommand::SkipUpdateVersion { .. }
            | CoreCommand::SetUpdateSettings { .. } => {
                (AppErrorSource::Updater, "clustivo_core::updater")
            }
            CoreCommand::StartMcpServer
            | CoreCommand::StopMcpServer
            | CoreCommand::McpServerStatus => (AppErrorSource::Mcp, "clustivo_core::mcp"),
            CoreCommand::GetDaemonStatus | CoreCommand::StopDaemon | CoreCommand::RestartDaemon => {
                (AppErrorSource::Core, "clustivo_core::daemon")
            }
            CoreCommand::ListAiAgents
            | CoreCommand::SendAiPrompt { .. }
            | CoreCommand::ApproveAiAction { .. }
            | CoreCommand::DenyAiAction { .. } => (AppErrorSource::Ai, "clustivo_core::ai_acp"),
            CoreCommand::RunPluginAction { .. }
            | CoreCommand::ListWasmExtensions
            | CoreCommand::InstallWasmExtension(_)
            | CoreCommand::SetWasmExtensionEnabled { .. }
            | CoreCommand::RemoveWasmExtension { .. }
            | CoreCommand::DispatchWasmExtensionReadOnly(_) => {
                (AppErrorSource::Plugin, "clustivo_core::plugins")
            }
            CoreCommand::RenderTemplatePreview(_) => (AppErrorSource::Helm, "clustivo_helm"),
            CoreCommand::LaunchTrafficIntercept { .. } => {
                (AppErrorSource::Terminal, "clustivo_core::traffic_intercept")
            }
            CoreCommand::ComputeYamlBlame { .. }
            | CoreCommand::ScanOrphanedResources { .. }
            | CoreCommand::DeleteOrphanedResources { .. }
            | CoreCommand::InspectPolicyReports { .. }
            | CoreCommand::PreviewResizePodInPlace { .. }
            | CoreCommand::ResizePodInPlace { .. }
            | CoreCommand::UpdatePvcVolumeAttributesClass { .. }
            | CoreCommand::ComputePodStartupWaterfall { .. }
            | CoreCommand::ComputePvcDiskUsage { .. }
            | CoreCommand::InspectClusterApi { .. }
            | CoreCommand::InspectPipelines { .. }
            | CoreCommand::InspectRuntimeSecurity { .. }
            | CoreCommand::StartRuntimeSecurityStream { .. }
            | CoreCommand::RunDnsProbeStatic { .. }
            | CoreCommand::RunDnsProbeActive(_)
            | CoreCommand::InspectAuthHealth { .. }
            | CoreCommand::InspectFederation { .. }
            | CoreCommand::InspectWebhooks { .. }
            | CoreCommand::InspectOperators { .. }
            | CoreCommand::InspectAutoScaling { .. }
            | CoreCommand::InspectDeviceResources { .. }
            | CoreCommand::InspectExternalSecrets { .. }
            | CoreCommand::InspectCnpg { .. }
            | CoreCommand::InspectOpenEverest { .. }
            | CoreCommand::InspectCrossplane { .. }
            | CoreCommand::InspectAiWorkloads { .. }
            | CoreCommand::BuildImageInventory { .. }
            | CoreCommand::CheckOutdatedImagesAndCharts { .. }
            | CoreCommand::RunComplianceScorecard { .. }
            | CoreCommand::AnalyzeStrandedCapacity { .. }
            | CoreCommand::InspectVClusterLineage { .. }
            | CoreCommand::TailContainerFile { .. } => (AppErrorSource::K8s, "clustivo_k8s"),
            CoreCommand::ReloadKubeconfigs
            | CoreCommand::ConnectCluster { .. }
            | CoreCommand::DisconnectCluster { .. }
            | CoreCommand::ReauthCluster { .. }
            | CoreCommand::ProbeControlPlane { .. }
            | CoreCommand::EvaluateRbac { .. }
            | CoreCommand::WatchResourceKind { .. }
            | CoreCommand::UnwatchResourceKind { .. }
            | CoreCommand::FetchResourceFull { .. }
            | CoreCommand::DiffResources { .. }
            | CoreCommand::SweepAllResources { .. }
            | CoreCommand::DryRunApplyYaml { .. }
            | CoreCommand::ApplyYaml { .. }
            | CoreCommand::ScaleWorkload { .. }
            | CoreCommand::RolloutRestart { .. }
            | CoreCommand::RolloutPause { .. }
            | CoreCommand::RolloutResume { .. }
            | CoreCommand::RolloutRollback { .. }
            | CoreCommand::TriggerCronJob { .. }
            | CoreCommand::SuspendJobOrCronJob { .. }
            | CoreCommand::EvictPod { .. }
            | CoreCommand::ResizePvc { .. }
            | CoreCommand::SetDefaultIngressClass { .. }
            | CoreCommand::PatchSecretData { .. }
            | CoreCommand::DeleteResource { .. }
            | CoreCommand::ForceFinalize { .. }
            | CoreCommand::RevealSecret { .. }
            | CoreCommand::CordonNode { .. }
            | CoreCommand::UncordonNode { .. }
            | CoreCommand::DrainNode { .. }
            | CoreCommand::PatchNodeTaintsLabels { .. }
            | CoreCommand::AttachEphemeralContainer { .. }
            | CoreCommand::ListContainerFiles { .. }
            | CoreCommand::ReadContainerFile { .. }
            | CoreCommand::StartPortForward(_)
            | CoreCommand::StopPortForward { .. }
            | CoreCommand::PollMetrics { .. }
            | CoreCommand::RunPromQlQuery(_)
            | CoreCommand::ListPrometheusAlerts { .. }
            | CoreCommand::FetchKubeletNodeStats { .. }
            | CoreCommand::FetchOpenApiSchema { .. }
            | CoreCommand::ExportServiceAccountKubeconfig { .. } => {
                (AppErrorSource::K8s, "clustivo_k8s")
            }
            CoreCommand::SaveConfig(_)
            | CoreCommand::StoreNetworkProfileSecret { .. }
            | CoreCommand::SaveKeymaps { .. }
            | CoreCommand::LoadKeymaps
            | CoreCommand::LoadAliases
            | CoreCommand::SaveAliases { .. }
            | CoreCommand::LoadPromQlSnippets
            | CoreCommand::SavePromQlSnippets { .. }
            | CoreCommand::DeletePortForwardPreset { .. }
            | CoreCommand::SaveUiWorkspaceState { .. }
            | CoreCommand::LoadUiWorkspaceState { .. }
            | CoreCommand::OpenAppLogFile => (AppErrorSource::Platform, "clustivo_platform"),
            _ => (AppErrorSource::Core, "clustivo_core::real"),
        };
        (source, target, cluster_id)
    }

    /// Returns `true` when `err` is an expected transient watch transport failure (e.g. HTTP/2
    /// `SendRequest`, reset, timeout, or unconnected cluster) that the watcher will reconnect.
    pub(crate) fn is_transient_watch_transport_error(err: &AppError) -> bool {
        if err.kind != ErrorKind::Network {
            return false;
        }
        let lower = err.message.to_ascii_lowercase();
        lower.contains("sendrequest")
            || lower.contains("is not connected")
            || lower.contains("connection closed")
            || lower.contains("connection reset")
            || lower.contains("broken pipe")
            || lower.contains("h2 protocol error")
            || lower.contains("goaway")
            || lower.contains("unexpected eof")
            || lower.contains("unexpectedeof")
            || lower.contains("eof in poll")
            || lower.contains("incomplete message")
            || lower.contains("timed out")
    }

    /// Returns `true` when `err` is the transient `terminal session ... not active` race when
    /// resize/input/close arrives after a PTY session already exited.
    pub(crate) fn is_inactive_terminal_session_error(err: &AppError) -> bool {
        err.kind == ErrorKind::NotFound
            && err.message.contains("terminal session ")
            && err.message.contains(" not active")
    }

    /// Returns `true` when `err` is the transient `cluster ... is not connected` navigation race
    /// (never matches unrelated errors like `"daemon client is not connected"`).
    pub(crate) fn is_unconnected_cluster_error(err: &AppError) -> bool {
        err.kind == ErrorKind::Network
            && err.message.contains("cluster ")
            && err.message.contains(" is not connected")
    }

    /// Redacts and persists `err` into SQLite `app_error_logs` and emits
    /// `CoreEvent::AppErrorLogRecorded`, skipping `ErrorKind::Cancelled` and
    /// `ErrorKind::UpdateCheckUnavailable` (`BUG-08` Part 4).
    pub(crate) async fn record_app_error(
        &self,
        events: &mpsc::Sender<CoreEvent>,
        source: AppErrorSource,
        target: &str,
        cluster_id: Option<ClusterId>,
        err: &AppError,
    ) {
        self.record_app_error_with_policy(events, source, target, cluster_id, err, true)
            .await;
    }

    /// Variant of [`Self::record_app_error`] allowing explicit connection attempts
    /// (`ConnectCluster`, `ReauthCluster`) to disable transient suppression so real connect
    /// failures are always persisted and surfaced in diagnostics.
    pub(crate) async fn record_app_error_with_policy(
        &self,
        events: &mpsc::Sender<CoreEvent>,
        source: AppErrorSource,
        target: &str,
        cluster_id: Option<ClusterId>,
        err: &AppError,
        suppress_transient: bool,
    ) {
        if matches!(
            err.kind,
            ErrorKind::Cancelled | ErrorKind::UpdateCheckUnavailable
        ) {
            return;
        }
        // Skip persisting expected transient navigation races (`cluster ... is not connected`)
        // and ephemeral K8s `NotFound` (404) lookups (e.g. a deleted pod clicked/polled) as
        // `ERROR` entries; callers still receive the `Err` directly.
        if suppress_transient && Self::is_unconnected_cluster_error(err) {
            tracing::debug!(
                target,
                cluster = ?cluster_id,
                message = %err.message,
                "suppressing error-log persistence for unconnected cluster command"
            );
            return;
        }
        if suppress_transient && source == AppErrorSource::K8s && err.kind == ErrorKind::NotFound {
            tracing::debug!(
                target,
                cluster = ?cluster_id,
                message = %err.message,
                "suppressing error-log persistence for ephemeral K8s NotFound (404)"
            );
            return;
        }
        if suppress_transient
            && source == AppErrorSource::Terminal
            && Self::is_inactive_terminal_session_error(err)
        {
            tracing::debug!(
                target,
                cluster = ?cluster_id,
                message = %err.message,
                "suppressing error-log persistence for inactive terminal session race"
            );
            return;
        }
        let severity = AppErrorSeverity::Error;
        let (clean_msg, _) = redact_diagnostic_text(&err.message, false);
        let clean_detail = err
            .detail
            .as_deref()
            .map(|d| redact_diagnostic_text(d, false).0);
        let now = current_epoch_ms();
        let entry = AppErrorLogEntry {
            id: 0,
            timestamp_epoch_ms: now,
            severity,
            source,
            target: target.to_owned(),
            error_kind: Some(err.kind),
            error_code: Some(format!("{:?}", err.kind).to_ascii_uppercase()),
            os_errno: None,
            cluster_id,
            message: clean_msg,
            detail: clean_detail,
            callsite: None,
            thread_name: std::thread::current().name().map(str::to_owned),
            span_trace: Vec::new(),
            session_id: current_session_id().map(str::to_owned),
            app_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            schema_version: Some(LATEST_SCHEMA_VERSION),
            origin: AppErrorLogOrigin::Live,
            occurrence_count: 1,
            first_seen_epoch_ms: Some(now),
            last_seen_epoch_ms: Some(now),
        };

        let store = Arc::clone(self.store());
        let saved =
            tokio::task::spawn_blocking(move || store.insert_or_collapse_app_error_log(&entry))
                .await;
        if let Ok(Ok(persisted)) = saved {
            drop(
                events
                    .send(CoreEvent::AppErrorLogRecorded(Box::new(persisted)))
                    .await,
            );
        }
    }

    /// Persists `err` (skipping `ErrorKind::Cancelled`), emits `CoreEvent::AppErrorLogRecorded`,
    /// and then emits `CoreEvent::Error(err)` (`T3-28`).
    pub(crate) async fn emit_and_record_error(
        &self,
        events: &mpsc::Sender<CoreEvent>,
        source: AppErrorSource,
        target: &str,
        cluster_id: Option<ClusterId>,
        err: AppError,
    ) {
        self.record_app_error(events, source, target, cluster_id, &err)
            .await;
        drop(events.send(CoreEvent::Error(err)).await);
    }

    pub(crate) async fn handle_list_app_error_logs(
        &self,
        filter: AppErrorLogFilter,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let paths = self.paths();
        let (entries, total_stored, log_file_path) =
            tokio::task::spawn_blocking(move || -> Result<_, AppError> {
                let current_sess = current_session_id();
                let cleared_after = load_logs_cleared_after(&paths);
                let (db_entries, total_stored) =
                    store.list_app_error_logs(&filter, current_sess)?;
                let live_entries = global_diagnostic_ring().snapshot();
                let log_path = paths.clustivo_log_file();
                let daemon_log_path = paths.clustivo_daemon_log_file();
                let file_entries = read_recent_log_files_after(
                    &[log_path.clone(), daemon_log_path],
                    cleared_after,
                );
                let merged = merge_error_log_sources(
                    db_entries,
                    live_entries,
                    file_entries,
                    cleared_after,
                    &filter,
                    current_sess,
                );
                Ok((
                    merged,
                    total_stored,
                    log_path.to_string_lossy().into_owned(),
                ))
            })
            .await
            .map_err(|e| AppError::internal(format!("list_app_error_logs task failed: {e}")))??;

        drop(
            events
                .send(CoreEvent::AppErrorLogsLoaded {
                    entries,
                    total_stored,
                    log_file_path,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_record_app_error_log(
        &self,
        mut entry: AppErrorLogEntry,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        entry.message = redact_diagnostic_text(&entry.message, false).0;
        entry.detail = entry
            .detail
            .as_deref()
            .map(|d| redact_diagnostic_text(d, false).0);
        if entry.session_id.is_none() {
            entry.session_id = current_session_id().map(str::to_owned);
        }
        if entry.app_version.is_none() {
            entry.app_version = Some(env!("CARGO_PKG_VERSION").to_owned());
        }
        if entry.schema_version.is_none() {
            entry.schema_version = Some(LATEST_SCHEMA_VERSION);
        }

        let store = Arc::clone(self.store());
        let saved =
            tokio::task::spawn_blocking(move || store.insert_or_collapse_app_error_log(&entry))
                .await
                .map_err(|e| {
                    AppError::internal(format!("record_app_error_log task failed: {e}"))
                })??;

        drop(
            events
                .send(CoreEvent::AppErrorLogRecorded(Box::new(saved)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_clear_app_error_logs(
        &self,
        cleared_before_epoch_ms: Option<i64>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cleared_at = cleared_before_epoch_ms.unwrap_or_else(current_epoch_ms);
        global_diagnostic_ring().clear();

        let store = Arc::clone(self.store());
        let paths = self.paths();
        let deleted_rows = tokio::task::spawn_blocking(move || -> Result<usize, AppError> {
            let deleted = store.clear_app_error_logs(cleared_before_epoch_ms)?;
            clear_persisted_log_file(&paths, cleared_at)?;
            Ok(deleted)
        })
        .await
        .map_err(|e| AppError::internal(format!("clear_app_error_logs task failed: {e}")))??;

        drop(
            events
                .send(CoreEvent::AppErrorLogsCleared {
                    deleted_rows,
                    cleared_at_epoch_ms: cleared_at,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_export_diagnostic_report(
        &self,
        filter: AppErrorLogFilter,
        format: DiagnosticExportFormat,
        output_path: Option<String>,
        active_view: Option<String>,
        breadcrumbs: Vec<DiagnosticBreadcrumb>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(self.store());
        let paths = self.paths();
        let profile = self.profile();
        let cfg = self.config();
        let connected_clusters = self.connected_cluster_count();
        let now_ms = current_epoch_ms();

        let summary =
            tokio::task::spawn_blocking(move || -> Result<DiagnosticBundleSummary, AppError> {
                let current_sess = current_session_id();
                let cleared_after = load_logs_cleared_after(&paths);
                let (db_entries, _) = store.list_app_error_logs(
                    &AppErrorLogFilter {
                        limit: clustivo_platform::MAX_STORED_APP_ERROR_LOGS,
                        ..AppErrorLogFilter::default()
                    },
                    current_sess,
                )?;
                let live_entries = global_diagnostic_ring().snapshot();
                let file_entries = read_recent_log_files_after(
                    &[paths.clustivo_log_file(), paths.clustivo_daemon_log_file()],
                    cleared_after,
                );
                let entries = merge_error_log_sources(
                    db_entries,
                    live_entries,
                    file_entries,
                    cleared_after,
                    &filter,
                    current_sess,
                );

                let effective_breadcrumbs = if breadcrumbs.is_empty() {
                    global_breadcrumbs().snapshot()
                } else {
                    breadcrumbs
                };
                let env = ClustivoDiagnosticEnv {
                    app_version: env!("CARGO_PKG_VERSION").to_owned(),
                    build_target: current_build_target(),
                    git_sha: current_git_sha(),
                    session_id: current_sess.map(str::to_owned),
                    sqlite_schema_version: LATEST_SCHEMA_VERSION,
                    os_arch: format!("{:?}/{}", profile.os, profile.arch),
                    connected_clusters,
                    global_read_only: cfg.global_read_only,
                    theme: format!("{:?}", cfg.theme),
                    locale: format!("{:?}", cfg.language),
                    active_view,
                    breadcrumbs: effective_breadcrumbs,
                };
                let filter_summary = describe_filter_summary(&filter);
                let platform_extras =
                    clustivo_platform::diagnostics::collect_platform_bundle_extras(
                        &paths,
                        Some(&store),
                        30,
                    );

                let (content, redacted_lines) = match format {
                    DiagnosticExportFormat::Markdown => format_bundle_markdown_with_extras(
                        &entries,
                        &profile,
                        &env,
                        &filter_summary,
                        Some(&platform_extras),
                    ),
                    DiagnosticExportFormat::Json => format_bundle_json_with_extras(
                        &entries,
                        &profile,
                        &env,
                        &filter_summary,
                        now_ms,
                        Some(&platform_extras),
                    )?,
                };

                let saved_path = if let Some(explicit) = output_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    save_diagnostic_report_to_path(&PathBuf::from(explicit), &content)?
                } else {
                    save_diagnostic_report_to_dir(
                        &paths.diagnostic_reports_dir(),
                        &content,
                        format.file_extension(),
                        now_ms,
                    )?
                };

                let preview: String = content.chars().take(1_200).collect();
                Ok(DiagnosticBundleSummary {
                    saved_path: saved_path.to_string_lossy().into_owned(),
                    format,
                    entry_count: entries.len(),
                    bytes_written: content.len(),
                    redacted_lines,
                    generated_at_epoch_ms: now_ms,
                    preview,
                })
            })
            .await
            .map_err(|e| {
                AppError::internal(format!("export_diagnostic_report task failed: {e}"))
            })??;

        drop(
            events
                .send(CoreEvent::DiagnosticReportExported(summary))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_open_app_log_file(&self) -> Result<(), AppError> {
        let log_path = self.paths().clustivo_log_file();
        tokio::task::spawn_blocking(move || open_local_file_in_os(&log_path))
            .await
            .map_err(|e| AppError::internal(format!("open_app_log_file task failed: {e}")))??;
        Ok(())
    }

    fn all_security_reports(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Vec<clustivo_types::SecurityReportSummary> {
        let snap = self.snapshot_or_empty(cluster_id);
        let mut reports = extract_trivy_operator_reports(&snap, namespace, current_epoch_ms());
        let cached = self.cached_security_reports(cluster_id);
        for item in cached {
            if namespace.is_none() || item.namespace.as_deref() == namespace {
                reports.push(item);
            }
        }
        reports
    }

    fn collect_snapshots(&self, cluster_ids: &[ClusterId]) -> Vec<ClusterSnapshot> {
        if cluster_ids.is_empty() {
            self.snapshot_map_clone().into_values().collect()
        } else {
            cluster_ids
                .iter()
                .map(|cid| self.snapshot_or_empty(cid))
                .collect()
        }
    }

    /// Runs non-fatal local `kubectl` and `helm` version skew checks against `cluster_version`
    /// (`T3-16`, `F-08.5`), emitting a `WarningToast` if skew exceeds Kubernetes support policy.
    pub(crate) async fn check_cli_version_skew(
        &self,
        cluster_id: &ClusterId,
        cluster_version: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) {
        if cluster_version.trim().is_empty() {
            return;
        }
        let cfg = self.config();
        let kubectl_override = cfg
            .kube_binary_overrides
            .get(cluster_id)
            .and_then(|ov| ov.kubectl_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let helm_override = cfg
            .kube_binary_overrides
            .get(cluster_id)
            .and_then(|ov| ov.helm_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let helm_cli = self.helm_cli_for_cluster(Some(cluster_id));

        let kubectl_meta = resolve_cli_binary_meta(kubectl_override.as_deref(), "kubectl");
        let helm_meta = resolve_cli_binary_meta(helm_override.as_deref(), "helm");

        let cached_kubectl = kubectl_meta
            .as_ref()
            .and_then(|(p, mtime, len)| self.cached_cli_version(p, *mtime, *len));
        let cached_helm = helm_meta
            .as_ref()
            .and_then(|(p, mtime, len)| self.cached_cli_version(p, *mtime, *len));

        let kubectl_fut = async {
            if let Some(raw) = cached_kubectl {
                return Ok(detect_version_skew("kubectl", &raw, cluster_version));
            }
            let report = tokio::time::timeout(
                Duration::from_secs(2),
                helm_cli.check_kubectl_version_skew(kubectl_override.as_deref(), cluster_version),
            )
            .await
            .map_err(|_| AppError::internal("kubectl version skew check timed out"))??;
            if let Some((path, mtime, len)) = kubectl_meta.clone()
                && let Some(ref lv) = report.local_version
            {
                self.store_cli_version(path, mtime, len, lv.to_string());
            }
            Ok::<_, AppError>(report)
        };
        let helm_fut = async {
            if let Some(raw) = cached_helm {
                return Ok(detect_version_skew("helm", &raw, cluster_version));
            }
            let report = tokio::time::timeout(
                Duration::from_secs(2),
                helm_cli.check_helm_version_skew(cluster_version),
            )
            .await
            .map_err(|_| AppError::internal("helm version skew check timed out"))??;
            if let Some((path, mtime, len)) = helm_meta.clone()
                && let Some(ref lv) = report.local_version
            {
                self.store_cli_version(path, mtime, len, lv.to_string());
            }
            Ok::<_, AppError>(report)
        };
        let (kubectl_res, helm_res) = tokio::join!(kubectl_fut, helm_fut);

        for report in [kubectl_res, helm_res].into_iter().flatten() {
            if matches!(
                report.level,
                VersionSkewLevel::MinorSkewWarning | VersionSkewLevel::UnsupportedSkew
            ) {
                drop(events.send(CoreEvent::WarningToast(report.message)).await);
            }
        }
    }

    fn cached_node_labels_taints_yaml(
        &self,
        cluster_id: &ClusterId,
        node_name: &str,
    ) -> Option<String> {
        let snap = self.cached_snapshot(cluster_id)?;
        let node = snap
            .resources_by_kind
            .iter()
            .filter(|(k, _)| k.ends_with("/Node"))
            .flat_map(|(_, rows)| rows.iter())
            .find(|r| r.key.name == node_name)?;
        let taints = node
            .summary_json
            .as_ref()
            .and_then(|j| j.pointer("/spec/taints"))
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let obj = json!({
            "metadata": {
                "name": node_name,
                "labels": node.labels,
            },
            "spec": {
                "taints": taints,
            }
        });
        json_to_yaml(&obj).ok()
    }

    // =========================================================================
    // F-20 Global P0 Feature Handlers (`F-20.1` through `F-20.8`)
    // =========================================================================

    pub(crate) async fn handle_compute_yaml_blame(
        &self,
        key: ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        // Fetch live object WITH `metadata.managedFields` intact (`strip_managed_fields = false`).
        let (_, mut raw_json) = self.pool.fetch_resource_yaml(&key, false).await?;
        if key.kind.group.is_empty() && key.kind.kind == "Secret" {
            raw_json = SafetyGuard::redact_json_secrets(&raw_json);
        }
        let report = tokio::task::spawn_blocking(move || compute_yaml_blame(&key, &raw_json))
            .await
            .map_err(|e| AppError::internal(format!("yaml blame task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::YamlBlameReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_scan_orphaned_resources(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        include_kinds: Vec<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let now_ms = current_epoch_ms();
        let report = tokio::task::spawn_blocking(move || {
            // Pass `None` for verified_zero_instance_crds so partial snapshots never falsely mark
            // live CRDs for deletion (`T2-01`, `F-20.2`).
            scan_orphaned_resources_with_verified_crds(
                &snap,
                namespace.as_deref(),
                &include_kinds,
                None,
                now_ms,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("orphan sweep task failed: {e}")))?;
        drop(events.send(CoreEvent::OrphanedResourcesReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_delete_orphaned_resources(
        &self,
        cmd: &CoreCommand,
        cluster_id: &ClusterId,
        keys: &[ObjectKey],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if keys.is_empty() {
            return Err(AppError::validation(
                "select at least one orphaned resource to delete",
            ));
        }

        // Reject cross-cluster keys before any fetch, backup, or deletion (`DR-01`).
        for key in keys {
            if &key.cluster_id != cluster_id {
                return Err(AppError::validation(format!(
                    "cross-cluster orphan deletion rejected: key `{}` belongs to cluster `{}`, expected `{cluster_id}`",
                    key.display_qualified(),
                    key.cluster_id
                )));
            }
        }

        // Step 1 (`F-20.2` SafetyGuard invariant + `DR-11`): Export live `0o600` YAML backup
        // bundle BEFORE deleting ANY object. Never synthesize hollow stubs; treat live fetch
        // errors (other than `NotFound` for already-gone objects) as fatal and abort with 0 deletes.
        let mut yaml_docs: Vec<String> = Vec::with_capacity(keys.len());
        let mut keys_to_delete: Vec<ObjectKey> = Vec::with_capacity(keys.len());
        for key in keys {
            match self.pool.fetch_resource_yaml(key, true).await {
                Ok((yaml, raw_json)) => {
                    let doc_yaml = if key.kind.kind.eq_ignore_ascii_case("Secret") {
                        let redacted = SafetyGuard::redact_json_secrets(&raw_json);
                        json_to_yaml(&redacted)
                            .unwrap_or_else(|_| SafetyGuard::redact_yaml_secrets(&yaml))
                    } else {
                        SafetyGuard::redact_yaml_secrets(&yaml)
                    };
                    let trimmed = doc_yaml.trim();
                    if trimmed.is_empty() {
                        return Err(AppError::internal(format!(
                            "empty live YAML backup fetched for `{}` in cluster `{cluster_id}`; aborting deletion",
                            key.display_qualified()
                        )));
                    }
                    yaml_docs.push(trimmed.to_owned());
                    keys_to_delete.push(key.clone());
                }
                Err(err) if err.kind == ErrorKind::NotFound => {
                    // Resource already deleted on the cluster: skip backup and skip deletion.
                }
                Err(err) => {
                    return Err(AppError::new(
                        err.kind,
                        format!(
                            "failed to fetch live YAML backup for `{}` before deletion: {}",
                            key.display_qualified(),
                            err.message
                        ),
                    ));
                }
            }
        }

        if yaml_docs.is_empty() || keys_to_delete.is_empty() {
            return Err(AppError::not_found(format!(
                "no live orphaned resources found to back up in cluster `{cluster_id}`; aborting deletion"
            )));
        }

        let yaml_bundle = format!("{}\n", yaml_docs.join("\n---\n"));
        let backups_dir = self.paths().orphan_backups_dir();
        let cid_str = cluster_id.0.clone();
        let now_ms = current_epoch_ms();
        let backup_path = tokio::task::spawn_blocking(move || {
            write_orphan_backup_bundle(&backups_dir, &cid_str, &yaml_bundle, now_ms)
        })
        .await
        .map_err(|e| AppError::internal(format!("orphan backup task failed: {e}")))??;
        let backup_bundle_path = backup_path.to_string_lossy().into_owned();

        // Step 2: Execute selective deletes one-by-one AFTER the backup bundle is safely on disk.
        let mut deleted_keys = Vec::new();
        let mut failed = Vec::new();
        for key in &keys_to_delete {
            match self.pool.delete_resource(key, false).await {
                Ok(()) => deleted_keys.push(key.clone()),
                Err(err) => failed.push((key.clone(), err.message)),
            }
        }

        // Step 3: Record redacted SQLite audit trail entry with backup bundle path.
        let summary = format!(
            "Deleted {} orphaned resource(s), {} failed; backup saved to `{backup_bundle_path}`",
            deleted_keys.len(),
            failed.len()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);

        let result = OrphanDeleteResult {
            backup_bundle_path,
            deleted_keys,
            failed,
        };
        drop(
            events
                .send(CoreEvent::OrphanedResourcesDeleted(result))
                .await,
        );
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "delete_orphaned_resources".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_policy_reports(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let session = self.pool.session(&cluster_id)?;
        let fetched = fetch_policy_reports(
            &session.effective_client(),
            Some(&session.discovery),
            namespace.as_deref(),
        )
        .await?;
        let raw_reports = fetched.all_raw_reports();
        let snap = self.snapshot_or_empty(&cluster_id);
        let now_ms = current_epoch_ms();
        let summary = tokio::task::spawn_blocking(move || {
            parse_policy_reports_in_namespace(&snap, &raw_reports, namespace.as_deref(), now_ms)
        })
        .await
        .map_err(|e| AppError::internal(format!("policy report parse task failed: {e}")))?;
        drop(events.send(CoreEvent::PolicyReportsReady(summary)).await);
        Ok(())
    }

    pub(crate) async fn handle_analyze_attack_paths(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let security = self.all_security_reports(&cluster_id, namespace.as_deref());
        let runtime_alerts = self
            .runtime_alerts()
            .list_alerts(&cluster_id, namespace.as_deref());
        let now_ms = current_epoch_ms();
        let report = tokio::task::spawn_blocking(move || {
            let topology = build_topology(
                &snap,
                &TopologyOptions {
                    namespace: namespace.clone(),
                    ..TopologyOptions::default()
                },
            );
            let reach_ns = namespace.as_deref().unwrap_or("default");
            let reachability = compute_reachability(&snap, reach_ns);
            let rbac = build_rbac_subject_tree(&snap);
            let cloud_iam = analyze_cloud_iam(&snap, now_ms);
            analyze_attack_paths_with_scope(
                &snap,
                &topology,
                &reachability,
                &rbac,
                &cloud_iam,
                &security,
                &runtime_alerts,
                namespace.as_deref(),
                now_ms,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("attack path analysis task failed: {e}")))?;
        drop(events.send(CoreEvent::AttackPathsReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_preview_resize_pod_in_place(
        &self,
        key: ObjectKey,
        container_resizes: Vec<PodContainerResizeSpec>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let session = self.pool.session(&key.cluster_id)?;
        let preview =
            preview_pod_resize(&session.effective_client(), &key, &container_resizes).await?;
        drop(
            events
                .send(CoreEvent::PodResizePreviewReady(Box::new(preview)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_resize_pod_in_place(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        container_resizes: &[PodContainerResizeSpec],
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let session = self.pool.session(&key.cluster_id)?;
        // Mandatory fresh `--dry-run=server` check + `resizePolicy` impact before live PATCH (`F-20.5`).
        let preview =
            preview_pod_resize(&session.effective_client(), key, container_resizes).await?;
        if !preview.supported {
            return Err(AppError::validation(
                preview.unsupported_reason.unwrap_or_else(|| {
                    "In-place Pod vertical resize is not supported by this cluster".to_owned()
                }),
            ));
        }

        let status = apply_pod_resize(&session.effective_client(), key, container_resizes).await?;
        let summary = format!(
            "Resized Pod {} in-place (status={:?}, restart_containers={:?}, no_restart_containers={:?})",
            key.display_qualified(),
            status.status_resize,
            preview.will_restart_containers,
            preview.no_restart_containers
        );
        drop(
            self.audit_mutation_with_diff_async(
                cmd,
                &summary,
                Some(&preview.before_yaml),
                Some(&preview.after_yaml),
            )
            .await,
        );
        drop(
            events
                .send(CoreEvent::PodResizeApplied(Box::new(status)))
                .await,
        );
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "resize_pod_in_place".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_update_pvc_volume_attributes_class(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        class_name: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let session = self.pool.session(&key.cluster_id)?;
        update_pvc_volume_attributes_class(&session.effective_client(), key, class_name).await?;
        let summary = format!(
            "Updated PVC {} VolumeAttributesClass to `{}`",
            key.display_qualified(),
            class_name.trim()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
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

    pub(crate) async fn handle_compute_pod_startup_waterfall(
        &self,
        key: ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&key.cluster_id);
        let pod_json = match self.pool.fetch_resource_yaml(&key, true).await {
            Ok((_, json_val)) => json_val,
            Err(_) => snap
                .resources_by_kind
                .get(&ResourceKindRef::pod().canonical_key())
                .and_then(|rows| {
                    rows.iter()
                        .find(|r| r.key.name == key.name && r.key.namespace == key.namespace)
                })
                .and_then(|r| r.summary_json.as_deref().cloned())
                .ok_or_else(|| {
                    AppError::not_found(format!(
                        "Pod {} not found in cluster or snapshot",
                        key.display_qualified()
                    ))
                })?,
        };
        let raw_events = extract_snapshot_objects_of_kind(&snap, "Event");
        let waterfall = tokio::task::spawn_blocking(move || {
            compute_pod_startup_waterfall(&key, &pod_json, &raw_events)
        })
        .await
        .map_err(|e| AppError::internal(format!("pod startup waterfall task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::PodStartupWaterfallReady(Box::new(waterfall)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_build_incidents(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let alerts = self
            .pool
            .list_prometheus_alerts(&cluster_id)
            .await
            .unwrap_or_default();
        let now_ms = current_epoch_ms();
        let incidents = tokio::task::spawn_blocking(move || {
            let topology = build_topology(
                &snap,
                &TopologyOptions {
                    namespace,
                    ..TopologyOptions::default()
                },
            );
            let raw_events = extract_snapshot_objects_of_kind(&snap, "Event");
            build_correlated_incidents(&snap, &topology, &alerts, &raw_events, now_ms)
        })
        .await
        .map_err(|e| AppError::internal(format!("incident correlation task failed: {e}")))?;
        drop(events.send(CoreEvent::IncidentsReady(incidents)).await);
        Ok(())
    }

    pub(crate) async fn handle_compute_pvc_disk_usage(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let ns_filter = namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // 1. Try Prometheus volume stats (external Prometheus first, then in-cluster Prometheus).
        let mut prom_tuples = Vec::new();
        if let Ok(session) = self.pool.session(&cluster_id) {
            if let Some(ext) = session.external_prometheus() {
                if let Ok(tuples) = ext.fetch_volume_stats(ns_filter).await {
                    prom_tuples = tuples;
                }
            } else if let Ok(Some(prom_svc)) = self.pool.discover_prometheus(&cluster_id).await
                && let Ok(tuples) =
                    fetch_prometheus_volume_stats(&session.effective_client(), &prom_svc, ns_filter)
                        .await
            {
                prom_tuples = tuples;
            }
        }

        // 2. Scrape kubelet stats summary for cached Nodes (bounded, graceful on 403/404).
        let node_names: Vec<String> = snap
            .resources_by_kind
            .iter()
            .filter(|(k, _)| k.ends_with("/Node"))
            .flat_map(|(_, rows)| rows.iter())
            .map(|r| r.key.name.clone())
            .take(64)
            .collect();
        let mut kubelet_stats = Vec::new();
        if self.pool.session(&cluster_id).is_ok() {
            for node_name in node_names {
                if let Ok(stats) = self
                    .pool
                    .fetch_kubelet_node_stats(&cluster_id, &node_name)
                    .await
                {
                    kubelet_stats.push(stats);
                }
            }
        }

        let ns_owned = ns_filter.map(str::to_owned);
        let rows = tokio::task::spawn_blocking(move || {
            let mut rows = compute_pvc_disk_usage(&snap, &kubelet_stats, &prom_tuples);
            if let Some(ref ns) = ns_owned {
                rows.retain(|r| r.pvc_key.namespace.as_deref() == Some(ns.as_str()));
            }
            rows
        })
        .await
        .map_err(|e| AppError::internal(format!("pvc disk usage task failed: {e}")))?;
        drop(events.send(CoreEvent::PvcDiskUsageReady(rows)).await);
        Ok(())
    }

    pub(crate) async fn handle_save_cluster_workspace(
        &self,
        workspace: ClusterWorkspaceDef,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if workspace.id.trim().is_empty() || workspace.name.trim().is_empty() {
            return Err(AppError::validation(
                "cluster workspace `id` and `name` must not be empty",
            ));
        }
        let mut cfg = self.config();
        if let Some(existing) = cfg
            .cluster_workspaces
            .iter_mut()
            .find(|w| w.id == workspace.id)
        {
            *existing = workspace;
        } else {
            cfg.cluster_workspaces.push(workspace);
        }
        let workspaces = cfg.cluster_workspaces.clone();
        let paths = self.paths();
        let cfg_save = cfg.clone();
        tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
            .await
            .map_err(|e| {
                AppError::internal(format!("save_cluster_workspace task failed: {e}"))
            })??;
        self.replace_in_memory_config(cfg);
        drop(
            events
                .send(CoreEvent::ClusterWorkspacesUpdated(workspaces))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_delete_cluster_workspace(
        &self,
        workspace_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        cfg.cluster_workspaces.retain(|w| w.id != workspace_id);
        let workspaces = cfg.cluster_workspaces.clone();
        let paths = self.paths();
        let cfg_save = cfg.clone();
        tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
            .await
            .map_err(|e| {
                AppError::internal(format!("delete_cluster_workspace task failed: {e}"))
            })??;
        self.replace_in_memory_config(cfg);
        drop(
            events
                .send(CoreEvent::ClusterWorkspacesUpdated(workspaces))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_global_search_across_clusters(
        &self,
        query: GlobalSearchQuery,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snaps: Vec<ClusterSnapshot> = self.snapshot_map_clone().into_values().collect();
        let hits = tokio::task::spawn_blocking(move || {
            let refs: Vec<&ClusterSnapshot> = snaps.iter().collect();
            global_search_snapshots(&refs, &query)
        })
        .await
        .map_err(|e| AppError::internal(format!("global search task failed: {e}")))?;
        drop(events.send(CoreEvent::GlobalSearchResults(hits)).await);
        Ok(())
    }

    pub(crate) async fn handle_unlock_cluster_temporarily(
        &self,
        cluster_id: ClusterId,
        confirmation_name: String,
        duration: BreakGlassDuration,
        reason: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let cluster_name = cfg
            .cluster_overrides
            .get(&cluster_id)
            .and_then(|ov| ov.display_name.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                self.cached_catalog_entries()
                    .into_iter()
                    .find(|e| e.cluster_id == cluster_id)
                    .map(|e| e.display_name)
            })
            .unwrap_or_else(|| cluster_id.0.clone());

        let now_ms = current_epoch_ms();
        let state = self.break_glass().unlock(
            &cluster_id,
            &cluster_name,
            &confirmation_name,
            duration,
            reason,
            &cfg,
            now_ms,
        )?;

        // Record SQLite `break_glass_unlock` audit trail entry (`F-20.8`). If the audit write
        // fails, immediately revoke the in-memory unlock so the cluster never stays unlocked
        // without an audit trail or auto-relock timer.
        let store = Arc::clone(self.store());
        let cid_audit = cluster_id.clone();
        let detail = format!(
            "Break-Glass unlock granted for `{}` (duration={}, expires_at={}, reason={})",
            state.cluster_name,
            state.duration.label(),
            state.expires_at_epoch_ms,
            state.reason.as_deref().unwrap_or("none")
        );
        let audit_res = tokio::task::spawn_blocking(move || {
            SafetyGuard::record_break_glass_audit(
                &store,
                &cid_audit,
                "break_glass_unlock",
                &detail,
                now_ms,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("break-glass audit task failed: {e}")))
        .and_then(|inner| inner);
        if let Err(err) = audit_res {
            let _ = self.break_glass().revoke(&cluster_id);
            return Err(err);
        }

        let shard = self.snapshot_shard(&cluster_id);
        if let Ok(mut entry) = shard.write() {
            entry.snapshot.read_only = self.is_effective_read_only_now(&cluster_id, &cfg);
        }

        // Schedule cancellable auto-relock timer that audits `break_glass_relock` & broadcasts
        // `CoreEvent::BreakGlassStateUpdated` on expiry (`F-20.8`).
        let gen_id = self.next_break_glass_gen();
        let timer_cancel = CancellationToken::new();
        if let Ok(mut guard) = self.break_glass_timers().write()
            && let Some((_, prev)) =
                guard.insert(cluster_id.clone(), (gen_id, timer_cancel.clone()))
        {
            prev.cancel();
        }
        let bg_store = Arc::clone(self.break_glass());
        let imp_store = Arc::clone(self.impersonation());
        let bg_timers = Arc::clone(self.break_glass_timers());
        let sql_store = Arc::clone(self.store());
        let config_bg = self.config_arc();
        let observer_arc = self.event_observer_arc();
        let snapshots_bg = self.snapshots_arc();
        let cid_bg = cluster_id.clone();
        let wait_dur = Duration::from_secs(duration.as_secs());
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = timer_cancel.cancelled() => return,
                () = tokio::time::sleep(wait_dur) => {}
            }
            let expired_now = current_epoch_ms();
            let expired = bg_store.prune_expired(expired_now);
            if let Ok(mut guard) = bg_timers.write()
                && matches!(guard.get(&cid_bg), Some((g, _)) if *g == gen_id)
            {
                guard.remove(&cid_bg);
            }
            if !expired.is_empty() {
                let expired_copy = expired.clone();
                drop(
                    tokio::task::spawn_blocking(move || {
                        for st in &expired_copy {
                            let msg = format!(
                                "Break-Glass unlock expired automatically (duration={}, unlocked_at={}, expired_at={})",
                                st.duration.label(),
                                st.unlocked_at_epoch_ms,
                                st.expires_at_epoch_ms
                            );
                            drop(SafetyGuard::record_break_glass_audit(
                                &sql_store,
                                &st.cluster_id,
                                "break_glass_relock",
                                &msg,
                                expired_now,
                            ));
                        }
                    })
                    .await,
                );
                let live_cfg = config_bg.read().map(|g| g.clone()).unwrap_or_default();
                for st in &expired {
                    let effective_ro = SafetyGuard::is_effective_read_only_full(
                        &st.cluster_id,
                        &live_cfg,
                        &bg_store,
                        &imp_store,
                        expired_now,
                    );
                    let shard_opt = snapshots_bg
                        .read()
                        .ok()
                        .and_then(|g| g.get(&st.cluster_id).cloned());
                    if let Some(shard_st) = shard_opt
                        && let Ok(mut entry) = shard_st.write()
                    {
                        entry.snapshot.read_only = effective_ro;
                    }
                }
                let remaining = bg_store.active_states(expired_now);
                let ev = CoreEvent::BreakGlassStateUpdated(remaining);
                if let Ok(obs_guard) = observer_arc.read()
                    && let Some(obs) = obs_guard.as_ref()
                {
                    obs(&ev);
                }
            }
        });

        let active = self.break_glass().active_states(now_ms);
        let ev = CoreEvent::BreakGlassStateUpdated(active);
        drop(events.send(ev).await);
        Ok(())
    }

    pub(crate) async fn handle_relock_cluster(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if let Ok(mut guard) = self.break_glass_timers().write()
            && let Some((_, tok)) = guard.remove(&cluster_id)
        {
            tok.cancel();
        }
        let removed = self.break_glass().revoke(&cluster_id);
        let now_ms = current_epoch_ms();
        let store = Arc::clone(self.store());
        let cid_audit = cluster_id.clone();
        let detail = match removed {
            Some(prev) => format!(
                "Break-Glass unlock manually revoked for `{}` (was unlocked at {}, scheduled expiry {})",
                prev.cluster_name, prev.unlocked_at_epoch_ms, prev.expires_at_epoch_ms
            ),
            None => format!("Manual Break-Glass relock requested for `{cluster_id}`"),
        };
        tokio::task::spawn_blocking(move || {
            SafetyGuard::record_break_glass_audit(
                &store,
                &cid_audit,
                "break_glass_revoke",
                &detail,
                now_ms,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("break-glass revoke audit task failed: {e}")))??;

        let cfg = self.config();
        let shard = self.snapshot_shard(&cluster_id);
        if let Ok(mut entry) = shard.write() {
            entry.snapshot.read_only = self.is_effective_read_only_now(&cluster_id, &cfg);
        }

        let active = self.break_glass().active_states(now_ms);
        let ev = CoreEvent::BreakGlassStateUpdated(active);
        drop(events.send(ev).await);
        Ok(())
    }

    // =========================================================================
    // F-23 Pillar 3.21 Expansion Handlers (`F-23.1` through `F-23.10`)
    // =========================================================================

    pub(crate) async fn handle_configure_team_sync(
        &self,
        mut sync_cfg: TeamSyncConfig,
        passphrase: Option<RedactedSecret>,
        backend_secret: Option<RedactedSecret>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let keychain = Arc::clone(self.keychain());
        let paths = self.paths();
        let mut app_cfg = self.config();
        let (updated_cfg, space_id, rev, sha) = tokio::task::spawn_blocking(move || {
            // Preserve existing Keychain refs and sync cursor when incoming fields are `None` / 0
            // for the same space/backend kind so unrelated UI toggles never wipe credentials (`BUG-P5-01`).
            preserve_existing_team_sync_refs(
                &app_cfg.team_sync,
                &mut sync_cfg,
                passphrase.is_some(),
                backend_secret.is_some(),
            );
            store_team_sync_secrets(
                &mut sync_cfg,
                passphrase.as_ref(),
                backend_secret.as_ref(),
                keychain.as_ref(),
            )?;
            let space_id = sync_cfg.space_id.clone();
            let rev = sync_cfg.last_synced_revision;
            let sha = sync_cfg.last_synced_sha256.clone().unwrap_or_default();
            app_cfg.team_sync = sync_cfg;
            save_config_atomic(&paths, &app_cfg)?;
            Ok::<_, AppError>((app_cfg, space_id, rev, sha))
        })
        .await
        .map_err(|e| AppError::internal(format!("configure_team_sync task failed: {e}")))??;

        self.replace_in_memory_config(updated_cfg.clone());
        drop(
            events
                .send(CoreEvent::ConfigLoaded(Box::new(updated_cfg)))
                .await,
        );
        let report = TeamSyncStatusReport {
            space_id: space_id.clone(),
            revision: rev,
            bundle_sha256: sha,
            action: "configured".to_owned(),
            conflict_detected: false,
            changed_sections: Vec::new(),
            message: Some(format!("Configured encrypted team sync space `{space_id}`")),
        };
        drop(events.send(CoreEvent::TeamSyncStatusUpdated(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_team_sync_spaces(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let spaces = list_team_sync_spaces(&cfg, self.keychain().as_ref()).await?;
        drop(events.send(CoreEvent::TeamSyncSpacesListed(spaces)).await);
        Ok(())
    }

    pub(crate) async fn handle_preview_team_sync_diff(
        &self,
        space_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let report = preview_team_sync_diff(
            &space_id,
            &cfg,
            &self.paths(),
            self.store(),
            self.keychain().as_ref(),
            current_epoch_ms(),
        )
        .await?;
        drop(events.send(CoreEvent::TeamSyncStatusUpdated(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_pull_team_sync_space(
        &self,
        space_id: String,
        allow_import_plugins: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let report = pull_team_sync_space(
            &space_id,
            allow_import_plugins,
            &mut cfg,
            &self.paths(),
            self.store(),
            self.keychain().as_ref(),
            current_epoch_ms(),
        )
        .await?;
        self.replace_in_memory_config(cfg.clone());
        drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        drop(events.send(CoreEvent::TeamSyncStatusUpdated(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_push_team_sync_space(
        &self,
        space_id: String,
        force: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let report = push_team_sync_space(
            &space_id,
            force,
            &mut cfg,
            &self.paths(),
            self.store(),
            self.keychain().as_ref(),
            current_epoch_ms(),
        )
        .await?;
        self.replace_in_memory_config(cfg.clone());
        drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        drop(events.send(CoreEvent::TeamSyncStatusUpdated(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_resolve_team_sync_conflict(
        &self,
        space_id: String,
        resolution: SyncConflictResolution,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let report = resolve_team_sync_conflict(
            &space_id,
            resolution,
            &mut cfg,
            &self.paths(),
            self.store(),
            self.keychain().as_ref(),
            current_epoch_ms(),
        )
        .await?;
        self.replace_in_memory_config(cfg.clone());
        drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        drop(events.send(CoreEvent::TeamSyncStatusUpdated(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_start_web_server(
        &self,
        web_cfg: WebServerConfig,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let backend = self.resolve_web_server_backend();
        let state = self.web_server().start(web_cfg, backend).await?;
        let ev = CoreEvent::WebServerStatusUpdated(state);
        drop(events.send(ev).await);
        Ok(())
    }

    pub(crate) async fn handle_stop_web_server(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let state = self.web_server().stop_async().await;
        let ev = CoreEvent::WebServerStatusUpdated(state);
        drop(events.send(ev).await);
        Ok(())
    }

    pub(crate) async fn handle_get_web_server_status(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let state = self.web_server().status();
        drop(events.send(CoreEvent::WebServerStatusUpdated(state)).await);
        Ok(())
    }

    pub(crate) async fn handle_fetch_hubble_l7_flows(
        &self,
        filter: HubbleStreamFilter,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let ns_filter = filter
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut batch = HubbleFlowBatch {
            cluster_id: filter.cluster_id.clone(),
            flows: Vec::new(),
            service_summaries: Vec::new(),
            topology_edges: Vec::new(),
        };

        if let Ok(session) = self.pool.session(&filter.cluster_id) {
            let prom_snap = if let Some(ext) = session.external_prometheus() {
                ext.query_hubble_l7_metrics(ns_filter).await.ok()
            } else if let Ok(Some(prom_svc)) =
                self.pool.discover_prometheus(&filter.cluster_id).await
            {
                query_hubble_l7_metrics(&session.effective_client(), &prom_svc, ns_filter)
                    .await
                    .ok()
            } else {
                None
            };
            if let Some(snap) = prom_snap {
                batch.service_summaries = snap.summaries;
                batch.topology_edges = snap.edges;
            }
        }

        drop(events.send(CoreEvent::HubbleFlowBatchReady(batch)).await);
        Ok(())
    }

    pub(crate) async fn handle_start_hubble_flow_stream(
        &self,
        filter: HubbleStreamFilter,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let cid = filter.cluster_id.clone();
        let gen_id = self.next_hubble_gen();
        let child_cancel = cancel.child_token();
        if let Ok(mut guard) = self.hubble_bridges().write()
            && let Some((_, prev)) = guard.insert(cid.clone(), (gen_id, child_cancel.clone()))
        {
            prev.cancel();
        }

        let (batch_tx, mut batch_rx) = mpsc::channel::<HubbleFlowBatch>(32);
        let bridge =
            HubbleBridgeHandle::spawn(filter, None, batch_tx, child_cancel.clone()).await?;

        let fwd_events = events.clone();
        let fwd_cancel = child_cancel.clone();
        let mut fwd = tokio::spawn(async move {
            while let Some(batch) = tokio::select! {
                biased;
                () = fwd_cancel.cancelled() => None,
                item = batch_rx.recv() => item,
            } {
                if fwd_events
                    .send(CoreEvent::HubbleFlowBatchReady(batch))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let bridge_res = if let Some(join_handle) = bridge.into_join_handle() {
            tokio::select! {
                biased;
                () = child_cancel.cancelled() => Ok(()),
                res = join_handle => match res {
                    Ok(inner) => inner,
                    Err(e) => Err(AppError::internal(format!("hubble bridge task failed: {e}"))),
                },
            }
        } else {
            Ok(())
        };

        child_cancel.cancel();
        if tokio::time::timeout(Duration::from_secs(2), &mut fwd)
            .await
            .is_err()
        {
            fwd.abort();
        }
        if let Ok(mut guard) = self.hubble_bridges().write()
            && matches!(guard.get(&cid), Some((g, _)) if *g == gen_id)
        {
            guard.remove(&cid);
        }
        bridge_res
    }

    pub(crate) async fn handle_stop_hubble_flow_stream(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if let Ok(mut guard) = self.hubble_bridges().write()
            && let Some((_, tok)) = guard.remove(&cluster_id)
        {
            tok.cancel();
        }
        drop(
            events
                .send(CoreEvent::WarningToast(format!(
                    "Stopped Hubble flow stream for `{cluster_id}`"
                )))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_build_optimization_plan(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let plan = self
            .compute_optimization_plan(&cluster_id, namespace.as_deref())
            .await?;
        self.store_optimization_plan(cluster_id, plan.clone());
        drop(events.send(CoreEvent::OptimizationPlanReady(plan)).await);
        Ok(())
    }

    async fn compute_optimization_plan(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
    ) -> Result<clustivo_types::OptimizationPlan, AppError> {
        let snap = self.snapshot_or_empty(cluster_id);
        let pricing = self.config().pricing;
        let store = Arc::clone(self.store());
        let cid_bg = cluster_id.clone();
        let ns_owned = namespace
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let security = self.all_security_reports(cluster_id, ns_owned.as_deref());
        let runtime_alerts = self
            .runtime_alerts()
            .list_alerts(cluster_id, ns_owned.as_deref());
        let now_ms = current_epoch_ms();

        tokio::task::spawn_blocking(move || {
            let mut rightsizing = compute_rightsizing_recommendations(&[&snap], &pricing);
            if let Some(ref ns) = ns_owned {
                rightsizing.retain(|r| &r.namespace == ns);
            }
            let orphans = scan_orphaned_resources_with_verified_crds(
                &snap,
                ns_owned.as_deref(),
                &[],
                None,
                now_ms,
            );
            let (suppressed_rule_ids, suppressed_targets) =
                load_sanitizer_suppressions(&store, &cid_bg);
            let sanitizer = run_sanitizer_with_options(
                &snap,
                &SanitizerOptions {
                    now_epoch_ms: now_ms,
                    tls_expiry_warn_days: 30,
                    suppressed_rule_ids,
                    suppressed_targets,
                },
            );
            let topology = build_topology(
                &snap,
                &TopologyOptions {
                    namespace: ns_owned.clone(),
                    ..TopologyOptions::default()
                },
            );
            let reachability =
                compute_reachability(&snap, ns_owned.as_deref().unwrap_or("default"));
            let rbac = build_rbac_subject_tree(&snap);
            let cloud_iam = analyze_cloud_iam(&snap, now_ms);
            let attack_paths = analyze_attack_paths_with_scope(
                &snap,
                &topology,
                &reachability,
                &rbac,
                &cloud_iam,
                &security,
                &runtime_alerts,
                ns_owned.as_deref(),
                now_ms,
            );
            let mut plan = orchestrate_optimization_plan(
                &snap,
                &rightsizing,
                &orphans,
                &sanitizer,
                None,
                Some(&attack_paths),
                now_ms,
            );
            if let Some(ref ns) = ns_owned {
                plan.proposals
                    .retain(|p| p.target.namespace.as_deref() == Some(ns.as_str()));
            }
            plan
        })
        .await
        .map_err(|e| AppError::internal(format!("optimization plan task failed: {e}")))
    }

    pub(crate) async fn handle_create_gitops_pr(
        &self,
        req: GitOpsPrRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let plan = match self.cached_optimization_plan(&req.cluster_id) {
            Some(cached) => cached,
            None => {
                let fresh = self
                    .compute_optimization_plan(&req.cluster_id, None)
                    .await?;
                self.store_optimization_plan(req.cluster_id.clone(), fresh.clone());
                fresh
            }
        };
        let result = execute_gitops_pr(&req, &plan, Some(self.store()), current_epoch_ms()).await?;
        drop(events.send(CoreEvent::GitOpsPrCompleted(result)).await);
        Ok(())
    }

    pub(crate) async fn handle_probe_local_cluster_providers(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let providers = probe_local_cluster_providers().await;
        drop(
            events
                .send(CoreEvent::LocalClusterProvidersReady(providers))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_run_local_cluster_action(
        &self,
        cmd: &CoreCommand,
        spec: &LocalClusterActionSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let cluster_aliases = cmd
            .target_cluster_id()
            .map(|cid| self.accepted_cluster_aliases(cid))
            .unwrap_or_default();
        let alias_refs: Vec<&str> = cluster_aliases.iter().map(String::as_str).collect();
        if let Err(err) = SafetyGuard::check_command_full(
            cmd,
            &cfg,
            self.break_glass(),
            self.impersonation(),
            current_epoch_ms(),
            &alias_refs,
        ) {
            drop(
                self.audit_mutation_async(cmd, &format!("BLOCKED: {}", err.message))
                    .await,
            );
            return Err(err);
        }

        // Bind `vcluster` invocations strictly to a scoped KUBECONFIG for `spec.host_cluster_id`
        // so ambient `~/.kube/config` is never read or mutated (`DR-02`).
        let (_ephemeral_guard, host_kc_path, host_ctx_name) =
            if matches!(spec.provider, LocalClusterProvider::VCluster) {
                let host_cid = spec.host_cluster_id.as_ref().ok_or_else(|| {
                    AppError::validation("vcluster actions require an explicit host_cluster_id")
                })?;
                let guard = self
                    .build_scoped_ephemeral_kubeconfig(host_cid, spec.host_namespace.clone())
                    .await?;
                let path = guard.path().to_path_buf();
                (Some(guard), Some(path), None::<String>)
            } else {
                (None, None, None)
            };

        let result = run_local_cluster_action_with_host_kubeconfig(
            spec,
            &self.paths(),
            None,
            host_kc_path.as_deref(),
            host_ctx_name.as_deref(),
        )
        .await?;
        if matches!(
            spec.provider,
            LocalClusterProvider::VCluster | LocalClusterProvider::DevPod
        ) && !matches!(spec.action, LocalClusterActionKind::ImportKubeconfig)
        {
            drop(self.audit_mutation_async(cmd, &result.summary).await);
        }

        if let Some(ref imported_path) = result.imported_kubeconfig_path {
            let mut cfg = self.config();
            if !cfg.kubeconfig_paths.contains(imported_path) {
                cfg.kubeconfig_paths.push(imported_path.clone());
                let paths = self.paths();
                let cfg_save = cfg.clone();
                if tokio::task::spawn_blocking(move || save_config_atomic(&paths, &cfg_save))
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    self.replace_in_memory_config(cfg);
                    drop(self.handle_reload_kubeconfigs(events).await);
                    drop(self.handle_check_kubeconfig_permissions(events).await);
                }
            }
        }

        drop(
            events
                .send(CoreEvent::LocalClusterActionCompleted(result))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_cluster_api(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snap = self.snapshot_or_empty(&cluster_id);
        if let Ok(session) = self.pool.session(&cluster_id)
            && let Ok(capi_raw) =
                fetch_capi_resources(&session.effective_client(), namespace.as_deref()).await
        {
            merge_raw_json_objects_into_snapshot(&mut snap, &cluster_id, capi_raw.all_objects());
        }
        let now_ms = current_epoch_ms();
        let report = tokio::task::spawn_blocking(move || inspect_cluster_api(&snap, now_ms))
            .await
            .map_err(|e| AppError::internal(format!("CAPI inspection task failed: {e}")))?;
        drop(events.send(CoreEvent::ClusterApiReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_probe_traffic_intercept_tools(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let tools = probe_traffic_intercept_tools().await;
        drop(
            events
                .send(CoreEvent::TrafficInterceptToolsReady(tools))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_preview_traffic_intercept(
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

    pub(crate) async fn handle_launch_traffic_intercept(
        &self,
        cmd: &CoreCommand,
        session_id: TerminalSessionId,
        spec: TrafficInterceptSpec,
        size: TerminalSize,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        // Generate preview and (for MirrorD) persist a `0o600` temp JSON intercept config file.
        struct TempInterceptCfgGuard(Option<PathBuf>);
        impl Drop for TempInterceptCfgGuard {
            fn drop(&mut self) {
                if let Some(path) = self.0.take() {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        drop(handle.spawn_blocking(move || {
                            drop(std::fs::remove_file(path));
                        }));
                    } else {
                        drop(std::fs::remove_file(path));
                    }
                }
            }
        }

        let initial_preview = preview_traffic_intercept(&spec, None)?;
        let temp_cfg_guard = TempInterceptCfgGuard(
            if let Some(ref cfg_json) = initial_preview.generated_config_json {
                let paths = self.paths();
                let sid = session_id.0.clone();
                let json_copy = cfg_json.clone();
                let written = tokio::task::spawn_blocking(move || {
                    write_temp_intercept_config(&paths, &sid, &json_copy)
                })
                .await
                .map_err(|e| AppError::internal(format!("intercept config task failed: {e}")))??;
                Some(written)
            } else {
                None
            },
        );

        let preview = preview_traffic_intercept(&spec, temp_cfg_guard.0.as_deref())?;
        let (binary, args) = preview
            .argv
            .split_first()
            .ok_or_else(|| AppError::validation("traffic intercept argv cannot be empty"))?;

        let summary = format!(
            "Launched {:?} ({:?}) intercept targeting {}",
            spec.tool,
            spec.mode,
            spec.target.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);

        let login_path = resolve_login_shell_path().await;
        let cfg = self.config();
        let (net_profile, proxy_secret) = self
            .resolve_network_profile_and_secret(&spec.target.cluster_id)
            .await;
        let (pty_env, pty_secret_env, effective_login_path) = build_local_pty_env_and_path(
            net_profile.as_ref(),
            proxy_secret.as_deref(),
            cfg.kube_binary_overrides.get(&spec.target.cluster_id),
            login_path,
        );
        let ephemeral_kubeconfig = self
            .build_scoped_ephemeral_kubeconfig(
                &spec.target.cluster_id,
                spec.target.namespace.clone(),
            )
            .await?;

        let pty_cfg = LocalPtyConfig {
            shell: Some(binary.clone()),
            args: args.to_vec(),
            size,
            kubeconfig_path: None,
            ephemeral_kubeconfig: Some(ephemeral_kubeconfig),
            login_path: effective_login_path,
            context_name: Some(spec.target.cluster_id.0.clone()),
            namespace: spec.target.namespace.clone(),
            env: pty_env,
            secret_env: pty_secret_env,
            ..LocalPtyConfig::default()
        };

        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "traffic_intercept_launch".to_owned(),
                    summary,
                })
                .await,
        );

        let run_res = self
            .run_local_pty_session(
                session_id,
                pty_cfg,
                Some(spec.target.cluster_id),
                events,
                cancel,
            )
            .await;

        drop(temp_cfg_guard);
        run_res
    }

    pub(crate) async fn handle_inspect_pipelines(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snap = self.snapshot_or_empty(&cluster_id);
        if let Ok(session) = self.pool.session(&cluster_id)
            && let Ok(pipe_raw) =
                fetch_pipeline_resources(&session.effective_client(), namespace.as_deref()).await
        {
            merge_raw_json_objects_into_snapshot(&mut snap, &cluster_id, pipe_raw.all_objects());
        }
        let now_ms = current_epoch_ms();
        let report = tokio::task::spawn_blocking(move || {
            let mut report = inspect_pipelines(&snap, now_ms);
            let mut cards = extract_workload_idp_cards(&snap);
            for card in report.idp_cards.drain(..) {
                if !cards
                    .iter()
                    .any(|c| c.workload_key == card.workload_key && c.https_url == card.https_url)
                {
                    cards.push(card);
                }
            }
            // Security invariant (`F-23.7`): re-validate every URL strictly as `https://` + `validate_external_url`.
            cards.retain(|card| {
                card.https_url.starts_with("https://")
                    && validate_external_url(&card.https_url).is_ok()
            });
            report.idp_cards = cards;
            report
        })
        .await
        .map_err(|e| AppError::internal(format!("pipelines inspection task failed: {e}")))?;
        drop(events.send(CoreEvent::PipelinesReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_inspect_runtime_security(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snap = self.snapshot_or_empty(&cluster_id);
        let mut extra_sources: Vec<RuntimeSecuritySource> = Vec::new();
        if let Ok(session) = self.pool.session(&cluster_id)
            && let Ok(raw_rt) =
                fetch_runtime_security_resources(&session.effective_client(), namespace.as_deref())
                    .await
        {
            if raw_rt.detected_falco {
                extra_sources.push(RuntimeSecuritySource::FalcoPodLogs);
            }
            if raw_rt.detected_tetragon {
                extra_sources.push(RuntimeSecuritySource::TetragonCrd);
            }
            merge_raw_json_objects_into_snapshot(
                &mut snap,
                &cluster_id,
                raw_rt.all_policy_objects(),
            );
        }

        let ring = Arc::clone(self.runtime_alerts());
        let webhook_state = self.falco_webhook().status();
        let now_ms = current_epoch_ms();
        let mut report = tokio::task::spawn_blocking(move || {
            build_runtime_security_report(
                &cluster_id,
                Some(&snap),
                &ring,
                webhook_state,
                namespace.as_deref(),
                now_ms,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("runtime security report task failed: {e}")))?;
        for src in extra_sources {
            if !report.detected_sources.contains(&src) {
                report.detected_sources.push(src);
            }
        }
        drop(
            events
                .send(CoreEvent::RuntimeSecurityReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_start_runtime_security_stream(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let session = self.pool.session(&cluster_id)?;
        let mut targets = find_runtime_security_pods(&session.effective_client()).await?;
        let gen_id = self.next_runtime_stream_gen();
        let child_cancel = cancel.child_token();
        if let Ok(mut guard) = self.runtime_stream_cancels().write()
            && let Some((_, prev)) =
                guard.insert(cluster_id.clone(), (gen_id, child_cancel.clone()))
        {
            prev.cancel();
        }

        if targets.is_empty() {
            if let Ok(mut guard) = self.runtime_stream_cancels().write()
                && matches!(guard.get(&cluster_id), Some((g, _)) if *g == gen_id)
            {
                guard.remove(&cluster_id);
            }
            let reason =
                format!("No Falco or Tetragon agent pods discovered in cluster `{cluster_id}`");
            drop(
                events
                    .send(CoreEvent::RuntimeSecurityStreamStopped {
                        cluster_id: cluster_id.clone(),
                        reason: reason.clone(),
                    })
                    .await,
            );
            drop(events.send(CoreEvent::WarningToast(reason)).await);
            return self
                .handle_inspect_runtime_security(cluster_id, namespace, events)
                .await;
        }

        // Cap simultaneous DaemonSet agent pod log streams to avoid FD/API-server spikes on large clusters.
        const MAX_RUNTIME_SEC_POD_STREAMS: usize = 12;
        if targets.len() > MAX_RUNTIME_SEC_POD_STREAMS {
            tracing::warn!(
                cluster = %cluster_id,
                discovered = targets.len(),
                cap = MAX_RUNTIME_SEC_POD_STREAMS,
                "capping Falco/Tetragon pod log stream fan-out"
            );
            targets.truncate(MAX_RUNTIME_SEC_POD_STREAMS);
        }

        let (alert_tx, mut alert_rx) = mpsc::channel::<RuntimeSecurityAlert>(128);
        let mut pod_tasks = Vec::new();
        for target in targets {
            let pool = Arc::clone(&self.pool);
            let cid = cluster_id.clone();
            let ns_filter = namespace
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let tx = alert_tx.clone();
            let pod_cancel = child_cancel.child_token();
            pod_tasks.push(tokio::spawn(async move {
                let (log_tx, mut log_rx) = mpsc::channel::<LogChunk>(64);
                let stream_spec = LogStreamSpec {
                    stream_id: LogStreamId::new(format!(
                        "runtime-sec-{}-{}-{}",
                        cid.0, target.namespace, target.pod_name
                    )),
                    cluster_id: cid.clone(),
                    namespace: target.namespace.clone(),
                    target: LogTarget::Pod {
                        name: target.pod_name.clone(),
                        container: target.container_name.clone(),
                    },
                    follow: true,
                    previous: false,
                    timestamps: false,
                    tail_lines: Some(50),
                    since_seconds: None,
                    max_concurrent_streams: 4,
                    include_init_containers: false,
                    watch_rollout: false,
                    additional_namespaces: Vec::new(),
                    additional_cluster_ids: Vec::new(),
                };
                let parser_cancel = pod_cancel.clone();
                let parser_cid = cid.clone();
                let pod_kind = target.kind;
                let mut parse_task = tokio::spawn(async move {
                    while let Some(chunk) = tokio::select! {
                        biased;
                        () = parser_cancel.cancelled() => None,
                        item = log_rx.recv() => item,
                    } {
                        for line in chunk.lines {
                            let raw_line = line.raw_or_plain();
                            let (clean_line, _) = strip_and_parse_ansi(raw_line);
                            let parsed = match pod_kind {
                                RuntimeSecurityPodKind::Falco => parse_falco_event_json(
                                    &parser_cid,
                                    RuntimeSecuritySource::FalcoPodLogs,
                                    &clean_line,
                                ),
                                RuntimeSecurityPodKind::Tetragon => {
                                    parse_tetragon_event_json(&parser_cid, &clean_line)
                                }
                            };
                            if let Some(mut alert) = parsed {
                                alert.message = SafetyGuard::redact_text_secrets(&alert.message);
                                if ns_filter
                                    .as_deref()
                                    .is_some_and(|want| alert.namespace.as_deref() != Some(want))
                                {
                                    continue;
                                }
                                if tx.send(alert).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
                drop(pool.stream_logs(stream_spec, log_tx, pod_cancel).await);
                drop(tokio::time::timeout(Duration::from_secs(1), &mut parse_task).await);
                parse_task.abort();
            }));
        }
        drop(alert_tx);

        loop {
            let first = tokio::select! {
                biased;
                () = child_cancel.cancelled() => None,
                item = alert_rx.recv() => item,
            };
            let Some(first_alert) = first else { break };
            let mut batch = vec![first_alert];
            while batch.len() < 64 {
                match alert_rx.try_recv() {
                    Ok(a) => batch.push(a),
                    Err(_) => break,
                }
            }
            self.runtime_alerts()
                .push_alerts(&cluster_id, batch.clone());
            let ev = CoreEvent::RuntimeSecurityAlertsBatch {
                cluster_id: cluster_id.clone(),
                alerts: batch,
            };
            if events.send(ev).await.is_err() {
                break;
            }
        }

        child_cancel.cancel();
        for task in pod_tasks {
            task.abort();
        }
        if let Ok(mut guard) = self.runtime_stream_cancels().write()
            && matches!(guard.get(&cluster_id), Some((g, _)) if *g == gen_id)
        {
            guard.remove(&cluster_id);
        }
        Ok(())
    }

    pub(crate) async fn handle_stop_runtime_security_stream(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if let Ok(mut guard) = self.runtime_stream_cancels().write()
            && let Some((_, tok)) = guard.remove(&cluster_id)
        {
            tok.cancel();
        }
        self.handle_inspect_runtime_security(cluster_id, None, events)
            .await
    }

    pub(crate) async fn handle_start_falco_webhook_receiver(
        &self,
        port: u16,
        auth_token: Option<RedactedSecret>,
        cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let default_cid = cluster_id
            .filter(|cid| !cid.as_str().trim().is_empty())
            .or_else(|| {
                self.cached_catalog_entries()
                    .into_iter()
                    .next()
                    .map(|e| e.cluster_id)
            })
            .unwrap_or_else(|| ClusterId::from("default"));
        let (notify_tx, mut notify_rx) =
            mpsc::channel::<(ClusterId, Vec<RuntimeSecurityAlert>)>(64);
        let state = self
            .falco_webhook()
            .start(
                FALCO_WEBHOOK_BIND_ADDR,
                port,
                auth_token,
                default_cid,
                Some(notify_tx),
            )
            .await?;

        self.stop_falco_forwarder();
        let observer_arc = self.event_observer_arc();
        let webhook_arc = Arc::clone(self.falco_webhook());
        let fwd_cancel = CancellationToken::new();
        let fwd_cancel_task = fwd_cancel.clone();
        let handle = tokio::spawn(async move {
            let mut last_status_emit: Option<std::time::Instant> = None;
            loop {
                let item = tokio::select! {
                    biased;
                    () = fwd_cancel_task.cancelled() => None,
                    item = notify_rx.recv() => item,
                };
                let Some((cid, alerts)) = item else { break };
                let ev = CoreEvent::RuntimeSecurityAlertsBatch {
                    cluster_id: cid,
                    alerts,
                };
                let should_emit_status =
                    last_status_emit.is_none_or(|t| t.elapsed() >= Duration::from_millis(500));
                let status_ev = if should_emit_status {
                    last_status_emit = Some(std::time::Instant::now());
                    Some(CoreEvent::FalcoWebhookStatusUpdated(webhook_arc.status()))
                } else {
                    None
                };
                if let Ok(obs_guard) = observer_arc.read()
                    && let Some(obs) = obs_guard.as_ref()
                {
                    obs(&ev);
                    if let Some(ref s_ev) = status_ev {
                        obs(s_ev);
                    }
                }
            }
        });
        self.set_falco_forwarder(fwd_cancel, handle);

        drop(
            events
                .send(CoreEvent::FalcoWebhookStatusUpdated(state))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_stop_falco_webhook_receiver(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.stop_falco_forwarder();
        let state = self.falco_webhook().stop_async().await;
        drop(
            events
                .send(CoreEvent::FalcoWebhookStatusUpdated(state))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_federation(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut snap = self.snapshot_or_empty(&cluster_id);
        if let Ok(session) = self.pool.session(&cluster_id)
            && let Ok(fed_raw) =
                fetch_federation_resources(&session.effective_client(), namespace.as_deref()).await
        {
            merge_raw_json_objects_into_snapshot(&mut snap, &cluster_id, fed_raw.all_objects());
        }
        let now_ms = current_epoch_ms();
        let report = tokio::task::spawn_blocking(move || inspect_federation(&snap, now_ms))
            .await
            .map_err(|e| AppError::internal(format!("federation inspection task failed: {e}")))?;
        drop(events.send(CoreEvent::FederationReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_render_template_preview(
        &self,
        req: TemplatePreviewRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let catalog_entries = self.cached_catalog_entries();
        let mut opts = LocalDriftOptions {
            include_cluster_only: false,
            ..LocalDriftOptions::default()
        };
        let mut target_k8s_version: Option<String> = None;
        let mut live_manifests: Vec<Value> = Vec::new();
        if let Some(ref cid) = req.cluster_id {
            let imp_spec = self.impersonation().get(cid).and_then(|s| s.spec);
            opts.scope = build_helm_cli_scope(
                &cfg,
                &catalog_entries,
                cid,
                req.namespace.as_deref().unwrap_or(""),
                imp_spec.as_ref(),
            );
            if let Some(ov) = cfg.kube_binary_overrides.get(cid) {
                if let Some(ref helm) = ov.helm_path
                    && !helm.trim().is_empty()
                {
                    opts.helm_binary = PathBuf::from(helm.trim());
                }
                if let Some(ref kubectl) = ov.kubectl_path
                    && !kubectl.trim().is_empty()
                {
                    opts.kubectl_binary = PathBuf::from(kubectl.trim());
                }
            }
            let snap = self.snapshot_or_empty(cid);
            target_k8s_version = snap.server_version.clone();
            if req.diff_against_live {
                live_manifests = extract_all_snapshot_manifests(&snap, req.namespace.as_deref())
                    .into_iter()
                    .map(|v| SafetyGuard::redact_json_secrets(&v))
                    .collect();
            }
        }

        let mut output = render_template_preview(&req, &live_manifests, &opts)
            .await
            .map_err(|e| AppError::internal(format!("template preview failed: {e}")))?;

        for doc in &mut output.documents {
            doc.rendered_yaml = SafetyGuard::redact_yaml_secrets(&doc.rendered_yaml);
        }
        for drift in &mut output.drift_entries {
            drift.local_yaml = SafetyGuard::redact_yaml_secrets(&drift.local_yaml);
            if let Some(ref live) = drift.live_yaml {
                drift.live_yaml = Some(SafetyGuard::redact_yaml_secrets(live));
            }
            drift.summary = SafetyGuard::redact_yaml_secrets(&drift.summary);
        }

        let source_kind = output.source_kind;
        let source_path = output.source_path;
        let documents = output.documents;
        let drift_entries = output.drift_entries;
        let source_files = output.source_files;
        let cli_warnings = output.cli_warnings;
        let now_ms = current_epoch_ms();

        let report = tokio::task::spawn_blocking(move || {
            let mut diagnostics = Vec::new();
            match source_kind {
                LocalManifestSourceKind::HelmChart => {
                    diagnostics.extend(lint_helm_template_sources(
                        &source_files,
                        target_k8s_version.as_deref(),
                    ));
                }
                LocalManifestSourceKind::Kustomize => {
                    let existing_files: Vec<String> =
                        source_files.iter().map(|(p, _)| p.clone()).collect();
                    for (rel_path, content) in &source_files {
                        let fname = Path::new(rel_path)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("");
                        if matches!(
                            fname,
                            "kustomization.yaml" | "kustomization.yml" | "Kustomization"
                        ) {
                            diagnostics.extend(lint_kustomization_yaml(
                                rel_path,
                                content,
                                &existing_files,
                            ));
                        }
                    }
                }
                LocalManifestSourceKind::RawYaml => {}
            }
            diagnostics.extend(lint_rendered_manifests(
                &documents,
                target_k8s_version.as_deref(),
            ));

            TemplatePreviewReport {
                source_kind,
                source_path,
                documents,
                drift_entries,
                diagnostics,
                cli_warnings,
                rendered_at_epoch_ms: now_ms,
            }
        })
        .await
        .map_err(|e| AppError::internal(format!("template lint task failed: {e}")))?;

        drop(events.send(CoreEvent::TemplatePreviewReady(report)).await);
        Ok(())
    }

    pub(crate) async fn handle_install_wasm_extension(
        &self,
        spec: WasmExtensionInstallSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let mut cfg = self.config();
        let (cfg, extensions) = tokio::task::spawn_blocking(move || {
            let exts = install_wasm_extension(&paths, &mut cfg, &spec)?;
            Ok::<_, AppError>((cfg, exts))
        })
        .await
        .map_err(|e| AppError::internal(format!("install_wasm_extension task failed: {e}")))??;
        self.replace_in_memory_config(cfg.clone());
        drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_set_wasm_extension_enabled(
        &self,
        extension_id: String,
        enabled: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let mut cfg = self.config();
        let (cfg, extensions) = tokio::task::spawn_blocking(move || {
            let exts = set_wasm_extension_enabled(&paths, &mut cfg, &extension_id, enabled)?;
            Ok::<_, AppError>((cfg, exts))
        })
        .await
        .map_err(|e| {
            AppError::internal(format!("set_wasm_extension_enabled task failed: {e}"))
        })??;
        self.replace_in_memory_config(cfg.clone());
        drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_remove_wasm_extension(
        &self,
        extension_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let mut cfg = self.config();
        let (cfg, extensions) = tokio::task::spawn_blocking(move || {
            let exts = remove_wasm_extension(&paths, &mut cfg, &extension_id)?;
            Ok::<_, AppError>((cfg, exts))
        })
        .await
        .map_err(|e| AppError::internal(format!("remove_wasm_extension task failed: {e}")))??;
        self.replace_in_memory_config(cfg.clone());
        drop(events.send(CoreEvent::ConfigLoaded(Box::new(cfg))).await);
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_dispatch_wasm_extension_readonly(
        &self,
        req: WasmHostDispatchRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let cfg = self.config();
        let result = tokio::task::spawn_blocking(move || {
            dispatch_wasm_extension_readonly(&paths, &cfg, &req)
        })
        .await
        .map_err(|e| AppError::internal(format!("wasm dispatch task failed: {e}")))??;
        drop(events.send(CoreEvent::WasmHostDispatchReady(result)).await);
        Ok(())
    }
}

fn preserve_existing_team_sync_refs(
    prev: &TeamSyncConfig,
    next: &mut TeamSyncConfig,
    has_new_passphrase: bool,
    has_new_backend_secret: bool,
) {
    let same_space =
        !prev.space_id.trim().is_empty() && prev.space_id.trim() == next.space_id.trim();
    if !has_new_passphrase && next.keychain_passphrase_ref.is_none() && same_space {
        next.keychain_passphrase_ref = prev.keychain_passphrase_ref.clone();
    }
    if same_space {
        if next.last_synced_revision == 0 && prev.last_synced_revision > 0 {
            next.last_synced_revision = prev.last_synced_revision;
        }
        if next.last_synced_sha256.is_none() {
            next.last_synced_sha256 = prev.last_synced_sha256.clone();
        }
    }
    if !has_new_backend_secret {
        match (&prev.backend, &mut next.backend) {
            (
                TeamSyncBackendKind::WebDav {
                    keychain_secret_ref: prev_ref,
                    ..
                },
                TeamSyncBackendKind::WebDav {
                    keychain_secret_ref: next_ref,
                    ..
                },
            ) => {
                if next_ref.is_none() {
                    *next_ref = prev_ref.clone();
                }
            }
            (
                TeamSyncBackendKind::S3Compatible {
                    keychain_access_key_ref: prev_ak,
                    keychain_secret_key_ref: prev_sk,
                    ..
                },
                TeamSyncBackendKind::S3Compatible {
                    keychain_access_key_ref: next_ak,
                    keychain_secret_key_ref: next_sk,
                    ..
                },
            ) => {
                if next_ak.is_none() {
                    *next_ak = prev_ak.clone();
                }
                if next_sk.is_none() {
                    *next_sk = prev_sk.clone();
                }
            }
            _ => {}
        }
    }
}

fn normalize_policy_pack_id<'a>(pack_id: &'a str, builtin_id: &'a str) -> &'a str {
    let trimmed = pack_id.trim();
    if trimmed.is_empty()
        || trimmed == "default"
        || trimmed == "default-guardrails"
        || trimmed == builtin_id
    {
        builtin_id
    } else {
        trimmed
    }
}

fn parse_external_prom_client_cert(
    raw_secret: Option<&str>,
) -> Option<ExternalPrometheusClientCert> {
    let raw = raw_secret?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(raw)
        && let (Some(cert), Some(key)) = (
            parsed.get("cert_pem").and_then(Value::as_str),
            parsed.get("key_pem").and_then(Value::as_str),
        )
    {
        return Some(ExternalPrometheusClientCert {
            cert_pem: cert.as_bytes().to_vec(),
            key_pem: key.as_bytes().to_vec(),
        });
    }
    if let (Some(cert_start), Some(key_start)) = (
        raw.find("-----BEGIN CERTIFICATE-----"),
        raw.find("-----BEGIN ")
            .and_then(|_| raw.find("PRIVATE KEY-----"))
            .and_then(|end| raw[..end].rfind("-----BEGIN ")),
    ) {
        let (cert_part, key_part) = if cert_start < key_start {
            (&raw[cert_start..key_start], &raw[key_start..])
        } else {
            (&raw[cert_start..], &raw[key_start..cert_start])
        };
        return Some(ExternalPrometheusClientCert {
            cert_pem: cert_part.trim().as_bytes().to_vec(),
            key_pem: key_part.trim().as_bytes().to_vec(),
        });
    }
    const MAX_PROM_CLIENT_CERT_BYTES: u64 = 1024 * 1024;
    if let Some((cert_path, key_path)) = raw.split_once("::")
        && let (Ok(cert_pem), Ok(key_pem)) = (
            read_bounded_local_file(Path::new(cert_path.trim()), MAX_PROM_CLIENT_CERT_BYTES),
            read_bounded_local_file(Path::new(key_path.trim()), MAX_PROM_CLIENT_CERT_BYTES),
        )
    {
        return Some(ExternalPrometheusClientCert { cert_pem, key_pem });
    }
    None
}

fn resolve_cli_binary_meta(
    override_path: Option<&Path>,
    default_name: &str,
) -> Option<(PathBuf, Option<std::time::SystemTime>, u64)> {
    let candidate = if let Some(path) = override_path {
        path.to_path_buf()
    } else {
        let path_env = std::env::var_os("PATH")?;
        let mut found = None;
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join(default_name);
            if p.is_file() {
                found = Some(p);
                break;
            }
            #[cfg(windows)]
            {
                let exe = dir.join(format!("{default_name}.exe"));
                if exe.is_file() {
                    found = Some(exe);
                    break;
                }
            }
        }
        found?
    };
    let meta = std::fs::metadata(&candidate).ok()?;
    Some((candidate, meta.modified().ok(), meta.len()))
}

fn build_node_patch_after_yaml(
    before_yaml: &str,
    _cluster_id: &ClusterId,
    node_name: &str,
    patch: &NodeTaintLabelPatch,
) -> String {
    let mut parsed = parse_drift_yaml_documents(before_yaml)
        .ok()
        .and_then(|mut docs| (!docs.is_empty()).then(|| docs.remove(0)))
        .unwrap_or_else(|| {
            json!({
                "metadata": { "name": node_name, "labels": {} },
                "spec": { "taints": [] }
            })
        });
    if let Some(labels) = parsed
        .pointer_mut("/metadata/labels")
        .and_then(Value::as_object_mut)
    {
        for rem in &patch.remove_labels {
            labels.remove(rem);
        }
        for (k, v) in &patch.add_labels {
            labels.insert(k.clone(), Value::String(v.clone()));
        }
    }
    if let Some(taints) = parsed
        .pointer_mut("/spec/taints")
        .and_then(Value::as_array_mut)
    {
        taints.retain(|t| {
            t.get("key")
                .and_then(Value::as_str)
                .is_none_or(|k| !patch.remove_taint_keys.iter().any(|r| r == k))
        });
        for taint in &patch.add_taints {
            taints.push(json!({
                "key": taint.key,
                "value": taint.value,
                "effect": taint.effect,
            }));
        }
    }
    json_to_yaml(&parsed).unwrap_or_else(|_| before_yaml.to_owned())
}

fn merge_raw_json_objects_into_snapshot(
    snapshot: &mut ClusterSnapshot,
    cluster_id: &ClusterId,
    objects: Vec<Value>,
) {
    for obj in objects {
        let Some(api_version) = obj.get("apiVersion").and_then(Value::as_str) else {
            continue;
        };
        let Some(kind_name) = obj.get("kind").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = obj.pointer("/metadata/name").and_then(Value::as_str) else {
            continue;
        };
        let namespace = obj
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let uid = obj
            .pointer("/metadata/uid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ResourceUid::from)
            .unwrap_or_else(|| {
                ResourceUid::from(format!(
                    "{api_version}/{kind_name}/{}/{name}",
                    namespace.as_deref().unwrap_or("_cluster")
                ))
            });
        let (group, version) = match api_version.split_once('/') {
            Some((g, v)) => (g.to_owned(), v.to_owned()),
            None => (String::new(), api_version.to_owned()),
        };
        let kind_ref = ResourceKindRef {
            group,
            version,
            kind: kind_name.to_owned(),
            plural: format!("{}s", kind_name.to_ascii_lowercase()),
            namespaced: namespace.is_some(),
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        };
        let canonical = kind_ref.canonical_key();
        let labels: BTreeMap<String, String> = obj
            .pointer("/metadata/labels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let annotations: BTreeMap<String, String> = obj
            .pointer("/metadata/annotations")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let rec = ResourceRecord {
            key: ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: kind_ref,
                namespace: namespace.clone(),
                name: name.to_owned(),
                uid,
            },
            labels,
            annotations,
            summary_json: Some(Arc::new(obj)),
            ..ResourceRecord::default()
        };
        let list = snapshot.kind_records_mut(canonical);
        if let Some(existing) = list
            .iter_mut()
            .find(|r| r.key.name == rec.key.name && r.key.namespace == rec.key.namespace)
        {
            *existing = rec;
        } else {
            list.push(rec);
        }
    }
}

pub(crate) fn resolve_kind_ref_for_manifest(
    discovered: &[ResourceKindRef],
    api_version: &str,
    kind: &str,
) -> Option<ResourceKindRef> {
    let (group, version) = match api_version.split_once('/') {
        Some((g, v)) => (g, v),
        None => ("", api_version),
    };
    if let Some(hit) = discovered
        .iter()
        .find(|k| k.kind == kind && k.group == group && k.version == version)
    {
        return Some(hit.clone());
    }
    if let Some(hit) = discovered.iter().find(|k| k.kind == kind) {
        return Some(hit.clone());
    }
    let (plural, namespaced, category) = match kind {
        "Pod" => ("pods", true, ResourceCategory::Workloads),
        "Deployment" => ("deployments", true, ResourceCategory::Workloads),
        "StatefulSet" => ("statefulsets", true, ResourceCategory::Workloads),
        "DaemonSet" => ("daemonsets", true, ResourceCategory::Workloads),
        "ReplicaSet" => ("replicasets", true, ResourceCategory::Workloads),
        "Job" => ("jobs", true, ResourceCategory::Workloads),
        "CronJob" => ("cronjobs", true, ResourceCategory::Workloads),
        "Service" => ("services", true, ResourceCategory::Networking),
        "Ingress" => ("ingresses", true, ResourceCategory::Networking),
        "NetworkPolicy" => ("networkpolicies", true, ResourceCategory::Networking),
        "ConfigMap" => ("configmaps", true, ResourceCategory::Config),
        "Secret" => ("secrets", true, ResourceCategory::Config),
        "PersistentVolumeClaim" => ("persistentvolumeclaims", true, ResourceCategory::Storage),
        "ServiceAccount" => ("serviceaccounts", true, ResourceCategory::Rbac),
        "Namespace" => ("namespaces", false, ResourceCategory::Cluster),
        "Node" => ("nodes", false, ResourceCategory::Cluster),
        "ClusterRole" => ("clusterroles", false, ResourceCategory::Rbac),
        "ClusterRoleBinding" => ("clusterrolebindings", false, ResourceCategory::Rbac),
        "HorizontalPodAutoscaler" => ("horizontalpodautoscalers", true, ResourceCategory::Config),
        _ => return None,
    };
    Some(ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced,
        short_names: Vec::new(),
        category,
    })
}

// --- Lens 2026 Sprints 2-3: Auto Scaling, Device Resources, Argo CD, Flux CD & External Secrets ---

fn flux_source_kind_ref(
    kind_name: &str,
    discovery: &clustivo_k8s::DiscoveryCache,
) -> ResourceKindRef {
    let fallback_group = match kind_name {
        "GitRepository" | "HelmRepository" | "HelmChart" | "OCIRepository" | "Bucket" => {
            "source.toolkit.fluxcd.io"
        }
        "ExternalArtifact" | "ArtifactGenerator" => "source.extensions.fluxcd.io",
        "Kustomization" => "kustomize.toolkit.fluxcd.io",
        "HelmRelease" => "helm.toolkit.fluxcd.io",
        "ResourceSet" | "ResourceSetInputProvider" | "FluxInstance" | "FluxReport" => {
            "fluxcd.controlplane.io"
        }
        "ImageRepository" | "ImagePolicy" | "ImageUpdateAutomation" => "image.toolkit.fluxcd.io",
        _ => "source.toolkit.fluxcd.io",
    };
    let (plural, fallback_version) = match kind_name {
        "GitRepository" => ("gitrepositories", "v1"),
        "HelmRepository" => ("helmrepositories", "v1"),
        "HelmChart" => ("helmcharts", "v1"),
        "OCIRepository" => ("ocirepositories", "v1"),
        "Bucket" => ("buckets", "v1"),
        "ExternalArtifact" => ("externalartifacts", "v1beta1"),
        "ArtifactGenerator" => ("artifactgenerators", "v1beta1"),
        "Kustomization" => ("kustomizations", "v1"),
        "HelmRelease" => ("helmreleases", "v2"),
        "ResourceSet" => ("resourcesets", "v1"),
        "ResourceSetInputProvider" => ("resourcesetinputproviders", "v1"),
        "ImageRepository" => ("imagerepositories", "v1"),
        "ImagePolicy" => ("imagepolicies", "v1"),
        "ImageUpdateAutomation" => ("imageupdateautomations", "v1"),
        _ => ("gitrepositories", "v1"),
    };
    let candidate = ResourceKindRef {
        group: fallback_group.to_owned(),
        version: fallback_version.to_owned(),
        kind: kind_name.to_owned(),
        plural: plural.to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Custom,
    };
    discovery
        .resolve_kind(&candidate)
        .map(|d| d.kind_ref)
        .unwrap_or(candidate)
}

impl RealCoreBackend {
    pub(crate) async fn handle_inspect_autoscaling(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let nodes = extract_snapshot_objects_of_kind(&snap, "Node");
        let pods = extract_snapshot_objects_of_kind(&snap, "Pod");
        let evs = extract_snapshot_objects_of_kind(&snap, "Event");
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            fetch_autoscaling_resources(&session.effective_client(), namespace.as_deref()).await?
        } else {
            AutoScalingRawSnapshot::default()
        };
        let now_ms = current_epoch_ms();
        let report = tokio::task::spawn_blocking(move || {
            let mut r = analyze_autoscaling_raw(
                &cluster_id,
                namespace.as_deref(),
                now_ms,
                &raw.hpas,
                &raw.scaled_objects,
                &raw.scaled_jobs,
                &raw.node_pools,
                &raw.node_claims,
                &raw.vpas,
                raw.cluster_autoscaler_status_cm.as_ref(),
                &nodes,
                &pods,
                &evs,
            );
            r.keda_installed = r.keda_installed || raw.detected_keda;
            r.karpenter_installed = r.karpenter_installed || raw.detected_karpenter;
            if raw.detected_cluster_autoscaler && r.cluster_autoscaler_summary.is_none() {
                r.cluster_autoscaler_summary = Some("Cluster Autoscaler detected".to_owned());
            }
            r
        })
        .await
        .map_err(|e| AppError::internal(format!("autoscaling analysis task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::AutoScalingReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_pause_keda_scaled_object(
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
        let _ = self.pool.merge_patch_object(key, patch, false).await?;
        let summary = format!(
            "{} KEDA ScaledObject {}",
            if paused { "Paused" } else { "Resumed" },
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "keda_pause".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_device_resources(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let nodes = extract_snapshot_objects_of_kind(&snap, "Node");
        let pods = extract_snapshot_objects_of_kind(&snap, "Pod");
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            fetch_dra_resources(&session.effective_client(), namespace.as_deref()).await?
        } else {
            DraRawSnapshot::default()
        };
        let report = tokio::task::spawn_blocking(move || {
            analyze_device_resources_raw(
                &cluster_id,
                namespace.as_deref(),
                raw.dra_api_version,
                &nodes,
                &pods,
                &raw.resource_claims,
                &raw.resource_claim_templates,
                &raw.device_classes,
                &raw.resource_slices,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("device resources analysis task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::DeviceResourcesReportReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_argocd(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            fetch_argocd_resources(&session.effective_client(), namespace.as_deref(), None).await?
        } else {
            ArgoCdRawSnapshot::default()
        };
        let report = tokio::task::spawn_blocking(move || {
            let mut analyses_raw = Vec::with_capacity(
                raw.analysis_runs.len()
                    + raw.analysis_templates.len()
                    + raw.cluster_analysis_templates.len(),
            );
            analyses_raw.extend(raw.analysis_runs.iter().cloned());
            analyses_raw.extend(raw.analysis_templates.iter().cloned());
            analyses_raw.extend(raw.cluster_analysis_templates.iter().cloned());
            let mut settings_cms = Vec::new();
            if let Some(cm) = raw.argocd_cm {
                settings_cms.push(cm);
            }
            if let Some(cm) = raw.argocd_rbac_cm {
                settings_cms.push(cm);
            }
            if let Some(cm) = raw.argocd_gpg_keys_cm {
                settings_cms.push(cm);
            }
            build_argo_cd_dashboard_report(
                &cluster_id,
                namespace.as_deref(),
                &raw.applications,
                &raw.application_sets,
                &raw.app_projects,
                &raw.rollouts,
                &analyses_raw,
                &raw.experiments,
                &raw.settings_secrets,
                &settings_cms,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("Argo CD dashboard task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::ArgoCdDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_argo_rollout_mutate(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: ArgoRolloutAction,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let (main_patch, status_patch_opt) = argo_rollout_action_patch(action, &now_rfc3339);
        if main_patch.as_object().is_some_and(|m| !m.is_empty()) {
            let _ = self.pool.merge_patch_object(key, main_patch, false).await?;
        }
        if let Some(status_patch) = status_patch_opt {
            self.pool.merge_patch_status(key, status_patch).await?;
        }
        let summary = format!(
            "Argo Rollout `{}` on {}",
            action.as_str(),
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: format!("argo_rollout_{}", action.as_str()),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_argocd_hard_refresh(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let patch = argocd_refresh_patch(true);
        let _ = self.pool.merge_patch_object(key, patch, false).await?;
        let summary = format!(
            "Triggered Argo CD hard refresh on {}",
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "argocd_hard_refresh".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_argocd_terminate_operation(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let patch = argocd_terminate_patch();
        let _ = self.pool.merge_patch_object(key, patch, false).await?;
        let summary = format!(
            "Terminated Argo CD operation on {}",
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "argocd_terminate_operation".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_fluxcd(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let events_raw = extract_snapshot_objects_of_kind(&snap, "Event");
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            fetch_flux_resources_with_discovery(
                &session.effective_client(),
                namespace.as_deref(),
                Some(&session.discovery),
            )
            .await?
        } else {
            FluxRawSnapshot::default()
        };
        let report = tokio::task::spawn_blocking(move || {
            let mut sources_raw = Vec::with_capacity(
                raw.git_repositories.len()
                    + raw.helm_repositories.len()
                    + raw.helm_charts.len()
                    + raw.oci_repositories.len()
                    + raw.buckets.len()
                    + raw.artifact_generators.len()
                    + raw.external_artifacts.len(),
            );
            sources_raw.extend(raw.git_repositories);
            sources_raw.extend(raw.helm_repositories);
            sources_raw.extend(raw.helm_charts);
            sources_raw.extend(raw.oci_repositories);
            sources_raw.extend(raw.buckets);
            sources_raw.extend(raw.artifact_generators);
            sources_raw.extend(raw.external_artifacts);

            let mut notifications_raw =
                Vec::with_capacity(raw.alerts.len() + raw.providers.len() + raw.receivers.len());
            notifications_raw.extend(raw.alerts);
            notifications_raw.extend(raw.providers);
            notifications_raw.extend(raw.receivers);

            let mut image_automations_raw = Vec::with_capacity(
                raw.image_repositories.len()
                    + raw.image_policies.len()
                    + raw.image_update_automations.len(),
            );
            image_automations_raw.extend(raw.image_repositories);
            image_automations_raw.extend(raw.image_policies);
            image_automations_raw.extend(raw.image_update_automations);

            build_flux_dashboard_report_full(
                &cluster_id,
                namespace.as_deref(),
                &sources_raw,
                &raw.kustomizations,
                &raw.helm_releases,
                &notifications_raw,
                &events_raw,
                FluxExtendedInputs {
                    flux_instances_raw: &raw.flux_instances,
                    flux_reports_raw: &raw.flux_reports,
                    resource_sets_raw: &raw.resource_sets,
                    input_providers_raw: &raw.resource_set_input_providers,
                    image_automations_raw: &image_automations_raw,
                    snapshot: Some(&snap),
                },
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("Flux CD dashboard task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::FluxCdDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    /// Reconciles ONLY the upstream Flux source referenced by a reconciler (`FL-07` `Pull Source`),
    /// or reconciles a Source directly. Refuses `ExternalArtifact` (read-only managed output).
    pub(crate) async fn handle_flux_pull_source(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let target_key = if matches!(
            key.kind.kind.as_str(),
            "GitRepository" | "HelmRepository" | "HelmChart" | "OCIRepository" | "Bucket"
        ) {
            key.clone()
        } else if key.kind.kind == "ExternalArtifact" {
            return Err(AppError::validation(
                "ExternalArtifact is managed by an ArtifactGenerator and cannot be pulled directly",
            ));
        } else {
            let reconciler_json: Option<Value> =
                match self.pool.fetch_resource_yaml(key, false).await {
                    Ok((_yaml, json_val)) => Some(json_val),
                    Err(_) => self.with_snapshot(&key.cluster_id, |snap| {
                        snap.resources_by_kind
                            .get(&key.kind.canonical_key())
                            .and_then(|list| {
                                list.iter().find(|r| {
                                    r.key.namespace == key.namespace && r.key.name == key.name
                                })
                            })
                            .and_then(|r| r.summary_json.as_deref().cloned())
                    }),
                };
            let Some(ref obj) = reconciler_json else {
                return Err(AppError::not_found(format!(
                    "could not resolve upstream sourceRef for {}",
                    key.display_qualified()
                )));
            };
            let Some((src_kind, src_ns_opt, src_name)) = extract_flux_source_ref(obj) else {
                return Err(AppError::validation(format!(
                    "{} does not declare a spec.sourceRef / spec.chartRef",
                    key.display_qualified()
                )));
            };
            if src_kind == "ExternalArtifact" {
                return Err(AppError::validation(
                    "Upstream source is an ExternalArtifact and cannot be pulled directly",
                ));
            }
            let session = self.pool.session(&key.cluster_id)?;
            ObjectKey {
                cluster_id: key.cluster_id.clone(),
                kind: flux_source_kind_ref(&src_kind, &session.discovery),
                namespace: src_ns_opt.or_else(|| key.namespace.clone()),
                name: src_name,
                uid: ResourceUid::default(),
            }
        };

        let src_patch = flux_reconcile_patch(&now_rfc3339);
        let _ = self
            .pool
            .merge_patch_object(&target_key, src_patch, false)
            .await?;
        let summary = format!("Pulled Flux source {}", target_key.display_qualified());
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "flux_pull_source".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_load_favorites(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = self.store().clone();
        let favs = tokio::task::spawn_blocking(move || store.list_favorites(None))
            .await
            .map_err(|e| AppError::internal(format!("favorites load task failed: {e}")))??;
        drop(events.send(CoreEvent::FavoritesUpdated(favs)).await);
        Ok(())
    }

    pub(crate) async fn handle_toggle_favorite(
        &self,
        mut fav: clustivo_types::FavoriteResourceRef,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if fav.pinned_at_epoch_ms == 0 {
            fav.pinned_at_epoch_ms = current_epoch_ms();
        }
        let store = self.store().clone();
        let (_added, all) = tokio::task::spawn_blocking(move || store.toggle_favorite(&fav))
            .await
            .map_err(|e| AppError::internal(format!("favorites toggle task failed: {e}")))??;
        drop(events.send(CoreEvent::FavoritesUpdated(all)).await);
        Ok(())
    }

    pub(crate) async fn handle_flux_force_sync(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_rfc3339 = format_rfc3339_utc(current_epoch_ms());
        let reconciler_json: Option<Value> = match self.pool.fetch_resource_yaml(key, false).await {
            Ok((_yaml, json_val)) => Some(json_val),
            Err(_) => self.with_snapshot(&key.cluster_id, |snap| {
                snap.resources_by_kind
                    .get(&key.kind.canonical_key())
                    .and_then(|list| {
                        list.iter()
                            .find(|r| r.key.namespace == key.namespace && r.key.name == key.name)
                    })
                    .and_then(|r| r.summary_json.as_deref().cloned())
            }),
        };

        let mut source_patched_label: Option<String> = None;
        if let Some(ref obj) = reconciler_json
            && let Some((src_kind, src_ns_opt, src_name)) = extract_flux_source_ref(obj)
            && let Ok(session) = self.pool.session(&key.cluster_id)
        {
            let src_ns = src_ns_opt.or_else(|| key.namespace.clone());
            let source_key = ObjectKey {
                cluster_id: key.cluster_id.clone(),
                kind: flux_source_kind_ref(&src_kind, &session.discovery),
                namespace: src_ns,
                name: src_name,
                uid: ResourceUid::default(),
            };
            let src_patch = flux_reconcile_patch(&now_rfc3339);
            let _ = self
                .pool
                .merge_patch_object(&source_key, src_patch, false)
                .await?;
            source_patched_label = Some(source_key.display_qualified());
        }

        let force_patch = flux_force_at_patch(&now_rfc3339);
        let _ = self
            .pool
            .merge_patch_object(key, force_patch, false)
            .await?;

        let summary = match source_patched_label {
            Some(src) => format!(
                "Force-synced Flux {} (after reconciling source {src})",
                key.display_qualified()
            ),
            None => format!("Force-synced Flux {}", key.display_qualified()),
        };
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "flux_force_sync".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_external_secrets(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            fetch_eso_resources(
                &session.effective_client(),
                namespace.as_deref(),
                Some(&session.discovery),
            )
            .await?
        } else {
            EsoRawSnapshot::default()
        };
        let report = tokio::task::spawn_blocking(move || {
            analyze_external_secrets_raw(
                &cluster_id,
                namespace.as_deref(),
                raw.eso_api_version,
                &raw.external_secrets,
                &raw.secret_stores,
                &raw.cluster_secret_stores,
                &raw.cluster_external_secrets,
                &raw.push_secrets,
                &raw.generators,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("External Secrets analysis task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::ExternalSecretsDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_cnpg(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            fetch_cnpg_resources(
                &session.effective_client(),
                namespace.as_deref(),
                Some(&session.discovery),
            )
            .await?
        } else {
            CnpgRawSnapshot::default()
        };
        let report = tokio::task::spawn_blocking(move || {
            analyze_cnpg_raw(
                &cluster_id,
                namespace.as_deref(),
                raw.api_version,
                &raw.clusters,
                &raw.backups,
                &raw.scheduled_backups,
                &raw.poolers,
                &raw.databases,
                &raw.catalogs,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("CloudNativePG analysis task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::CnpgDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_inspect_openeverest(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let raw = if let Ok(session) = self.pool.session(&cluster_id) {
            fetch_openeverest_resources(
                &session.effective_client(),
                namespace.as_deref(),
                Some(&session.discovery),
            )
            .await?
        } else {
            OpenEverestRawSnapshot::default()
        };
        let report = tokio::task::spawn_blocking(move || {
            analyze_openeverest_raw(
                &cluster_id,
                namespace.as_deref(),
                raw.api_version,
                raw.is_v2,
                &raw.instances,
                &raw.providers,
                &raw.backups,
                &raw.restores,
                &raw.storages,
                &raw.extensions,
            )
        })
        .await
        .map_err(|e| AppError::internal(format!("OpenEverest analysis task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::OpenEverestDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_external_secret_force_refresh(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let unix_secs = (current_epoch_ms() / 1_000).max(0).to_string();
        // RFC 7396 merge patch (NEVER SSA ApplyYaml) so force-sync never conflicts with GitOps field managers.
        let patch = json!({
            "metadata": {
                "annotations": {
                    "force-sync": unix_secs
                }
            }
        });
        let _ = self.pool.merge_patch_object(key, patch, false).await?;
        let summary = format!(
            "Forced ExternalSecret refresh on {}",
            key.display_qualified()
        );
        drop(self.audit_mutation_async(cmd, &summary).await);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "external_secret_force_sync".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod error_log_suppression_tests {
    use super::*;

    #[test]
    fn unconnected_cluster_matcher_ignores_daemon_disconnect() {
        let cluster_err = AppError::new(ErrorKind::Network, "cluster `prod-eu` is not connected");
        assert!(RealCoreBackend::is_unconnected_cluster_error(&cluster_err));

        let prefixed = AppError::new(
            ErrorKind::Network,
            "poll metrics failed: cluster `prod-eu` is not connected",
        );
        assert!(RealCoreBackend::is_unconnected_cluster_error(&prefixed));

        let daemon_err = AppError::new(ErrorKind::Network, "daemon client is not connected");
        assert!(!RealCoreBackend::is_unconnected_cluster_error(&daemon_err));

        let forbidden = AppError::new(ErrorKind::Forbidden, "cluster `prod-eu` is not connected");
        assert!(!RealCoreBackend::is_unconnected_cluster_error(&forbidden));
    }

    #[test]
    fn transient_watch_transport_error_classifies_accurately() {
        for msg in [
            "watch deployments: client error (SendRequest)",
            "cluster `dev` is not connected",
            "connection closed before message completed",
            "connection reset by peer",
            "Broken pipe (os error 32)",
            "H2 protocol error: GOAWAY",
            "UnexpectedEof while reading stream",
            "request timed out",
        ] {
            let err = AppError::new(ErrorKind::Network, msg);
            assert!(
                RealCoreBackend::is_transient_watch_transport_error(&err),
                "expected transient watch error for: {msg}"
            );
        }

        for non_transient in [
            AppError::new(ErrorKind::Forbidden, "pods is forbidden: RBAC denied"),
            AppError::new(ErrorKind::Auth, "Unauthorized"),
            AppError::new(ErrorKind::NotFound, "pods \"x\" not found"),
            AppError::new(ErrorKind::Network, "tls handshake certificate expired"),
        ] {
            assert!(
                !RealCoreBackend::is_transient_watch_transport_error(&non_transient),
                "must NOT suppress non-transient watch error: {non_transient:?}"
            );
        }
    }

    #[test]
    fn classify_command_attributes_cluster_queries_to_k8s() {
        let cid = ClusterId::from("prod-test");
        for cmd in [
            CoreCommand::InspectWebhooks {
                cluster_id: cid.clone(),
            },
            CoreCommand::InspectOperators {
                cluster_id: cid.clone(),
            },
            CoreCommand::InspectAutoScaling {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectDeviceResources {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectExternalSecrets {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectCrossplane {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectAiWorkloads {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::BuildImageInventory {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::CheckOutdatedImagesAndCharts {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::RunComplianceScorecard {
                cluster_id: cid.clone(),
                framework: clustivo_types::ComplianceFramework::default(),
                namespace: None,
            },
            CoreCommand::AnalyzeStrandedCapacity {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectVClusterLineage {
                host_cluster_id: cid.clone(),
            },
            CoreCommand::TailContainerFile {
                key: ObjectKey {
                    cluster_id: cid.clone(),
                    kind: ResourceKindRef::pod(),
                    namespace: Some("default".to_owned()),
                    name: "app-0".to_owned(),
                    uid: ResourceUid::default(),
                },
                container: "app".to_owned(),
                path: "/var/log/app.log".to_owned(),
            },
        ] {
            let (source, target, cluster) = RealCoreBackend::classify_command_for_error_log(&cmd);
            assert_eq!(source, AppErrorSource::K8s, "wrong source for {cmd:?}");
            assert_eq!(target, "clustivo_k8s", "wrong target for {cmd:?}");
            assert_eq!(cluster, Some(cid.clone()));
        }
    }

    #[tokio::test]
    async fn record_app_error_policy_suppresses_transient_only_when_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = clustivo_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let backend = RealCoreBackend::new_with_paths(
            paths,
            Arc::new(clustivo_platform::MockKeychainBackend::new()),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let cid = Some(ClusterId::from("prod-a"));

        // 1. K8s NotFound (404) suppressed when suppress_transient=true.
        let not_found = AppError::new(
            ErrorKind::NotFound,
            "get kuberhealthy/daemonset-e2a6c: pods \"daemonset-e2a6c\" not found",
        );
        backend
            .record_app_error(
                &tx,
                AppErrorSource::K8s,
                "clustivo_k8s",
                cid.clone(),
                &not_found,
            )
            .await;
        assert!(rx.try_recv().is_err(), "K8s 404 must not emit error event");

        // 2. Non-K8s NotFound MUST still persist.
        backend
            .record_app_error(
                &tx,
                AppErrorSource::Core,
                "clustivo_core::real",
                None,
                &not_found,
            )
            .await;
        assert!(
            matches!(rx.try_recv(), Ok(CoreEvent::AppErrorLogRecorded(_))),
            "non-K8s NotFound must still record"
        );

        // 3. `daemon client is not connected` MUST still persist.
        let daemon_disc = AppError::new(ErrorKind::Network, "daemon client is not connected");
        backend
            .record_app_error(
                &tx,
                AppErrorSource::Core,
                "clustivo_core::daemon",
                None,
                &daemon_disc,
            )
            .await;
        assert!(
            matches!(rx.try_recv(), Ok(CoreEvent::AppErrorLogRecorded(_))),
            "daemon disconnect must still record"
        );

        // 4. `cluster ... is not connected` suppressed for normal commands...
        let cluster_disc = AppError::new(ErrorKind::Network, "cluster `prod-a` is not connected");
        backend
            .record_app_error_with_policy(
                &tx,
                AppErrorSource::K8s,
                "clustivo_k8s",
                cid.clone(),
                &cluster_disc,
                true,
            )
            .await;
        assert!(
            rx.try_recv().is_err(),
            "transient unconnected cluster race must not emit error event"
        );

        // 5. ...but NEVER suppressed when suppress_transient=false (ConnectCluster/ReauthCluster).
        backend
            .record_app_error_with_policy(
                &tx,
                AppErrorSource::K8s,
                "clustivo_k8s",
                cid,
                &cluster_disc,
                false,
            )
            .await;
        assert!(
            matches!(rx.try_recv(), Ok(CoreEvent::AppErrorLogRecorded(_))),
            "explicit connect error must always record even if message says is not connected"
        );
    }

    #[tokio::test]
    async fn ai_agent_shell_fails_closed_when_ro_proxy_unavailable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = clustivo_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let backend = RealCoreBackend::new_with_paths(
            paths,
            Arc::new(clustivo_platform::MockKeychainBackend::new()),
        )
        .unwrap();
        let mut cfg = backend.config();
        cfg.ai_config.use_ro_proxy = true;
        let (tx, _rx) = mpsc::channel(8);
        backend
            .execute(
                CoreCommand::SaveConfig(Box::new(cfg)),
                tx.clone(),
                CancellationToken::new(),
            )
            .await
            .unwrap();

        let err = backend
            .execute(
                CoreCommand::OpenTerminal {
                    session_id: clustivo_types::TerminalSessionId::new("ai-fail-closed"),
                    target: clustivo_types::TerminalTarget::AiAgentShell {
                        cluster_id: ClusterId::from("unconnected-cluster"),
                        namespace: Some("default".to_owned()),
                        agent_id: "claude".to_owned(),
                        model: None,
                        initial_prompt: None,
                        session_resume_id: None,
                    },
                    size: clustivo_types::TerminalSize::default(),
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("AiAgentShell must fail closed when RO proxy cannot start");
        assert!(
            err.message.contains("read-only proxy"),
            "unexpected fail-closed message: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn build_scoped_ephemeral_kubeconfig_errors_instead_of_falling_back() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = clustivo_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let backend = RealCoreBackend::new_with_paths(
            paths,
            Arc::new(clustivo_platform::MockKeychainBackend::new()),
        )
        .unwrap();
        let err = backend
            .build_scoped_ephemeral_kubeconfig(&ClusterId::from("missing-server"), None)
            .await
            .expect_err("missing API server must return Err instead of unscoped fallback");
        assert_eq!(err.kind, ErrorKind::Validation);
    }

    #[tokio::test]
    async fn inactive_terminal_commands_emit_closed_without_error_log_spam() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = clustivo_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let backend = RealCoreBackend::new_with_paths(
            paths,
            Arc::new(clustivo_platform::MockKeychainBackend::new()),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let sid = clustivo_types::TerminalSessionId::new("ai:omp:dead-cluster:1");

        for cmd in [
            CoreCommand::TerminalResize {
                session_id: sid.clone(),
                size: clustivo_types::TerminalSize::default(),
            },
            CoreCommand::TerminalInput {
                session_id: sid.clone(),
                data: b"hello".to_vec(),
            },
            CoreCommand::CloseTerminal {
                session_id: sid.clone(),
            },
        ] {
            backend
                .execute(cmd, tx.clone(), CancellationToken::new())
                .await
                .expect("inactive terminal command must resolve gracefully");
        }

        let mut closed_count = 0usize;
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, CoreEvent::AppErrorLogRecorded(_)),
                "inactive terminal session must not spam AppErrorLogRecorded: {ev:?}"
            );
            if matches!(ev, CoreEvent::TerminalClosed { ref session_id, .. } if session_id == &sid)
            {
                closed_count += 1;
            }
        }
        assert!(
            closed_count >= 1,
            "expected TerminalClosed event for inactive session"
        );
    }

    #[test]
    fn resolve_pod_exec_container_rejects_stale_container_with_available_list() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = clustivo_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        paths.ensure_private_dirs().unwrap();
        let backend = RealCoreBackend::new_with_paths(
            paths,
            Arc::new(clustivo_platform::MockKeychainBackend::new()),
        )
        .unwrap();
        let cid = ClusterId::from("passiontech-dev");
        let pod = clustivo_types::ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::pod(),
                namespace: Some("passiontech-dev".to_owned()),
                name: "worker-abc".to_owned(),
                uid: ResourceUid::from("u1"),
            },
            summary_json: Some(Arc::new(json!({
                "spec": {
                    "containers": [
                        { "name": "worker" },
                        { "name": "istio-proxy" }
                    ]
                }
            }))),
            ..Default::default()
        };
        backend
            .snapshot_shard(&cid)
            .write()
            .unwrap()
            .snapshot
            .kind_records_mut(ResourceKindRef::pod().canonical_key())
            .push(pod);

        // Stale wrong container fails with actionable NotFound listing available containers.
        let err = backend
            .resolve_pod_exec_container(
                &cid,
                "passiontech-dev",
                "worker-abc",
                "passiontech-conductor-worker",
            )
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotFound);
        assert!(err.message.contains("worker"), "got: {err}");
        assert!(err.message.contains("istio-proxy"), "got: {err}");

        // Valid container passes through.
        assert_eq!(
            backend
                .resolve_pod_exec_container(&cid, "passiontech-dev", "worker-abc", "worker")
                .unwrap(),
            Some("worker".to_owned())
        );

        // Empty container passes None cleanly.
        assert_eq!(
            backend
                .resolve_pod_exec_container(&cid, "passiontech-dev", "worker-abc", "")
                .unwrap(),
            None
        );
    }
}

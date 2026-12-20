//! Round 1 operational, observability, Helm CLI/GitOps, security, intelligence, FinOps,
//! plugin, preset, AI/ACP, and MCP handlers for [`RealCoreBackend`].

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use clustivo_analysis::{
    DEFAULT_TLS_EXPIRY_WARN_DAYS, SanitizerOptions, analyze_cloud_iam, analyze_webhook_objects,
    assess_drain_pdb_risks, build_change_timeline, build_node_topology,
    compute_rightsizing_recommendations, default_pod_security_policy_pack,
    detect_local_dev_clusters, detect_operators, diff_cluster_snapshots, evaluate_policy_pack,
    export_sarif_2_1_0_string, inspect_tls_certs, list_yaml_templates, run_jsonpath_query,
    run_sanitizer_with_options, scan_upgrade_readiness,
};
use clustivo_helm::{
    HelmChartOptions, HelmCli, LocalDriftOptions, argocd_refresh_patch, argocd_sync_patch,
    build_gitops_fleet_matrix, compute_local_drift, flux_reconcile_patch, flux_suspend_patch,
    parse_yaml_documents as parse_drift_yaml_documents, render_local_manifests,
};
use clustivo_k8s::codec::json_to_yaml;
use clustivo_k8s::metrics::{promql_cpu_cfs_throttling, promql_oom_kills};
use clustivo_platform::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeymapsFile, LATEST_SCHEMA_VERSION, clear_persisted_log_file,
    current_build_target, current_git_sha, current_session_id, global_breadcrumbs,
    global_diagnostic_ring, load_keymaps_or_default, load_logs_cleared_after,
    load_policies_or_default, open_local_file_in_os, parse_ssh_config_hosts,
    read_recent_log_file_after, save_config_atomic, save_keymaps_atomic,
};
use clustivo_types::{
    AiEvent, AiSessionId, AppError, AppErrorLogEntry, AppErrorLogFilter, AppErrorLogOrigin,
    AppErrorSeverity, AppErrorSource, AppProject, ArgoSyncOptions, AuditHistoryItem,
    CloudProviderKind, ClusterId, ClusterSnapshot, ConfigSnapshotMeta, CoreCommand, CoreEvent,
    DiagnosticBreadcrumb, DiagnosticBundleSummary, DiagnosticExportFormat, DiscoveredCloudCluster,
    DrainOptions, DrainReport, EphemeralContainerSpec, ErrorKind, ExternalPrometheusConfig,
    GitOpsTool, HelmChartSearchHit, HelmInstallSpec, HelmRepoEntry, HelmUpgradeSpec,
    HttpBenchmarkSpec, KeymapBinding, MetricUnit, NodeTaintLabelPatch, ObjectKey, PortForwardSpec,
    PromQlQuerySpec, ResourceCategory, ResourceKindRef, ResourceUid, SecretPatchEntry,
    SweepAllFilter,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::{
    create_scoped_agent_kubeconfig, discover_ai_agents, outcome_to_events,
    run_ai_prompt_with_keychain_arc,
};
use crate::cloud_wizards::{discover_cloud_clusters, import_cloud_cluster_non_destructive};
use crate::diagnostics::{
    ClustivoDiagnosticEnv, describe_filter_summary, format_bundle_json, format_bundle_markdown,
    merge_error_log_sources, redact_diagnostic_text, save_diagnostic_report_to_dir,
    save_diagnostic_report_to_path,
};
use crate::opencost::fetch_opencost_allocations;
use crate::plugins::{DEFAULT_PLUGIN_TIMEOUT, PluginContext, execute_plugin_action, load_plugins};
use crate::presets::{export_workspace_preset, import_workspace_preset};
use crate::real::RealCoreBackend;
use crate::real_helpers::{
    RealMcpDataSource, build_helm_cli_scope, collect_gitops_apps_from_snapshot,
    compute_node_cfs_throttled_percent, convert_node_topology, current_epoch_ms,
    extract_all_snapshot_manifests, extract_snapshot_objects_of_kind, label_prom_series,
    load_sanitizer_suppressions, normalize_keymap_bindings, redact_snapshot_for_storage,
    resolve_user_home_dir, secret_entries_to_updates_and_removals,
};
use crate::safety::{MutationAction, REDACTED_MARKER, SafetyGuard};
use crate::security::{extract_trivy_operator_reports, run_trivy_cli_scan};
use crate::wasm_abi::discover_wasm_extension_summaries;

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
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        let (updates, remove_keys) = secret_entries_to_updates_and_removals(entries)?;
        let decoded_keys = self
            .pool
            .patch_secret_data(key, &updates, &remove_keys)
            .await?;
        let summary = format!(
            "Updated Secret {} ({} updated, {} removed)",
            key.display_qualified(),
            updates.len(),
            remove_keys.len()
        );
        drop(self.audit_mutation(cmd, &summary));
        drop(
            events
                .send(CoreEvent::SecretRevealed {
                    key: key.clone(),
                    decoded_keys,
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
            let report = DrainReport {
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
            };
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
        self.pool
            .patch_node_taints_labels(cluster_id, node_name, patch)
            .await?;
        let summary = format!(
            "Patched Node `{node_name}` (+{} labels, -{} labels, +{} taints, -{} taints)",
            patch.add_labels.len(),
            patch.remove_labels.len(),
            patch.add_taints.len(),
            patch.remove_taint_keys.len()
        );
        drop(self.audit_mutation(cmd, &summary));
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
        drop(self.audit_mutation(cmd, &summary));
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
        let entries = self
            .pool
            .list_container_files(&key, &container, &path)
            .await?;
        drop(
            events
                .send(CoreEvent::ContainerFilesListed {
                    key,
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
        let content = self
            .pool
            .read_container_file(&key, &container, &path, max_bytes)
            .await?;
        drop(
            events
                .send(CoreEvent::ContainerFileLoaded {
                    key,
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
            if persisted.is_empty() {
                live_entries
                    .into_iter()
                    .filter(|e| since_epoch_ms.is_none_or(|s| e.timestamp_epoch_ms >= s))
                    .collect()
            } else {
                persisted
            }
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
            let resource_count: usize = snap.resources_by_kind.values().map(Vec::len).sum();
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
        drop(events.send(CoreEvent::ConfigSnapshotDiffReady(diff)).await);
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
        if let Some(cid) = cluster_id
            && let Some(ov) = cfg.kube_binary_overrides.get(cid)
            && let Some(ref bin) = ov.helm_path
            && !bin.trim().is_empty()
        {
            return HelmCli::with_binary(PathBuf::from(bin));
        }
        HelmCli::new()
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
        let scope = build_helm_cli_scope(
            &self.config(),
            &self.cached_catalog_entries(),
            &spec.cluster_id,
            &spec.namespace,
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
            drop(self.audit_mutation(cmd, &summary));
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
        let scope = build_helm_cli_scope(
            &self.config(),
            &self.cached_catalog_entries(),
            &spec.cluster_id,
            &spec.namespace,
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
            drop(self.audit_mutation(cmd, &summary));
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
        let scope = build_helm_cli_scope(
            &self.config(),
            &self.cached_catalog_entries(),
            cluster_id,
            namespace,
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
        let scope = build_helm_cli_scope(
            &self.config(),
            &self.cached_catalog_entries(),
            cluster_id,
            namespace,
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
        self.apply_gitops_patch_object(key, patch, options.dry_run)
            .await?;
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
            drop(self.audit_mutation(cmd, &summary));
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
        let now_str = current_epoch_ms().to_string();
        let patch = match tool {
            GitOpsTool::ArgoCd => argocd_refresh_patch(false),
            GitOpsTool::FluxKustomization | GitOpsTool::FluxHelmRelease => {
                flux_reconcile_patch(&now_str)
            }
        };
        self.apply_gitops_patch_object(key, patch, false).await?;
        let summary = format!("Triggered GitOps reconcile on {}", key.display_qualified());
        drop(self.audit_mutation(cmd, &summary));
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
        let patch = match tool {
            GitOpsTool::ArgoCd => {
                json!({ "spec": { "syncPolicy": if suspend { Value::Null } else { json!({ "automated": {} }) } } })
            }
            GitOpsTool::FluxKustomization | GitOpsTool::FluxHelmRelease => {
                flux_suspend_patch(suspend)
            }
        };
        self.apply_gitops_patch_object(key, patch, false).await?;
        let summary = format!(
            "{} GitOps resource {}",
            if suspend { "Suspended" } else { "Resumed" },
            key.display_qualified()
        );
        drop(self.audit_mutation(cmd, &summary));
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
        let mut obj = json!({
            "apiVersion": key.kind.api_version(),
            "kind": key.kind.kind,
            "metadata": {
                "name": key.name,
            }
        });
        if let Some(ref ns) = key.namespace
            && let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut)
        {
            meta.insert("namespace".to_owned(), Value::String(ns.clone()));
        }
        if let (Some(dst), Some(src)) = (obj.as_object_mut(), patch_body.as_object()) {
            for (k, v) in src {
                if k == "metadata"
                    && let (Some(dst_m), Some(src_m)) = (
                        dst.get_mut("metadata").and_then(Value::as_object_mut),
                        v.as_object(),
                    )
                {
                    for (mk, mv) in src_m {
                        dst_m.insert(mk.clone(), mv.clone());
                    }
                } else {
                    dst.insert(k.clone(), v.clone());
                }
            }
        }
        let yaml = json_to_yaml(&obj)?;
        let _ = self
            .pool
            .apply_yaml(&key.cluster_id, &yaml, dry_run, true)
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

    pub(crate) async fn handle_run_promql_query(
        &self,
        spec: PromQlQuerySpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let res = self
            .pool
            .run_promql_query(&spec, MetricUnit::Millicores)
            .await?;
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
        let mut stats = self
            .pool
            .fetch_kubelet_node_stats(&cluster_id, &node_name)
            .await?;

        let snap = self.snapshot_or_empty(&cluster_id);
        let mut extra_series = Vec::new();

        // Gracefully enrich with live CFS throttling %, OOMKill wall, and DCGM GPU telemetry
        // when Prometheus / DCGM is present, keeping `None` silently when unavailable (`F-10.5`, `F-04.4`).
        if let Ok(session) = self.pool.session(&cluster_id) {
            if let Some(ext) = session.external_prometheus() {
                let cfs_query = promql_cpu_cfs_throttling(None, None);
                let oom_query = promql_oom_kills(None, None);
                if let Ok(cfs_series) = ext.query_instant(&cfs_query, MetricUnit::Percent).await {
                    stats.cpu_cfs_throttled_percent =
                        compute_node_cfs_throttled_percent(&snap, &node_name, &cfs_series);
                    extra_series.extend(label_prom_series(cfs_series, "cpu_cfs_throttled_percent"));
                }
                if let Ok(oom_series) = ext.query_instant(&oom_query, MetricUnit::CountPerSec).await
                {
                    extra_series.extend(label_prom_series(oom_series, "oom_kills"));
                }
            } else {
                let prom_cfg = session.prometheus_config();
                if let Ok(Some(svc)) = session
                    .metrics
                    .discover_prometheus_service(&session.client, prom_cfg.as_ref())
                    .await
                    && let Ok(cfs_oom) = session
                        .metrics
                        .query_cfs_throttling_and_oom(&session.client, &svc, None, None)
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

        drop(events.send(CoreEvent::KubeletNodeStatsReady(stats)).await);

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
        if self.pool.session(&cluster_id).is_ok() {
            self.pool.configure_external_prometheus(
                &cluster_id,
                prom_config.clone(),
                effective_token.as_deref(),
                None,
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
        drop(
            tokio::task::spawn_blocking(move || {
                SafetyGuard::record_action_audit(
                    &store,
                    &cid_bg,
                    MutationAction::ExportServiceAccountKubeconfig,
                    &obj_ref,
                    &detail,
                    now_ms,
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
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let report = run_trivy_cli_scan(
            &cluster_id,
            target_image.as_deref(),
            manifest_yaml.as_deref(),
            include_sbom,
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
            let packs = load_policies_or_default(&paths)
                .map(|f| f.packs)
                .unwrap_or_default();
            let pack = packs
                .into_iter()
                .find(|p| p.id == pack_id)
                .or_else(|| {
                    let builtin = default_pod_security_policy_pack();
                    (pack_id.is_empty() || pack_id == builtin.id || pack_id == "default")
                        .then_some(builtin)
                })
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
            let mut packs = load_policies_or_default(&paths)
                .map(|f| f.packs)
                .unwrap_or_default();
            if packs.is_empty() {
                packs.push(default_pod_security_policy_pack());
            }
            let policy_reports: Vec<_> = packs
                .iter()
                .filter(|p| pack_id.as_deref().is_none_or(|wanted| p.id == wanted))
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
        let plugins = tokio::task::spawn_blocking(move || load_plugins(&paths))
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
        let result = execute_plugin_action(
            &def,
            &ctx,
            &cfg,
            effective_cid.as_ref(),
            confirmation_name.as_deref(),
            DEFAULT_PLUGIN_TIMEOUT,
        )
        .await?;
        if def.confirm
            && let Some(cid) = effective_cid
        {
            let store = Arc::clone(self.store());
            let obj_ref = format!("Plugin/{}", def.id);
            let detail = format!("Executed plugin `{}` (exit={})", def.name, result.exit_code);
            let now_ms = current_epoch_ms();
            drop(
                tokio::task::spawn_blocking(move || {
                    SafetyGuard::record_action_audit(
                        &store,
                        &cid,
                        MutationAction::ApplyYaml {
                            force_conflicts: false,
                        },
                        &obj_ref,
                        &detail,
                        now_ms,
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

        // Prepare isolated ephemeral read-only kubeconfig via `spawn_blocking` (`CONC-14`).
        let scoped_kc_spec = effective_cid.as_ref().and_then(|cid| {
            let sess = self.pool.session(cid).ok()?;
            Some((
                cid.clone(),
                sess.server_url.clone(),
                sess.ca_data_base64(),
                context_key.as_ref().and_then(|k| k.namespace.clone()),
            ))
        });
        let scoped_kc = if let Some((cid, server_url, ca_b64, ns)) = scoped_kc_spec {
            tokio::task::spawn_blocking(move || {
                create_scoped_agent_kubeconfig(&cid, &server_url, ca_b64, ns).ok()
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };

        match run_ai_prompt_with_keychain_arc(
            &session_id,
            &agent_id,
            &prompt,
            effective_cid.as_ref(),
            snapshot.as_ref(),
            context_key.as_ref(),
            &cfg.ai_config,
            Arc::clone(self.keychain()),
            scoped_kc.as_ref(),
        )
        .await
        {
            Ok(outcome) => {
                for ev in outcome_to_events(&session_id, outcome, self.ai_approvals()) {
                    drop(events.send(CoreEvent::AiEvent(ev)).await);
                }
                Ok(())
            }
            Err(err) => {
                drop(
                    events
                        .send(CoreEvent::AiEvent(AiEvent::Error {
                            session_id,
                            message: err.message.clone(),
                        }))
                        .await,
                );
                Err(err)
            }
        }
    }

    pub(crate) async fn handle_approve_ai_action(
        &self,
        proposal_id: String,
        events: &mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), AppError> {
        let pending = self.ai_approvals().take(&proposal_id).ok_or_else(|| {
            AppError::not_found(format!(
                "AI proposal `{proposal_id}` not found or already handled"
            ))
        })?;
        let summary = if let Some(proposed_cmd) = pending.command {
            // Re-enforce SafetyGuard (RO locks + Prod confirmation) on the approved command!
            let cfg = self.config();
            SafetyGuard::check_command(&proposed_cmd, &cfg)?;
            self.execute(proposed_cmd, events.clone(), cancel).await?;
            format!("Approved and executed `{}`", pending.proposal.title)
        } else {
            format!("Approved `{}`", pending.proposal.title)
        };
        drop(
            events
                .send(CoreEvent::AiEvent(AiEvent::ActionApproved {
                    proposal_id,
                    result_summary: summary,
                }))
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
                .send(CoreEvent::AiEvent(AiEvent::ActionDenied { proposal_id }))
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
        let extensions =
            tokio::task::spawn_blocking(move || discover_wasm_extension_summaries(&paths))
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
        let mut opts = LocalDriftOptions {
            scope: build_helm_cli_scope(
                &cfg,
                &catalog_entries,
                &cluster_id,
                namespace.as_deref().unwrap_or(""),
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
                + webhook_snap.validating_admission_policies.len(),
        );
        webhook_objs.extend(webhook_snap.mutating_webhooks);
        webhook_objs.extend(webhook_snap.validating_webhooks);
        webhook_objs.extend(webhook_snap.validating_admission_policies);

        let snap = self.snapshot_or_empty(&cluster_id);
        let mut services = extract_snapshot_objects_of_kind(&snap, "Service");
        let endpoint_slices = extract_snapshot_objects_of_kind(&snap, "EndpointSlice");
        let mut endpoints = extract_snapshot_objects_of_kind(&snap, "Endpoints");

        // Ensure every webhook-referenced Service and its backing Endpoints are probed live
        // even if the user hasn't watched Services/Endpoints yet (`F-05.8`).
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

        let report = analyze_webhook_objects(
            &cluster_id,
            &webhook_objs,
            &services,
            &endpoint_slices,
            &endpoints,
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
            CoreCommand::RunPluginAction { .. } | CoreCommand::ListWasmExtensions => {
                (AppErrorSource::Plugin, "clustivo_core::plugins")
            }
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
            | CoreCommand::SaveUiWorkspaceState { .. }
            | CoreCommand::LoadUiWorkspaceState { .. }
            | CoreCommand::OpenAppLogFile => (AppErrorSource::Platform, "clustivo_platform"),
            _ => (AppErrorSource::Core, "clustivo_core::real"),
        };
        (source, target, cluster_id)
    }

    /// Redacts and persists `err` into SQLite `app_error_logs` and emits
    /// `CoreEvent::AppErrorLogRecorded`, skipping `ErrorKind::Cancelled`.
    pub(crate) async fn record_app_error(
        &self,
        events: &mpsc::Sender<CoreEvent>,
        source: AppErrorSource,
        target: &str,
        cluster_id: Option<ClusterId>,
        err: &AppError,
    ) {
        if err.kind == ErrorKind::Cancelled {
            return;
        }
        let severity = if err.kind == ErrorKind::UpdateCheckUnavailable {
            AppErrorSeverity::Info
        } else {
            AppErrorSeverity::Error
        };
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
            drop(events.send(CoreEvent::AppErrorLogRecorded(persisted)).await);
        }
    }

    /// Persists `err` (skipping `ErrorKind::Cancelled`), emits `CoreEvent::AppErrorLogRecorded`,
    /// and then emits `CoreEvent::Error(err)`.
    #[allow(dead_code)]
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
                let (db_entries, total_stored) = store.list_app_error_logs(
                    &AppErrorLogFilter {
                        limit: clustivo_platform::MAX_STORED_APP_ERROR_LOGS,
                        ..AppErrorLogFilter::default()
                    },
                    current_sess,
                )?;
                let live_entries = global_diagnostic_ring().snapshot();
                let log_path = paths.clustivo_log_file();
                let file_entries = read_recent_log_file_after(&log_path, cleared_after, 500);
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

        drop(events.send(CoreEvent::AppErrorLogRecorded(saved)).await);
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
                let file_entries =
                    read_recent_log_file_after(&paths.clustivo_log_file(), cleared_after, 500);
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

                let (content, redacted_lines) = match format {
                    DiagnosticExportFormat::Markdown => {
                        format_bundle_markdown(&entries, &profile, &env, &filter_summary)
                    }
                    DiagnosticExportFormat::Json => {
                        format_bundle_json(&entries, &profile, &env, &filter_summary, now_ms)?
                    }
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
}

fn resolve_kind_ref_for_manifest(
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

//! Round 1 operational, observability, Helm CLI/GitOps, security, intelligence, FinOps,
//! plugin, preset, AI/ACP, and MCP handlers for [`RealCoreBackend`].

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use clustivo_analysis::{
    DEFAULT_TLS_EXPIRY_WARN_DAYS, SanitizerOptions, analyze_cloud_iam, assess_drain_pdb_risks,
    build_change_timeline, build_node_topology, compute_rightsizing_recommendations,
    default_pod_security_policy_pack, detect_local_dev_clusters, diff_cluster_snapshots,
    evaluate_policy_pack, export_sarif_2_1_0_string, inspect_tls_certs, list_yaml_templates,
    run_jsonpath_query, run_sanitizer_with_options, scan_upgrade_readiness,
};
use clustivo_helm::{
    HelmChartOptions, HelmCli, argocd_refresh_patch, argocd_sync_patch, build_gitops_fleet_matrix,
    flux_reconcile_patch, flux_suspend_patch,
};
use clustivo_k8s::codec::json_to_yaml;
use clustivo_platform::{
    CLUSTIVO_KEYCHAIN_SERVICE, load_policies_or_default, parse_ssh_config_hosts, save_config_atomic,
};
use clustivo_types::{
    AiEvent, AiSessionId, AppError, AppProject, ArgoSyncOptions, AuditHistoryItem,
    CloudProviderKind, ClusterId, ClusterSnapshot, ConfigSnapshotMeta, CoreCommand, CoreEvent,
    DiscoveredCloudCluster, DrainOptions, DrainReport, EphemeralContainerSpec,
    ExternalPrometheusConfig, GitOpsTool, HelmChartSearchHit, HelmInstallSpec, HelmRepoEntry,
    HelmUpgradeSpec, HttpBenchmarkSpec, MetricUnit, NodeTaintLabelPatch, ObjectKey,
    PortForwardSpec, PromQlQuerySpec, ResourceKindRef, SecretPatchEntry, SweepAllFilter,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::ai_acp::{
    create_scoped_agent_kubeconfig, discover_ai_agents, outcome_to_events, run_ai_prompt,
};
use crate::cloud_wizards::{discover_cloud_clusters, import_cloud_cluster_non_destructive};
use crate::opencost::fetch_opencost_allocations;
use crate::plugins::{DEFAULT_PLUGIN_TIMEOUT, PluginContext, execute_plugin_action, load_plugins};
use crate::presets::{export_workspace_preset, import_workspace_preset};
use crate::real::RealCoreBackend;
use crate::real_helpers::{
    RealMcpDataSource, build_helm_cli_scope, collect_gitops_apps_from_snapshot,
    convert_node_topology, current_epoch_ms, load_sanitizer_suppressions,
    redact_snapshot_for_storage, resolve_user_home_dir, secret_entries_to_updates_and_removals,
};
use crate::safety::{MutationAction, SafetyGuard};
use crate::security::{extract_trivy_operator_reports, run_trivy_cli_scan};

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
        self.store().save_port_forward(&spec)?;
        let saved = self.store().list_port_forwards()?;
        drop(events.send(CoreEvent::SavedPortForwardsLoaded(saved)).await);
        Ok(())
    }

    pub(crate) async fn handle_load_saved_port_forwards(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let saved = self.store().list_port_forwards()?;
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
        let live_entries = build_change_timeline(&snap, namespace.as_deref(), 60_000);
        if !live_entries.is_empty() {
            drop(self.store().upsert_timeline_events(&live_entries));
        }
        let persisted = self
            .store()
            .list_timeline_events(&cluster_id, namespace.as_deref(), since_epoch_ms, 500)
            .unwrap_or_default();
        let entries = if persisted.is_empty() {
            live_entries
                .into_iter()
                .filter(|e| since_epoch_ms.is_none_or(|s| e.timestamp_epoch_ms >= s))
                .collect()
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

    pub(crate) async fn handle_build_node_topology(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.snapshot_or_empty(&cluster_id);
        let topo = convert_node_topology(build_node_topology(&snap));
        drop(events.send(CoreEvent::NodeTopologyReady(topo)).await);
        Ok(())
    }

    pub(crate) async fn handle_load_audit_history(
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

    pub(crate) async fn handle_save_config_snapshot(
        &self,
        cluster_id: ClusterId,
        label: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = redact_snapshot_for_storage(&self.snapshot_or_empty(&cluster_id));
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
        self.store().save_config_snapshot(&meta, &payload)?;
        drop(events.send(CoreEvent::ConfigSnapshotSaved(meta)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_config_snapshots(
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

    pub(crate) async fn handle_diff_config_snapshots(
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
        self.store().upsert_app_project(&project)?;
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_app_projects(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let projects = self.store().list_app_projects()?;
        drop(events.send(CoreEvent::AppProjectsUpdated(projects)).await);
        Ok(())
    }

    pub(crate) async fn handle_delete_app_project(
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
        let res = cli
            .template_dry_run_result(&scope, &release_name, &chart_ref, &opts)
            .await?;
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
        let stats = self
            .pool
            .fetch_kubelet_node_stats(&cluster_id, &node_name)
            .await?;
        drop(events.send(CoreEvent::KubeletNodeStatsReady(stats)).await);
        Ok(())
    }

    pub(crate) async fn handle_configure_external_prometheus(
        &self,
        cluster_id: ClusterId,
        mut prom_config: ExternalPrometheusConfig,
        secret_token: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        // Store any secret token strictly in OS Keychain, never plaintext in TOML.
        let effective_token = if let Some(tok) = secret_token.filter(|s| !s.is_empty()) {
            let key_ref = prom_config
                .keychain_secret_ref
                .clone()
                .unwrap_or_else(|| format!("prom-token-{}", cluster_id.0));
            self.keychain()
                .set_secret(CLUSTIVO_KEYCHAIN_SERVICE, &key_ref, &tok)?;
            prom_config.keychain_secret_ref = Some(key_ref);
            Some(tok)
        } else if let Some(ref key_ref) = prom_config.keychain_secret_ref {
            self.keychain()
                .get_secret(CLUSTIVO_KEYCHAIN_SERVICE, key_ref)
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

        // Persist non-secret Prometheus endpoint metadata into AppConfig.
        let mut cfg = self.config();
        let entry = cfg.cluster_overrides.entry(cluster_id.clone()).or_default();
        entry.prometheus = Some(clustivo_types::PrometheusConfig {
            service_namespace: None,
            service_name: None,
            service_port: None,
            external_url: Some(prom_config.external_url.clone()),
            tenant_org_id: prom_config.tenant_org_id.clone(),
        });
        save_config_atomic(&self.paths(), &cfg)?;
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
        let report = scan_upgrade_readiness(&snap, &target_version, current_epoch_ms());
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
        let certs = inspect_tls_certs(
            &snap,
            namespace.as_deref(),
            current_epoch_ms(),
            DEFAULT_TLS_EXPIRY_WARN_DAYS,
        );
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
        let report = analyze_cloud_iam(&snap, current_epoch_ms());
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
        let packs = load_policies_or_default(&self.paths())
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
        let report = evaluate_policy_pack(&snap, &pack, current_epoch_ms());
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
        let now_ms = current_epoch_ms();
        let (suppressed_rule_ids, suppressed_targets) =
            load_sanitizer_suppressions(self.store(), &cluster_id);
        let sanitizer = run_sanitizer_with_options(
            &snap,
            &SanitizerOptions {
                now_epoch_ms: now_ms,
                tls_expiry_warn_days: 30,
                suppressed_rule_ids,
                suppressed_targets,
            },
        );
        let mut packs = load_policies_or_default(&self.paths())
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
        let sarif_json = export_sarif_2_1_0_string(Some(&sanitizer), &refs);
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
            save_config_atomic(&self.paths(), &cfg)?;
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
        let home = resolve_user_home_dir();
        let hosts = parse_ssh_config_hosts(&home);
        drop(events.send(CoreEvent::SshConfigHostsListed(hosts)).await);
        Ok(())
    }

    pub(crate) async fn handle_list_local_dev_clusters(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let entries = self.cached_catalog_entries();
        let snap_map = self.snapshot_map_clone();
        let detected = detect_local_dev_clusters(&entries, &snap_map);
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
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let plugins = load_plugins(&self.paths())?;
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
            DEFAULT_PLUGIN_TIMEOUT,
        )
        .await?;
        if def.confirm
            && let Some(ref cid) = effective_cid
        {
            drop(SafetyGuard::record_action_audit(
                self.store(),
                cid,
                MutationAction::ApplyYaml {
                    force_conflicts: false,
                },
                &format!("Plugin/{}", def.id),
                &format!("Executed plugin `{}` (exit={})", def.name, result.exit_code),
                current_epoch_ms(),
            ));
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
        let (bundle, toml_content) =
            export_workspace_preset(&name, &cfg, &self.paths(), self.store(), current_epoch_ms())?;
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
        let (bundle, summary) =
            import_workspace_preset(&toml_content, &mut cfg, &self.paths(), self.store(), true)?;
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

        // Prepare isolated ephemeral read-only kubeconfig if targeting a connected cluster.
        let scoped_kc = effective_cid.as_ref().and_then(|cid| {
            let sess = self.pool.session(cid).ok()?;
            create_scoped_agent_kubeconfig(
                cid,
                &sess.server_url,
                sess.ca_data_base64(),
                context_key.as_ref().and_then(|k| k.namespace.clone()),
            )
            .ok()
        });

        match run_ai_prompt(
            &session_id,
            &agent_id,
            &prompt,
            effective_cid.as_ref(),
            snapshot.as_ref(),
            context_key.as_ref(),
            &cfg.ai_config,
            self.keychain().as_ref(),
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
        let status = self.mcp_server().stop();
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

//! v0.2.0 expansion deterministic handlers (`F-21.1`–`F-21.8`, `F-22.1`–`F-22.4`) for
//! [`MockCoreBackend`].

use std::path::PathBuf;

use clustivo_analysis::{
    LocalPricingConfig, analyze_ai_workloads, analyze_stranded_capacity, analyze_vcluster_lineage,
    build_image_inventory, evaluate_compliance_scorecard, generate_autofix_patch,
    slice_manifests_to_paths,
};
use clustivo_k8s::codec::json_to_yaml;
use clustivo_platform::{
    ViewsFile, load_custom_themes, load_views_or_default, save_custom_theme_atomic,
    save_views_atomic, write_export_file_atomic, write_sliced_gitops_directory,
};
use clustivo_types::{
    AppError, ClusterId, ComplianceFramework, ContainerTailChunk, CoreCommand, CoreEvent,
    CustomGvkViewConfig, CustomThemeSpec, ObjectKey, ProgressiveDeliveryAction,
};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::CoreBackend;
use crate::mock::{MockCoreBackend, current_epoch_ms};
use crate::safety::SafetyGuard;

impl MockCoreBackend {
    /// Dispatches all v0.2.0 `CoreCommand` variants for [`MockCoreBackend`].
    #[inline(never)]
    pub(crate) fn execute_v020_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                CoreCommand::BuildImageInventory {
                    cluster_id,
                    namespace,
                } => {
                    self.mock_build_image_inventory(cluster_id, namespace, false, &events)
                        .await
                }
                CoreCommand::CheckOutdatedImagesAndCharts {
                    cluster_id,
                    namespace,
                } => {
                    self.mock_build_image_inventory(cluster_id, namespace, true, &events)
                        .await
                }
                CoreCommand::RunComplianceScorecard {
                    cluster_id,
                    framework,
                    namespace,
                } => {
                    self.mock_run_compliance_scorecard(cluster_id, framework, namespace, &events)
                        .await
                }
                CoreCommand::AnalyzeStrandedCapacity {
                    cluster_id,
                    namespace,
                } => {
                    self.mock_analyze_stranded_capacity(cluster_id, namespace, &events)
                        .await
                }
                ref cmd_ref @ CoreCommand::VeleroTriggerBackup {
                    ref cluster_id,
                    ref namespace,
                    ref backup_name,
                    ..
                } => {
                    self.mock_velero_trigger_backup(
                        cmd_ref,
                        cluster_id,
                        namespace,
                        backup_name,
                        &events,
                    )
                    .await
                }
                ref cmd_ref @ CoreCommand::FlaggerCanaryAction { ref key, action } => {
                    self.mock_flagger_canary_action(cmd_ref, key, action, &events)
                        .await
                }
                CoreCommand::LoadCustomViews => self.mock_load_custom_views(&events).await,
                CoreCommand::SaveCustomViews { views } => {
                    self.mock_save_custom_views(views, &events).await
                }
                CoreCommand::TailContainerFile {
                    key,
                    container,
                    path,
                } => {
                    self.mock_tail_container_file(key, container, path, &events)
                        .await
                }
                CoreCommand::DownloadContainerTarArchive {
                    key,
                    container,
                    paths,
                    output_path,
                } => {
                    self.mock_download_container_tar_archive(
                        key,
                        container,
                        paths,
                        output_path,
                        &events,
                    )
                    .await
                }
                ref cmd_ref @ CoreCommand::UploadContainerFile {
                    ref key,
                    ref remote_path,
                    ref content_base64,
                    ..
                } => {
                    self.mock_upload_container_file(
                        cmd_ref,
                        key,
                        remote_path,
                        content_base64,
                        &events,
                    )
                    .await
                }
                CoreCommand::ExportSlicedGitOpsDirectory {
                    cluster_id,
                    namespace,
                    output_dir,
                } => {
                    self.mock_export_sliced_gitops_directory(
                        cluster_id, namespace, output_dir, &events,
                    )
                    .await
                }
                CoreCommand::ListCustomThemes => self.mock_list_custom_themes(&events).await,
                CoreCommand::SaveCustomTheme(theme) => {
                    self.mock_save_custom_theme(*theme, &events).await
                }
                CoreCommand::InspectAiWorkloads {
                    cluster_id,
                    namespace,
                } => {
                    self.mock_inspect_ai_workloads(cluster_id, namespace, &events)
                        .await
                }
                CoreCommand::GenerateAutoFixPatch { target, rule_id } => {
                    self.mock_generate_autofix_patch(target, rule_id, &events)
                        .await
                }
                CoreCommand::InspectVClusterLineage { host_cluster_id } => {
                    self.mock_inspect_vcluster_lineage(host_cluster_id, &events)
                        .await
                }
                CoreCommand::TestDesktopNotification { title, body } => {
                    self.mock_test_desktop_notification(title, body, &events)
                        .await
                }
                _ => Err(AppError::internal(
                    "command unexpectedly routed to mock execute_v020_command",
                )),
            }
        })
    }

    async fn mock_build_image_inventory(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        check_online: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let helm_releases: Vec<clustivo_types::HelmReleaseSummary> = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let mut latest: std::collections::BTreeMap<
                (String, String),
                clustivo_types::HelmReleaseSummary,
            > = std::collections::BTreeMap::new();
            for ((ns, name, _rev), detail) in &cluster.helm_revisions {
                let entry = latest
                    .entry((ns.clone(), name.clone()))
                    .or_insert_with(|| detail.summary.clone());
                if detail.summary.revision >= entry.revision {
                    *entry = detail.summary.clone();
                }
            }
            latest.into_values().collect()
        };
        let mut report = build_image_inventory(&snap, &helm_releases, namespace.as_deref());
        report.cluster_id = cluster_id;
        if check_online {
            report.online_check_performed = true;
            report
                .notices
                .push("Offline demo mode: skipped outbound OCI registry tag checks.".to_owned());
        }
        drop(
            events
                .send(CoreEvent::ImageInventoryReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn mock_run_compliance_scorecard(
        &self,
        cluster_id: ClusterId,
        framework: ComplianceFramework,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let mut scorecard = evaluate_compliance_scorecard(&snap, framework, namespace.as_deref());
        scorecard.cluster_id = cluster_id;
        drop(
            events
                .send(CoreEvent::ComplianceScorecardReady(scorecard))
                .await,
        );
        Ok(())
    }

    async fn mock_analyze_stranded_capacity(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let mut report = analyze_stranded_capacity(&snap, namespace.as_deref());
        report.cluster_id = cluster_id;
        drop(events.send(CoreEvent::StrandedCapacityReady(report)).await);
        Ok(())
    }

    async fn mock_velero_trigger_backup(
        &self,
        cmd: &CoreCommand,
        _cluster_id: &ClusterId,
        namespace: &str,
        backup_name: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        SafetyGuard::check_command_full(
            cmd,
            &self.config(),
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
            &[],
        )?;
        let summary = format!("Triggered mock Velero backup {namespace}/{backup_name}");
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "velero_trigger_backup".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_flagger_canary_action(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        action: ProgressiveDeliveryAction,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        SafetyGuard::check_command_full(
            cmd,
            &self.config(),
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
            &[],
        )?;
        let summary = format!(
            "Mock Flagger canary {:?} on {}",
            action,
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "flagger_canary_action".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_load_custom_views(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let file = load_views_or_default(&self.paths)?;
        drop(
            events
                .send(CoreEvent::CustomViewsLoaded { views: file.views })
                .await,
        );
        Ok(())
    }

    async fn mock_save_custom_views(
        &self,
        views: Vec<CustomGvkViewConfig>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        save_views_atomic(
            &self.paths,
            &ViewsFile {
                views: views.clone(),
            },
        )?;
        drop(events.send(CoreEvent::CustomViewsLoaded { views }).await);
        Ok(())
    }

    async fn mock_tail_container_file(
        &self,
        key: ObjectKey,
        container: String,
        path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        clustivo_k8s::sanitize_container_path(&path)?;
        drop(
            events
                .send(CoreEvent::ContainerTailChunkReceived(Box::new(
                    ContainerTailChunk {
                        key,
                        container,
                        path,
                        lines: vec![
                            "2026-12-23T04:00:00Z INFO mock container file tail started".to_owned(),
                            "2026-12-23T04:00:01Z INFO ready".to_owned(),
                        ],
                        eof: true,
                    },
                )))
                .await,
        );
        Ok(())
    }

    async fn mock_download_container_tar_archive(
        &self,
        key: ObjectKey,
        _container: String,
        paths: Vec<String>,
        output_path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let target_path = paths
            .first()
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                AppError::validation("download_container_tar_archive requires at least one path")
            })?;
        clustivo_k8s::sanitize_container_path(target_path)?;
        let out_path = PathBuf::from(output_path.trim());
        if out_path.as_os_str().is_empty() {
            return Err(AppError::validation("output_path must not be empty"));
        }
        let payload = b"mock-tar-archive";
        write_export_file_atomic(&out_path, payload)?;
        drop(
            events
                .send(CoreEvent::ContainerTarExported {
                    key: Box::new(key),
                    output_path,
                    bytes_written: payload.len() as u64,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_upload_container_file(
        &self,
        cmd: &CoreCommand,
        key: &ObjectKey,
        remote_path: &str,
        content_base64: &str,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        SafetyGuard::check_command_full(
            cmd,
            &self.config(),
            &self.break_glass,
            &self.impersonation,
            current_epoch_ms(),
            &[],
        )?;
        clustivo_k8s::sanitize_container_path(remote_path)?;
        let decoded_len = clustivo_k8s::codec::base64_decode(content_base64)?.len();
        let summary = format!(
            "Mock uploaded {decoded_len} bytes to {}:{remote_path}",
            key.display_qualified()
        );
        self.audit(cmd, &summary);
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "upload_container_file".to_owned(),
                    summary,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_export_sliced_gitops_directory(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        output_dir: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let mut combined = String::new();
        for records in snap.resources_by_kind.values() {
            for rec in records.iter() {
                if let Some(ns_filter) = namespace.as_deref()
                    && rec.key.namespace.as_deref() != Some(ns_filter)
                {
                    continue;
                }
                if let Some(json_val) = &rec.summary_json {
                    let mut obj = (**json_val).clone();
                    if let Some(map) = obj.as_object_mut() {
                        map.entry("apiVersion".to_owned())
                            .or_insert_with(|| Value::String(rec.key.kind.api_version()));
                        map.entry("kind".to_owned())
                            .or_insert_with(|| Value::String(rec.key.kind.kind.clone()));
                        let meta = map
                            .entry("metadata".to_owned())
                            .or_insert_with(|| Value::Object(serde_json::Map::new()));
                        if let Some(meta_map) = meta.as_object_mut() {
                            meta_map
                                .entry("name".to_owned())
                                .or_insert_with(|| Value::String(rec.key.name.clone()));
                            if let Some(ns) = &rec.key.namespace {
                                meta_map
                                    .entry("namespace".to_owned())
                                    .or_insert_with(|| Value::String(ns.clone()));
                            }
                        }
                    }
                    if let Ok(yaml) = json_to_yaml(&obj)
                        && !yaml.trim().is_empty()
                    {
                        combined.push_str("---\n");
                        combined.push_str(&yaml);
                        if !combined.ends_with('\n') {
                            combined.push('\n');
                        }
                    }
                }
            }
        }
        let files = slice_manifests_to_paths(&combined).map_err(AppError::validation)?;
        let result =
            write_sliced_gitops_directory(&PathBuf::from(output_dir.trim()), &files, true)?;
        drop(events.send(CoreEvent::SlicedGitOpsExported(result)).await);
        Ok(())
    }

    async fn mock_list_custom_themes(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let themes = load_custom_themes(&self.paths)?;
        drop(events.send(CoreEvent::CustomThemesLoaded { themes }).await);
        Ok(())
    }

    async fn mock_save_custom_theme(
        &self,
        theme: CustomThemeSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        save_custom_theme_atomic(&self.paths, &theme)?;
        let themes = load_custom_themes(&self.paths)?;
        drop(events.send(CoreEvent::CustomThemesLoaded { themes }).await);
        Ok(())
    }

    async fn mock_inspect_ai_workloads(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&cluster_id)?;
        let mut report =
            analyze_ai_workloads(&snap, &LocalPricingConfig::default(), namespace.as_deref());
        report.cluster_id = cluster_id;
        drop(events.send(CoreEvent::AiWorkloadsReportReady(report)).await);
        Ok(())
    }

    async fn mock_generate_autofix_patch(
        &self,
        target: ObjectKey,
        rule_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let rec = self.find_resource(&target).ok_or_else(|| {
            AppError::not_found(format!(
                "resource `{}` not found in mock world",
                target.display_qualified()
            ))
        })?;
        let mut raw_json = rec.summary_json.as_deref().cloned().unwrap_or(Value::Null);
        if target.kind.kind.eq_ignore_ascii_case("Secret") {
            raw_json = SafetyGuard::redact_json_secrets(&raw_json);
        }
        let proposal = generate_autofix_patch(&rec, &raw_json, &rule_id).ok_or_else(|| {
            AppError::validation(format!(
                "no safe auto-fix patch available for rule `{rule_id}` on `{}`",
                target.display_qualified()
            ))
        })?;
        drop(
            events
                .send(CoreEvent::AutoFixPatchReady(Box::new(proposal)))
                .await,
        );
        Ok(())
    }

    async fn mock_inspect_vcluster_lineage(
        &self,
        host_cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let host_snap = self.mock_cluster_snapshot(&host_cluster_id)?;
        let catalog = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world
                .clusters
                .values()
                .map(|c| c.catalog.clone())
                .collect::<Vec<_>>()
        };
        let report = analyze_vcluster_lineage(&host_cluster_id, &host_snap, &catalog);
        drop(events.send(CoreEvent::VClusterLineageReady(report)).await);
        Ok(())
    }

    async fn mock_test_desktop_notification(
        &self,
        title: String,
        body: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        drop(
            events
                .send(CoreEvent::MutationCompleted {
                    action: "test_desktop_notification".to_owned(),
                    summary: format!("Mock notification queued: {title} — {body}"),
                })
                .await,
        );
        Ok(())
    }
}

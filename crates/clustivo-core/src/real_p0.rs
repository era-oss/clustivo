//! Live P0 command handlers (`P0-1`–`P0-5`) for [`RealCoreBackend`].
//!
//! - `P0-1`: Ephemeral session-scoped RBAC impersonation (`SetSessionImpersonation`,
//!   `ClearSessionImpersonation`) with uncached SSAR preflight and forced read-only by default.
//! - `P0-2`: Dive-style OCI image layer & bloat inspection (`InspectImageLayers`, zero
//!   `pods/exec`), enforcing `SafetyGuard::check_network_egress` on remote registry pulls while
//!   allowing local `.tar` archives in Air-Gapped mode.
//! - `P0-3`: Multi-cluster environment compare matrix & Secret key-only diff
//!   (`CompareEnvironments`, `ExportCompareMatrix`).
//! - `P0-4`: Deterministic 100% offline RCA playbooks & redacted dossier export
//!   (`RunRcaPlaybook`, `ExportRcaDossier`).
//! - `P0-5`: Kubernetes 1.35–1.36 `PodCertificateRequest` & unified `Kueue` / `JobSet` dashboards
//!   (`InspectPodCertificateRequests`, `InspectKueueAndJobSet`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clustivo_analysis::{
    KueueJobSetRawInput, RcaAnalysisInput, analyze_kueue_and_jobset, analyze_oci_image_layers,
    analyze_pod_certificate_requests, build_environment_compare_matrix, render_compare_matrix_csv,
    render_compare_matrix_markdown, render_rca_dossier_json, render_rca_dossier_markdown,
    run_rca_playbook,
};
use clustivo_k8s::{
    fetch_kueue_and_jobset_resources, fetch_pod_certificate_requests, fetch_pod_logs_once,
    parse_image_ref,
};
use clustivo_platform::oci_archive::{
    discover_local_oci_credentials, fetch_oci_image_from_registry, parse_local_oci_tar_archive,
};
use clustivo_platform::write_export_file_atomic;
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, CompareEnvironmentTarget, CoreCommand, CoreEvent,
    EnvironmentCompareMatrix, ErrorKind, ImageInspectSource, ImpersonationSpec,
    MultiClusterCompareSpec, RcaDossier, RcaExportFormat, RcaPlaybookRequest,
    SessionImpersonationState,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::real::RealCoreBackend;
use crate::real_helpers::current_epoch_ms;
use crate::safety::SafetyGuard;

const OCI_REGISTRY_PULL_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_RCA_LOG_LINES: usize = 50;

impl RealCoreBackend {
    /// Dispatches all P0 `CoreCommand` variants (`P0-1`–`P0-5`).
    #[inline(never)]
    pub(crate) fn execute_p0_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        match cmd {
            CoreCommand::SetSessionImpersonation { cluster_id, spec } => Box::pin(async move {
                self.handle_set_session_impersonation(cluster_id, spec, &events)
                    .await
            }),
            CoreCommand::ClearSessionImpersonation { cluster_id } => Box::pin(async move {
                self.handle_clear_session_impersonation(cluster_id, &events)
                    .await
            }),
            CoreCommand::InspectImageLayers { source } => Box::pin(async move {
                self.handle_inspect_image_layers(source, &events, &cancel)
                    .await
            }),
            CoreCommand::CompareEnvironments(spec) => {
                Box::pin(async move { self.handle_compare_environments(spec, &events).await })
            }
            CoreCommand::ExportCompareMatrix {
                matrix,
                format,
                output_path,
            } => Box::pin(async move {
                self.handle_export_compare_matrix(*matrix, format, output_path, &events)
                    .await
            }),
            CoreCommand::RunRcaPlaybook(request) => Box::pin(async move {
                self.handle_run_rca_playbook(request, &events, &cancel)
                    .await
            }),
            CoreCommand::ExportRcaDossier {
                dossier,
                format,
                output_path,
            } => Box::pin(async move {
                self.handle_export_rca_dossier(*dossier, format, output_path, &events)
                    .await
            }),
            CoreCommand::InspectPodCertificateRequests {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_pod_certificate_requests(cluster_id, namespace, &events)
                    .await
            }),
            CoreCommand::InspectKueueAndJobSet {
                cluster_id,
                namespace,
            } => Box::pin(async move {
                self.handle_inspect_kueue_and_jobset(cluster_id, namespace, &events)
                    .await
            }),
            _ => Box::pin(async {
                Err(AppError::internal(
                    "command unexpectedly routed to execute_p0_command",
                ))
            }),
        }
    }

    async fn handle_set_session_impersonation(
        &self,
        cluster_id: ClusterId,
        spec: ImpersonationSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let session = self.pool.session(&cluster_id)?;
        let allowed = session
            .rbac
            .check_impersonate_permission(session.base_client(), &spec)
            .await?;
        if !allowed {
            let summary = spec.display_summary();
            let store = Arc::clone(self.store());
            let cid_audit = cluster_id.clone();
            let now_ms = current_epoch_ms();
            let detail = format!("DENIED impersonation request for `{summary}`");
            drop(
                tokio::task::spawn_blocking(move || {
                    store.record_audit_with_impersonation(
                        &cid_audit,
                        "impersonation_denied",
                        &format!("Cluster/{cid_audit}"),
                        &detail,
                        now_ms,
                        Some(&summary),
                    )
                })
                .await,
            );
            return Err(AppError::forbidden(format!(
                "impersonation denied by cluster RBAC for `{}`",
                spec.display_summary()
            )));
        }

        self.pool
            .set_session_impersonation(&cluster_id, spec.clone())?;

        let now_ms = current_epoch_ms();
        let base_identity = self
            .cached_catalog_entries()
            .into_iter()
            .find(|e| e.cluster_id == cluster_id)
            .map(|e| e.context_name);
        let forced_read_only = !spec.allow_mutations;
        let state = SessionImpersonationState {
            cluster_id: cluster_id.clone(),
            spec: Some(spec.clone()),
            forced_read_only,
            base_identity,
            activated_at_epoch_ms: now_ms,
        };
        self.impersonation().set(state.clone());

        let cfg = self.config();
        let shard = self.snapshot_shard(&cluster_id);
        if let Ok(mut entry) = shard.write() {
            entry.snapshot.read_only = self.is_effective_read_only_now(&cluster_id, &cfg);
        }

        let summary = spec.display_summary();
        let store = Arc::clone(self.store());
        let cid_audit = cluster_id.clone();
        let detail = format!(
            "Started ephemeral RBAC impersonation as `{summary}` (allow_mutations={})",
            spec.allow_mutations
        );
        drop(
            tokio::task::spawn_blocking(move || {
                store.record_audit_with_impersonation(
                    &cid_audit,
                    "impersonation_start",
                    &format!("Cluster/{cid_audit}"),
                    &detail,
                    now_ms,
                    Some(&summary),
                )
            })
            .await,
        );

        drop(
            events
                .send(CoreEvent::SessionImpersonationUpdated(state))
                .await,
        );
        // Best-effort refresh of effective RBAC permissions under the impersonated identity.
        if let Ok(rbac_summary) = self.pool.evaluate_rbac(&cluster_id, None).await {
            drop(
                events
                    .send(CoreEvent::RbacPermissionsUpdated {
                        cluster_id,
                        summary: rbac_summary,
                    })
                    .await,
            );
        }
        Ok(())
    }

    async fn handle_clear_session_impersonation(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let prev_summary = self.impersonation().impersonated_as_label(&cluster_id);
        self.pool.clear_session_impersonation(&cluster_id)?;
        let _ = self.impersonation().clear(&cluster_id);

        let now_ms = current_epoch_ms();
        let cfg = self.config();
        let shard = self.snapshot_shard(&cluster_id);
        if let Ok(mut entry) = shard.write() {
            entry.snapshot.read_only = self.is_effective_read_only_now(&cluster_id, &cfg);
        }

        if let Some(prev) = prev_summary {
            let store = Arc::clone(self.store());
            let cid_audit = cluster_id.clone();
            let detail = format!("Stopped ephemeral RBAC impersonation (was `{prev}`)");
            drop(
                tokio::task::spawn_blocking(move || {
                    store.record_audit_with_impersonation(
                        &cid_audit,
                        "impersonation_stop",
                        &format!("Cluster/{cid_audit}"),
                        &detail,
                        now_ms,
                        Some(&prev),
                    )
                })
                .await,
            );
        }

        drop(
            events
                .send(CoreEvent::SessionImpersonationUpdated(
                    SessionImpersonationState {
                        cluster_id: cluster_id.clone(),
                        spec: None,
                        forced_read_only: false,
                        base_identity: None,
                        activated_at_epoch_ms: now_ms,
                    },
                ))
                .await,
        );
        if self.pool.session(&cluster_id).is_ok()
            && let Ok(rbac_summary) = self.pool.evaluate_rbac(&cluster_id, None).await
        {
            drop(
                events
                    .send(CoreEvent::RbacPermissionsUpdated {
                        cluster_id,
                        summary: rbac_summary,
                    })
                    .await,
            );
        }
        Ok(())
    }

    async fn handle_inspect_image_layers(
        &self,
        source: ImageInspectSource,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }

        let parsed_image = match source {
            ImageInspectSource::LocalArchive { path } => {
                // Local archive inspection is ALWAYS permitted in Air-Gapped mode (`P0-2`).
                let path_buf = PathBuf::from(path);
                tokio::task::spawn_blocking(move || parse_local_oci_tar_archive(&path_buf))
                    .await
                    .map_err(|e| {
                        AppError::internal(format!("local OCI archive task failed: {e}"))
                    })??
            }
            ImageInspectSource::Registry {
                image_ref,
                cluster_id: _,
                preferred_arch,
            } => {
                // Strictly block remote registry pulls when Air-Gapped mode is enabled (`P0-2`).
                SafetyGuard::check_network_egress(
                    "OCI remote registry image pull",
                    &self.config(),
                )?;
                let parsed_ref = parse_image_ref(&image_ref);
                if parsed_ref.repository.trim().is_empty() {
                    return Err(AppError::validation(format!(
                        "invalid container image reference `{image_ref}`"
                    )));
                }
                let reference = parsed_ref
                    .digest
                    .or(parsed_ref.tag)
                    .unwrap_or_else(|| "latest".to_owned());
                let registry = parsed_ref.registry;
                let repository = parsed_ref.repository;
                let task = tokio::task::spawn_blocking(move || {
                    let creds = discover_local_oci_credentials(&registry);
                    fetch_oci_image_from_registry(
                        &registry,
                        &repository,
                        &reference,
                        preferred_arch.as_deref(),
                        creds.as_ref(),
                        OCI_REGISTRY_PULL_TIMEOUT,
                    )
                });
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(AppError::cancelled()),
                    res = task => res.map_err(|e| {
                        AppError::internal(format!("OCI registry pull task failed: {e}"))
                    })??,
                }
            }
        };

        let report = analyze_oci_image_layers(&parsed_image, current_epoch_ms());
        drop(
            events
                .send(CoreEvent::ImageLayersInspected(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn handle_compare_environments(
        &self,
        spec: MultiClusterCompareSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if !(2..=4).contains(&spec.targets.len()) {
            return Err(AppError::validation(
                "multi-cluster compare requires between 2 and 4 environment targets",
            ));
        }

        let target_snapshots: Vec<(CompareEnvironmentTarget, ClusterSnapshot)> = spec
            .targets
            .iter()
            .map(|t| (t.clone(), self.snapshot_or_empty(&t.cluster_id)))
            .collect();
        let pairs: Vec<(CompareEnvironmentTarget, &ClusterSnapshot)> = target_snapshots
            .iter()
            .map(|(t, snap)| (t.clone(), snap))
            .collect();

        // Strictly Secret key-only matrix (`P0-3`).
        let matrix = build_environment_compare_matrix(&spec, &pairs, current_epoch_ms());
        drop(
            events
                .send(CoreEvent::EnvironmentCompareReady(Box::new(matrix)))
                .await,
        );
        Ok(())
    }

    async fn handle_export_compare_matrix(
        &self,
        matrix: EnvironmentCompareMatrix,
        format: RcaExportFormat,
        output_path: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let is_csv_path = output_path
            .as_deref()
            .is_some_and(|p| p.trim().to_ascii_lowercase().ends_with(".csv"));
        let (ext, content) = if is_csv_path {
            ("csv", render_compare_matrix_csv(&matrix))
        } else {
            match format {
                RcaExportFormat::Markdown => ("md", render_compare_matrix_markdown(&matrix)),
                RcaExportFormat::Json => {
                    let json = serde_json::to_string_pretty(&matrix).map_err(|e| {
                        AppError::internal(format!("compare matrix JSON serialize failed: {e}"))
                    })?;
                    ("json", json)
                }
            }
        };

        let dest = output_path
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .map_or_else(
                || {
                    self.paths()
                        .data_dir
                        .join("exports")
                        .join(format!("env-compare-{}.{ext}", current_epoch_ms()))
                },
                PathBuf::from,
            );
        let bytes = content.into_bytes();
        let bytes_written = bytes.len();
        let dest_for_task = dest.clone();
        tokio::task::spawn_blocking(move || write_export_file_atomic(&dest_for_task, &bytes))
            .await
            .map_err(|e| AppError::internal(format!("compare export task failed: {e}")))??;

        let path_str = dest.to_string_lossy().into_owned();
        drop(
            events
                .send(CoreEvent::RcaDossierExported {
                    path: path_str,
                    format,
                    bytes_written,
                })
                .await,
        );
        Ok(())
    }

    async fn handle_run_rca_playbook(
        &self,
        request: RcaPlaybookRequest,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::cancelled());
        }

        let snapshot = self.cached_snapshot(&request.cluster_id);
        let raw_events: Vec<Value> = snapshot
            .as_ref()
            .map(extract_event_values_from_snapshot)
            .unwrap_or_default();

        // Best-effort bounded non-following log capture when a pod target is connected.
        // Gracefully tolerates RBAC 403 (`logs_rbac_denied = true`) and offline/disconnected mode.
        let mut redacted_logs = Vec::new();
        let mut logs_rbac_denied = false;
        let max_lines = request.max_log_lines.clamp(1, MAX_RCA_LOG_LINES);
        if let Some(ref target) = request.target
            && target.kind.kind.eq_ignore_ascii_case("Pod")
            && let Some(ref ns) = target.namespace
            && let Ok(client) = self.pool.effective_client(&request.cluster_id)
        {
            let tail = i64::try_from(max_lines).unwrap_or(50);
            match fetch_pod_logs_once(&client, ns, &target.name, None, Some(tail), true, false)
                .await
            {
                Ok(lines) if !lines.is_empty() => {
                    redacted_logs = lines
                        .into_iter()
                        .take(max_lines)
                        .map(|l| SafetyGuard::redact_text_secrets(&l.plain_text))
                        .collect();
                }
                Err(err) if err.kind == ErrorKind::Forbidden => {
                    logs_rbac_denied = true;
                }
                _ => {
                    match fetch_pod_logs_once(
                        &client,
                        ns,
                        &target.name,
                        None,
                        Some(tail),
                        false,
                        false,
                    )
                    .await
                    {
                        Ok(lines) => {
                            redacted_logs = lines
                                .into_iter()
                                .take(max_lines)
                                .map(|l| SafetyGuard::redact_text_secrets(&l.plain_text))
                                .collect();
                        }
                        Err(e) if e.kind == ErrorKind::Forbidden => {
                            logs_rbac_denied = true;
                        }
                        Err(_) => {}
                    }
                }
            }
        }

        let input = RcaAnalysisInput {
            request,
            snapshot: snapshot.as_ref(),
            alerts: &[],
            events: &raw_events,
            redacted_logs: &redacted_logs,
            logs_rbac_denied,
            now_epoch_ms: current_epoch_ms(),
        };
        let mut dossier = run_rca_playbook(&input);
        scrub_rca_dossier_secrets(&mut dossier);

        drop(
            events
                .send(CoreEvent::RcaDossierReady(Box::new(dossier)))
                .await,
        );
        Ok(())
    }

    async fn handle_export_rca_dossier(
        &self,
        mut dossier: RcaDossier,
        format: RcaExportFormat,
        output_path: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        scrub_rca_dossier_secrets(&mut dossier);
        let (ext, content) = match format {
            RcaExportFormat::Markdown => (
                "md",
                SafetyGuard::redact_text_secrets(&render_rca_dossier_markdown(&dossier)),
            ),
            RcaExportFormat::Json => {
                let json = render_rca_dossier_json(&dossier).map_err(|e| {
                    AppError::internal(format!("RCA dossier JSON serialize failed: {e}"))
                })?;
                ("json", json)
            }
        };

        let dest = output_path
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .map_or_else(
                || {
                    self.paths()
                        .data_dir
                        .join("exports")
                        .join(format!("rca-dossier-{}.{ext}", current_epoch_ms()))
                },
                PathBuf::from,
            );
        let bytes = content.into_bytes();
        let bytes_written = bytes.len();
        let dest_for_task = dest.clone();
        tokio::task::spawn_blocking(move || write_export_file_atomic(&dest_for_task, &bytes))
            .await
            .map_err(|e| AppError::internal(format!("RCA export task failed: {e}")))??;

        let path_str = dest.to_string_lossy().into_owned();
        drop(
            events
                .send(CoreEvent::RcaDossierExported {
                    path: path_str,
                    format,
                    bytes_written,
                })
                .await,
        );
        Ok(())
    }

    async fn handle_inspect_pod_certificate_requests(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let client = self.pool.effective_client(&cluster_id)?;
        let raw_items = fetch_pod_certificate_requests(&client, namespace.as_deref()).await?;
        let items = analyze_pod_certificate_requests(&cluster_id, &raw_items, current_epoch_ms());
        drop(
            events
                .send(CoreEvent::PodCertificateRequestsReady { cluster_id, items })
                .await,
        );
        Ok(())
    }

    async fn handle_inspect_kueue_and_jobset(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let client = self.pool.effective_client(&cluster_id)?;
        let raw = fetch_kueue_and_jobset_resources(&client, namespace.as_deref()).await?;
        let input = KueueJobSetRawInput {
            kueue_detected: raw.kueue_detected,
            jobset_detected: raw.jobset_detected,
            cluster_queues: raw.cluster_queues,
            local_queues: raw.local_queues,
            workloads: raw.workloads,
            resource_flavors: raw.resource_flavors,
            jobsets: raw.jobsets,
        };
        let report = analyze_kueue_and_jobset(
            &cluster_id,
            namespace.as_deref(),
            &input,
            current_epoch_ms(),
        );
        drop(
            events
                .send(CoreEvent::KueueDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }
}

fn extract_event_values_from_snapshot(snapshot: &ClusterSnapshot) -> Vec<Value> {
    snapshot
        .resources_by_kind
        .iter()
        .filter(|(k, _)| k.ends_with("/Event"))
        .flat_map(|(_, rows)| rows.iter())
        .filter_map(|rec| rec.summary_json.as_deref().cloned())
        .collect()
}

/// Defense-in-depth secret scrubbing across every free-text field in an [`RcaDossier`].
fn scrub_rca_dossier_secrets(dossier: &mut RcaDossier) {
    dossier.headline = SafetyGuard::redact_text_secrets(&dossier.headline);
    dossier.alert_name = dossier
        .alert_name
        .as_deref()
        .map(SafetyGuard::redact_text_secrets);
    for line in &mut dossier.redacted_log_excerpt {
        *line = SafetyGuard::redact_text_secrets(line);
    }
    for step in &mut dossier.steps {
        step.title = SafetyGuard::redact_text_secrets(&step.title);
        step.summary = SafetyGuard::redact_text_secrets(&step.summary);
        for line in &mut step.evidence_lines {
            *line = SafetyGuard::redact_text_secrets(line);
        }
    }
    for hyp in &mut dossier.hypotheses {
        hyp.title = SafetyGuard::redact_text_secrets(&hyp.title);
        hyp.explanation = SafetyGuard::redact_text_secrets(&hyp.explanation);
        for action in &mut hyp.next_actions {
            action.label = SafetyGuard::redact_text_secrets(&action.label);
            action.detail = SafetyGuard::redact_text_secrets(&action.detail);
        }
    }
    dossier.markdown_summary =
        SafetyGuard::redact_text_secrets(&render_rca_dossier_markdown(dossier));
}

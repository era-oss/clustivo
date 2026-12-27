//! Deterministic offline mock handlers for P0 features (`P0-1..P0-5`):
//! - `P0-1`: Session-scoped RBAC impersonation (`SetSessionImpersonation` / `ClearSessionImpersonation`)
//! - `P0-2`: Dive-style OCI image layer inspection (`InspectImageLayers`, respecting `air_gapped`)
//! - `P0-3`: Multi-cluster environment compare matrix (`CompareEnvironments` / `ExportCompareMatrix`)
//! - `P0-4`: Deterministic offline RCA playbooks & dossiers (`RunRcaPlaybook` / `ExportRcaDossier`)
//! - `P0-5`: K8s 1.35–1.36 `PodCertificateRequest` and Kueue + JobSet micro-views

use std::path::PathBuf;

use clustivo_analysis::{
    KueueJobSetRawInput, RcaAnalysisInput, analyze_kueue_and_jobset, analyze_oci_image_layers,
    analyze_pod_certificate_requests, build_environment_compare_matrix, render_compare_matrix_csv,
    render_compare_matrix_markdown, render_rca_dossier_json, render_rca_dossier_markdown,
    run_rca_playbook,
};
use clustivo_platform::write_export_file_atomic;
use clustivo_types::{
    AppError, ClusterId, ClusterSnapshot, CompareEnvironmentTarget, CoreCommand, CoreEvent,
    EnvironmentCompareMatrix, ImageInspectSource, ImpersonationSpec, MultiClusterCompareSpec,
    OciImageParsedData, OciLayerRaw, OciLayerTarEntry, PodCertRequestState, PrometheusAlert,
    PrometheusAlertState, RbacEffectiveSummary, RcaDossier, RcaExportFormat, RcaPlaybookKind,
    RcaPlaybookRequest, SessionImpersonationState,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::CoreBackend;
use crate::mock::{MockCoreBackend, current_epoch_ms};
use crate::mock_seed::MockClusterState;
use crate::safety::SafetyGuard;

const MAX_IMPERSONATION_ENTRIES: usize = 16;

impl MockCoreBackend {
    /// Returns `true` when an active mock impersonation session enforces Read-Only.
    #[must_use]
    pub(crate) fn is_mock_impersonation_forcing_read_only(&self, cluster_id: &ClusterId) -> bool {
        self.impersonation.is_forcing_read_only(cluster_id)
    }

    /// Clears any active mock impersonation state for `cluster_id`.
    pub(crate) fn clear_mock_impersonation(
        &self,
        cluster_id: &ClusterId,
    ) -> Option<SessionImpersonationState> {
        self.impersonation.clear(cluster_id)
    }

    /// Dispatches all 9 P0 `CoreCommand` variants for [`MockCoreBackend`].
    #[inline(never)]
    pub(crate) fn execute_p0_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                CoreCommand::SetSessionImpersonation { cluster_id, spec } => {
                    self.mock_set_session_impersonation(cluster_id, spec, &events)
                        .await
                }
                CoreCommand::ClearSessionImpersonation { cluster_id } => {
                    self.mock_clear_session_impersonation(cluster_id, &events)
                        .await
                }
                CoreCommand::InspectImageLayers { source } => {
                    self.mock_inspect_image_layers(source, &events).await
                }
                CoreCommand::CompareEnvironments(spec) => {
                    self.mock_compare_environments(spec, &events).await
                }
                CoreCommand::ExportCompareMatrix {
                    matrix,
                    format,
                    output_path,
                } => {
                    self.mock_export_compare_matrix(*matrix, format, output_path, &events)
                        .await
                }
                CoreCommand::RunRcaPlaybook(req) => self.mock_run_rca_playbook(req, &events).await,
                CoreCommand::ExportRcaDossier {
                    dossier,
                    format,
                    output_path,
                } => {
                    self.mock_export_rca_dossier(*dossier, format, output_path, &events)
                        .await
                }
                CoreCommand::InspectPodCertificateRequests {
                    cluster_id,
                    namespace,
                } => {
                    self.mock_inspect_pod_certificate_requests(cluster_id, namespace, &events)
                        .await
                }
                CoreCommand::InspectKueueAndJobSet {
                    cluster_id,
                    namespace,
                } => {
                    self.mock_inspect_kueue_and_jobset(cluster_id, namespace, &events)
                        .await
                }
                other => Err(AppError::internal(format!(
                    "unhandled mock P0 command: {other:?}"
                ))),
            }
        })
    }

    async fn mock_set_session_impersonation(
        &self,
        cluster_id: ClusterId,
        spec: ImpersonationSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        validate_mock_impersonation_spec(&spec)?;

        // Verify the cluster exists in the mock world.
        {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            if !world.clusters.contains_key(&cluster_id) {
                return Err(AppError::not_found(format!(
                    "unknown cluster `{cluster_id}`"
                )));
            }
        }

        // Deterministic RBAC denial fixture matching blueprint §3.3.
        if spec.user.trim() == "denied-user" {
            return Err(AppError::forbidden(
                "caller lacks RBAC `impersonate` permission for user `denied-user`",
            ));
        }

        let now_ms = current_epoch_ms();
        let forced_read_only = !spec.allow_mutations;
        let summary_label = spec.display_summary();
        let state = SessionImpersonationState {
            cluster_id: cluster_id.clone(),
            spec: Some(spec.clone()),
            forced_read_only,
            base_identity: Some("clustivo-mock-admin".to_owned()),
            activated_at_epoch_ms: now_ms,
        };

        self.impersonation.set(state.clone());

        let audit_cmd = CoreCommand::SetSessionImpersonation {
            cluster_id: cluster_id.clone(),
            spec: spec.clone(),
        };
        self.audit(
            &audit_cmd,
            &format!(
                "impersonation_start as `{summary_label}` (forced_read_only={forced_read_only})"
            ),
        );

        let rbac = build_mock_impersonated_rbac(&spec);
        drop(
            events
                .send(CoreEvent::SessionImpersonationUpdated(state))
                .await,
        );
        drop(
            events
                .send(CoreEvent::RbacPermissionsUpdated {
                    cluster_id,
                    summary: rbac,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_clear_session_impersonation(
        &self,
        cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let base_rbac = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            world
                .clusters
                .get(&cluster_id)
                .map(|c| c.rbac_summary.clone())
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?
        };

        let prev = self.clear_mock_impersonation(&cluster_id);
        let audit_cmd = CoreCommand::ClearSessionImpersonation {
            cluster_id: cluster_id.clone(),
        };
        let label = prev
            .as_ref()
            .and_then(|s| s.spec.as_ref())
            .map(ImpersonationSpec::display_summary)
            .unwrap_or_else(|| "none".to_owned());
        self.audit(
            &audit_cmd,
            &format!("impersonation_stop (previous=`{label}`)"),
        );

        drop(
            events
                .send(CoreEvent::SessionImpersonationUpdated(
                    SessionImpersonationState {
                        cluster_id: cluster_id.clone(),
                        spec: None,
                        forced_read_only: false,
                        base_identity: None,
                        activated_at_epoch_ms: 0,
                    },
                ))
                .await,
        );
        drop(
            events
                .send(CoreEvent::RbacPermissionsUpdated {
                    cluster_id,
                    summary: base_rbac,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_inspect_image_layers(
        &self,
        source: ImageInspectSource,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (image_ref, source_label, preferred_arch) = match &source {
            ImageInspectSource::Registry {
                image_ref,
                preferred_arch,
                ..
            } => {
                SafetyGuard::check_network_egress(
                    "OCI remote registry image pull",
                    &self.config(),
                )?;
                let trimmed = image_ref.trim();
                if trimmed.is_empty() {
                    return Err(AppError::validation("image reference cannot be empty"));
                }
                (
                    trimmed.to_owned(),
                    "OCI Registry v2 (mock offline)".to_owned(),
                    preferred_arch.clone().unwrap_or_else(|| "amd64".to_owned()),
                )
            }
            ImageInspectSource::LocalArchive { path } => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(AppError::validation("local archive path cannot be empty"));
                }
                (
                    format!("oci-archive:{trimmed}"),
                    format!("Local Archive ({trimmed})"),
                    "amd64".to_owned(),
                )
            }
        };

        let parsed = build_mock_oci_image_data(&image_ref, &source_label, &preferred_arch);
        let report = analyze_oci_image_layers(&parsed, current_epoch_ms());
        drop(
            events
                .send(CoreEvent::ImageLayersInspected(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn mock_compare_environments(
        &self,
        spec: MultiClusterCompareSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if !(2..=4).contains(&spec.targets.len()) {
            return Err(AppError::validation(
                "multi-cluster compare requires between 2 and 4 environment targets",
            ));
        }

        let mut snapshots: Vec<(CompareEnvironmentTarget, ClusterSnapshot)> =
            Vec::with_capacity(spec.targets.len());
        for target in &spec.targets {
            let snap = self.mock_cluster_snapshot(&target.cluster_id)?;
            snapshots.push((target.clone(), snap));
        }
        let pairs: Vec<(CompareEnvironmentTarget, &ClusterSnapshot)> =
            snapshots.iter().map(|(t, s)| (t.clone(), s)).collect();
        let matrix = build_environment_compare_matrix(&spec, &pairs, self.mock_now_ms());
        drop(
            events
                .send(CoreEvent::EnvironmentCompareReady(Box::new(matrix)))
                .await,
        );
        Ok(())
    }

    async fn mock_export_compare_matrix(
        &self,
        matrix: EnvironmentCompareMatrix,
        format: RcaExportFormat,
        output_path: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        let is_csv_path = output_path
            .as_deref()
            .is_some_and(|p| p.trim().to_ascii_lowercase().ends_with(".csv"));
        let (content, ext) = if is_csv_path {
            (render_compare_matrix_csv(&matrix), "csv")
        } else {
            match format {
                RcaExportFormat::Markdown => (render_compare_matrix_markdown(&matrix), "md"),
                RcaExportFormat::Json => {
                    let json = serde_json::to_string_pretty(&matrix).map_err(|e| {
                        AppError::internal(format!("compare JSON export failed: {e}"))
                    })?;
                    (json, "json")
                }
            }
        };
        let path = resolve_p0_export_path(
            output_path.as_deref(),
            &self.paths.diagnostic_reports_dir(),
            &format!("clustivo-compare-{now_ms}.{ext}"),
        );
        let bytes_written = content.len();
        write_export_file_atomic(&path, content.as_bytes())?;
        drop(
            events
                .send(CoreEvent::RcaDossierExported {
                    path: path.to_string_lossy().into_owned(),
                    format,
                    bytes_written,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_run_rca_playbook(
        &self,
        request: RcaPlaybookRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.mock_cluster_snapshot(&request.cluster_id)?;
        let now_ms = self.mock_now_ms();
        let (alerts, events_json, raw_logs) = build_mock_rca_signals(&request, now_ms);
        let redacted_logs: Vec<String> = raw_logs
            .iter()
            .map(|line| SafetyGuard::redact_text_secrets(line))
            .collect();

        let input = RcaAnalysisInput {
            request,
            snapshot: Some(&snap),
            alerts: &alerts,
            events: &events_json,
            redacted_logs: &redacted_logs,
            logs_rbac_denied: false,
            now_epoch_ms: now_ms,
        };
        let mut dossier = run_rca_playbook(&input);
        // Defense-in-depth second secret-redaction pass over rendered Markdown.
        dossier.markdown_summary = SafetyGuard::redact_text_secrets(&dossier.markdown_summary);
        drop(
            events
                .send(CoreEvent::RcaDossierReady(Box::new(dossier)))
                .await,
        );
        Ok(())
    }

    async fn mock_export_rca_dossier(
        &self,
        dossier: RcaDossier,
        format: RcaExportFormat,
        output_path: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = current_epoch_ms();
        let (raw_content, ext) = match format {
            RcaExportFormat::Markdown => (render_rca_dossier_markdown(&dossier), "md"),
            RcaExportFormat::Json => {
                let json = render_rca_dossier_json(&dossier)
                    .map_err(|e| AppError::internal(format!("RCA JSON export failed: {e}")))?;
                (json, "json")
            }
        };
        let content = SafetyGuard::redact_text_secrets(&raw_content);
        let path = resolve_p0_export_path(
            output_path.as_deref(),
            &self.paths.diagnostic_reports_dir(),
            &format!("clustivo-rca-{now_ms}.{ext}"),
        );
        let bytes_written = content.len();
        write_export_file_atomic(&path, content.as_bytes())?;
        drop(
            events
                .send(CoreEvent::RcaDossierExported {
                    path: path.to_string_lossy().into_owned(),
                    format,
                    bytes_written,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_inspect_pod_certificate_requests(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = self.mock_now_ms();
        let raw_items = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            extract_kind_json_for_p0(cluster, "PodCertificateRequest", namespace.as_deref())
        };
        let mut items = analyze_pod_certificate_requests(&cluster_id, &raw_items, now_ms);
        // Attach deterministic SPIFFE URIs for mock issued/expired PCRs without requiring
        // heavyweight synthetic X.509 DER generation in `mock_seed.rs`.
        for item in &mut items {
            if item.spiffe_id.is_none()
                && matches!(
                    item.state,
                    PodCertRequestState::Issued | PodCertRequestState::Expired
                )
            {
                let ns = item.key.namespace.as_deref().unwrap_or("default");
                let sa = item
                    .service_account_name
                    .as_deref()
                    .unwrap_or("workload-sa");
                item.spiffe_id = Some(format!("spiffe://{cluster_id}.internal/ns/{ns}/sa/{sa}"));
            }
        }
        drop(
            events
                .send(CoreEvent::PodCertificateRequestsReady { cluster_id, items })
                .await,
        );
        Ok(())
    }

    async fn mock_inspect_kueue_and_jobset(
        &self,
        cluster_id: ClusterId,
        namespace: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = self.mock_now_ms();
        let raw = {
            let world = self
                .world
                .read()
                .map_err(|_| AppError::internal("mock world lock poisoned"))?;
            let cluster = world
                .clusters
                .get(&cluster_id)
                .ok_or_else(|| AppError::not_found(format!("unknown cluster `{cluster_id}`")))?;
            let ns = namespace.as_deref();
            let kueue_detected = cluster
                .discovered_kinds
                .iter()
                .any(|k| k.group == "kueue.x-k8s.io");
            let jobset_detected = cluster
                .discovered_kinds
                .iter()
                .any(|k| k.group == "jobset.x-k8s.io");
            KueueJobSetRawInput {
                kueue_detected,
                jobset_detected,
                cluster_queues: extract_kind_json_for_p0(cluster, "ClusterQueue", None),
                local_queues: extract_kind_json_for_p0(cluster, "LocalQueue", ns),
                workloads: extract_kind_json_for_p0(cluster, "Workload", ns),
                resource_flavors: extract_kind_json_for_p0(cluster, "ResourceFlavor", None),
                jobsets: extract_kind_json_for_p0(cluster, "JobSet", ns),
            }
        };
        let report = analyze_kueue_and_jobset(&cluster_id, namespace.as_deref(), &raw, now_ms);
        drop(
            events
                .send(CoreEvent::KueueDashboardReady(Box::new(report)))
                .await,
        );
        Ok(())
    }
}

fn validate_mock_impersonation_spec(spec: &ImpersonationSpec) -> Result<(), AppError> {
    let user = spec.user.trim();
    if user.is_empty() {
        return Err(AppError::validation("impersonation user cannot be empty"));
    }
    if user.chars().any(char::is_control) {
        return Err(AppError::validation(
            "impersonation user contains invalid control characters",
        ));
    }
    if let Some(uid) = spec.uid.as_deref()
        && uid.chars().any(char::is_control)
    {
        return Err(AppError::validation(
            "impersonation uid contains invalid control characters",
        ));
    }
    if spec.groups.len() > MAX_IMPERSONATION_ENTRIES {
        return Err(AppError::validation(format!(
            "impersonation groups exceeds limit of {MAX_IMPERSONATION_ENTRIES}"
        )));
    }
    if spec.groups.iter().any(|g| g.chars().any(char::is_control)) {
        return Err(AppError::validation(
            "impersonation group contains invalid control characters",
        ));
    }
    if spec.extra.len() > MAX_IMPERSONATION_ENTRIES {
        return Err(AppError::validation(format!(
            "impersonation extra map exceeds limit of {MAX_IMPERSONATION_ENTRIES}"
        )));
    }
    if spec.extra.iter().any(|(k, vals)| {
        k.chars().any(char::is_control) || vals.iter().any(|v| v.chars().any(char::is_control))
    }) {
        return Err(AppError::validation(
            "impersonation extra header contains invalid control characters",
        ));
    }
    Ok(())
}

fn build_mock_impersonated_rbac(spec: &ImpersonationSpec) -> RbacEffectiveSummary {
    let lower_user = spec.user.to_ascii_lowercase();
    let is_readonly = lower_user.contains("readonly")
        || lower_user.contains("viewer")
        || lower_user.contains("auditor");
    let ns = lower_user
        .strip_prefix("system:serviceaccount:")
        .and_then(|rest| rest.split_once(':').map(|(ns, _)| ns.to_owned()));

    if is_readonly {
        RbacEffectiveSummary {
            is_cluster_admin: false,
            can_list_namespaces: false,
            can_read_secrets: false,
            can_exec_pods: false,
            can_port_forward: false,
            can_mutate_workloads: false,
            checked_namespace: ns,
            denied_resources: vec![
                "secrets".to_owned(),
                "pods/exec".to_owned(),
                "pods/portforward".to_owned(),
                "deployments (patch/delete)".to_owned(),
                "clusterroles".to_owned(),
            ],
        }
    } else {
        RbacEffectiveSummary {
            is_cluster_admin: false,
            can_list_namespaces: true,
            can_read_secrets: false,
            can_exec_pods: false,
            can_port_forward: true,
            can_mutate_workloads: spec.allow_mutations,
            checked_namespace: ns,
            denied_resources: vec![
                "secrets".to_owned(),
                "pods/exec".to_owned(),
                "nodes/proxy".to_owned(),
            ],
        }
    }
}

fn resolve_p0_export_path(
    explicit: Option<&str>,
    default_dir: &std::path::Path,
    default_filename: &str,
) -> PathBuf {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_dir.join(default_filename))
}

fn extract_kind_json_for_p0(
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

fn build_mock_oci_image_data(
    image_ref: &str,
    source_label: &str,
    preferred_arch: &str,
) -> OciImageParsedData {
    let lower = image_ref.to_ascii_lowercase();
    let is_nonroot = lower.contains("distroless") || lower.contains("rootless");
    let default_user = if is_nonroot { "nonroot:nonroot" } else { "0:0" };

    let mib: u64 = 1024 * 1024;
    let libssl_sha = "sha256:7d3c4a9b1e2f30415263748596a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f";
    let libcrypto_sha = "sha256:3a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789abcdef01";

    OciImageParsedData {
        image_ref: image_ref.to_owned(),
        manifest_digest: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
            .to_owned(),
        os: "linux".to_owned(),
        architecture: preferred_arch.to_owned(),
        default_user: default_user.to_owned(),
        env_vars_redacted: vec![
            "NODE_ENV=production".to_owned(),
            "PORT=8080".to_owned(),
            "STRIPE_API_KEY=[REDACTED]".to_owned(),
        ],
        exposed_ports: vec!["8080/tcp".to_owned(), "9090/tcp".to_owned()],
        entrypoint: vec!["/app/checkout-api".to_owned()],
        cmd: vec!["--listen=:8080".to_owned()],
        source_label: source_label.to_owned(),
        layers: vec![
            OciLayerRaw {
                index: 0,
                digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                created_by: "ADD rootfs.tar.gz / (debian-slim base)".to_owned(),
                compressed_bytes: 28 * mib,
                empty_layer: false,
                decompression_skipped_reason: None,
                entries: vec![
                    dir_entry("usr", 0o755),
                    dir_entry("usr/lib/x86_64-linux-gnu", 0o755),
                    file_entry("usr/lib/x86_64-linux-gnu/libc.so.6", 2 * mib, 0o644, "sha256:aa11"),
                    file_entry("usr/lib/x86_64-linux-gnu/libssl.so.3", 8 * mib, 0o644, libssl_sha),
                    file_entry(
                        "usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                        6 * mib,
                        0o644,
                        libcrypto_sha,
                    ),
                    dir_entry("etc", 0o755),
                    file_entry("etc/ssl/certs/ca-certificates.crt", 2 * mib, 0o644, "sha256:ca01"),
                ],
            },
            OciLayerRaw {
                index: 1,
                digest: "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                    .to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                created_by: "RUN apt-get update && apt-get install -y ca-certificates curl"
                    .to_owned(),
                compressed_bytes: 19 * mib,
                empty_layer: false,
                decompression_skipped_reason: None,
                entries: vec![
                    dir_entry("var/lib/apt/lists", 0o755),
                    file_entry(
                        "var/lib/apt/lists/deb.debian.org_Packages",
                        14 * mib,
                        0o644,
                        "sha256:apt01",
                    ),
                    file_entry(
                        "var/lib/apt/lists/security.debian.org_Packages",
                        4 * mib,
                        0o644,
                        "sha256:apt02",
                    ),
                    file_entry("usr/bin/curl", 3 * mib, 0o755, "sha256:curl01"),
                ],
            },
            OciLayerRaw {
                index: 2,
                digest: "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                    .to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                created_by: "RUN rm -rf /var/lib/apt/lists/* (separate layer whiteout bloat)"
                    .to_owned(),
                compressed_bytes: mib / 4,
                empty_layer: false,
                decompression_skipped_reason: None,
                entries: vec![
                    file_entry("var/lib/apt/lists/.wh..wh..opq", 0, 0o644, ""),
                    file_entry("usr/bin/.wh.curl", 0, 0o644, ""),
                ],
            },
            OciLayerRaw {
                index: 3,
                digest: "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                    .to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                created_by: "COPY --from=builder /opt/runtime/lib /opt/venv/lib".to_owned(),
                compressed_bytes: 12 * mib,
                empty_layer: false,
                decompression_skipped_reason: None,
                entries: vec![
                    dir_entry("opt/venv/lib", 0o755),
                    file_entry("opt/venv/lib/libssl.so.3", 8 * mib, 0o644, libssl_sha),
                    file_entry("opt/venv/lib/libcrypto.so.3", 6 * mib, 0o644, libcrypto_sha),
                ],
            },
            OciLayerRaw {
                index: 4,
                digest: "sha256:5555555555555555555555555555555555555555555555555555555555555555"
                    .to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                created_by: "COPY checkout-api /app/checkout-api && chmod +x /app/checkout-api"
                    .to_owned(),
                compressed_bytes: 22 * mib,
                empty_layer: false,
                decompression_skipped_reason: None,
                entries: vec![
                    dir_entry("app", 0o755),
                    file_entry("app/checkout-api", 24 * mib, 0o755, "sha256:bin01"),
                    file_entry("app/config.yaml", 64 * 1024, 0o644, "sha256:cfg01"),
                ],
            },
            OciLayerRaw {
                index: 5,
                digest: "sha256:6666666666666666666666666666666666666666666666666666666666666666"
                    .to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar+zstd".to_owned(),
                created_by: "COPY assets/static /app/static".to_owned(),
                compressed_bytes: 5 * mib,
                empty_layer: false,
                decompression_skipped_reason: None,
                entries: vec![
                    dir_entry("app/static", 0o755),
                    file_entry("app/static/app.js", 3 * mib, 0o644, "sha256:static01"),
                    file_entry("app/static/styles.css", 2 * mib, 0o644, "sha256:static02"),
                ],
            },
        ],
        notices: vec![
            "Tip: combine `apt-get install` and `rm -rf /var/lib/apt/lists/*` into a single RUN instruction to reclaim ~21 MiB of whiteout bloat.".to_owned(),
            if is_nonroot {
                "Distroless / non-root USER configured (no shell required; zero pods/exec used).".to_owned()
            } else {
                "Security notice: image defaults to root user (0:0); consider switching to a non-root UID.".to_owned()
            },
        ],
    }
}

fn dir_entry(path: &str, mode: u32) -> OciLayerTarEntry {
    OciLayerTarEntry {
        path: path.to_owned(),
        size_bytes: 0,
        is_dir: true,
        is_symlink: false,
        link_target: None,
        mode,
        content_sha256: String::new(),
    }
}

fn file_entry(path: &str, size_bytes: u64, mode: u32, sha: &str) -> OciLayerTarEntry {
    OciLayerTarEntry {
        path: path.to_owned(),
        size_bytes,
        is_dir: false,
        is_symlink: false,
        link_target: None,
        mode,
        content_sha256: sha.to_owned(),
    }
}

fn build_mock_rca_signals(
    req: &RcaPlaybookRequest,
    now_ms: i64,
) -> (Vec<PrometheusAlert>, Vec<Value>, Vec<String>) {
    let ns = req
        .namespace
        .clone()
        .or_else(|| req.target.as_ref().and_then(|t| t.namespace.clone()))
        .unwrap_or_else(|| "payments".to_owned());
    let pod_name = req
        .target
        .as_ref()
        .map(|t| t.name.clone())
        .unwrap_or_else(|| "checkout-api-7f9b8c-c3".to_owned());

    match req.playbook {
        RcaPlaybookKind::ServiceUnreachableAndDns => {
            let alerts = vec![PrometheusAlert {
                name: "CoreDnsErrorsHigh".to_owned(),
                severity: "critical".to_owned(),
                state: PrometheusAlertState::Firing,
                namespace: Some(ns.clone()),
                pod: Some(pod_name.clone()),
                summary: format!(
                    "Elevated DNS lookup failures and HTTP 503 upstream timeouts in `{ns}`"
                ),
                active_at: Some("2026-12-27T10:15:00Z".to_owned()),
                labels: [
                    ("severity".to_owned(), "critical".to_owned()),
                    ("namespace".to_owned(), ns.clone()),
                ]
                .into_iter()
                .collect(),
            }];
            let events = vec![json!({
                "type": "Warning",
                "reason": "FailedCreatePodSandBox",
                "message": "DNS lookup failed: no such host postgres.payments.svc.cluster.local",
                "involvedObject": { "kind": "Service", "namespace": ns, "name": "checkout-svc" },
                "lastTimestamp": "2026-12-27T10:18:00Z",
                "count": 7
            })];
            let logs = vec![
                "2026-12-27T10:17:41Z ERROR dial tcp: lookup postgres.payments.svc.cluster.local: i/o timeout".to_owned(),
                "2026-12-27T10:17:45Z WARN upstream checkout-svc:8080 connection refused (attempt 3/5)".to_owned(),
                "2026-12-27T10:17:52Z ERROR dns query failed: no such host stripe-proxy.payments.svc.cluster.local".to_owned(),
                format!("2026-12-27T10:18:00Z INFO target_ns={ns} ndots=5 timeout=2s"),
            ];
            (alerts, events, logs)
        }
        RcaPlaybookKind::ImagePullFailure => {
            let alerts = vec![PrometheusAlert {
                name: "KubePodImagePullBackOff".to_owned(),
                severity: "warning".to_owned(),
                state: PrometheusAlertState::Firing,
                namespace: Some(ns.clone()),
                pod: Some(pod_name.clone()),
                summary: format!("Pod {ns}/{pod_name} cannot pull container image"),
                active_at: Some("2026-12-27T10:10:00Z".to_owned()),
                labels: [("namespace".to_owned(), ns.clone())].into_iter().collect(),
            }];
            let events = vec![json!({
                "type": "Warning",
                "reason": "Failed",
                "message": "Failed to pull image \"ghcr.io/clustivo/checkout-api:v4.19.0-hotfix\": manifest unknown",
                "involvedObject": { "kind": "Pod", "namespace": ns, "name": pod_name },
                "count": 5
            })];
            let logs = vec![
                "ErrImagePull: rpc error: code = NotFound desc = manifest for ghcr.io/clustivo/checkout-api:v4.19.0-hotfix not found".to_owned(),
            ];
            (alerts, events, logs)
        }
        _ => {
            let _ = now_ms;
            let alerts = vec![PrometheusAlert {
                name: "KubePodCrashLooping".to_owned(),
                severity: "critical".to_owned(),
                state: PrometheusAlertState::Firing,
                namespace: Some(ns.clone()),
                pod: Some(pod_name.clone()),
                summary: format!(
                    "Pod {ns}/{pod_name} restarted 14 times (last exit code 137 OOMKilled)"
                ),
                active_at: Some("2026-12-27T10:12:00Z".to_owned()),
                labels: [
                    ("severity".to_owned(), "critical".to_owned()),
                    ("namespace".to_owned(), ns.clone()),
                ]
                .into_iter()
                .collect(),
            }];
            let events = vec![
                json!({
                    "type": "Warning",
                    "reason": "BackOff",
                    "message": format!("Back-off restarting failed container checkout-api in pod {pod_name}"),
                    "involvedObject": { "kind": "Pod", "namespace": ns, "name": pod_name },
                    "count": 14
                }),
                json!({
                    "type": "Warning",
                    "reason": "OOMKilling",
                    "message": "Memory cgroup out of memory: Killed process 42 (checkout-api) limit=512Mi",
                    "involvedObject": { "kind": "Pod", "namespace": ns, "name": pod_name },
                    "count": 3
                }),
            ];
            let logs = vec![
                "2026-12-27T10:11:48Z INFO starting checkout-api v4.19.0 (GOMEMLIMIT=460MiB)".to_owned(),
                "2026-12-27T10:11:51Z WARN loaded STRIPE_API_KEY=sk_live_mock_51N9xClustivoDemoKey0001".to_owned(),
                "2026-12-27T10:11:54Z ERROR stripe webhook signature verification failed: secret mismatch".to_owned(),
                "2026-12-27T10:11:58Z FATAL OutOfMemoryError: heap allocation failed near 512Mi cgroup limit".to_owned(),
                "2026-12-27T10:11:59Z ERROR panic: runtime error: out of memory (exit code 137)".to_owned(),
            ];
            (alerts, events, logs)
        }
    }
}

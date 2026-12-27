//! P2 feature handlers (`P2-1`, `P2-2`, `P2-3`) and Offline Case Replay interception helpers
//! for [`RealCoreBackend`].
//!
//! - `P2-1`: Signed WASM Extension Catalog & Trusted Publisher Key Pinning
//!   (`RefreshWasmCatalog`, `InstallWasmFromCatalog`, `AddTrustedWasmPublisherKey`,
//!   `RemoveTrustedWasmPublisherKey`, `ListTrustedWasmPublisherKeys`).
//! - `P2-2`: 100% Local/Offline Cloud Billing CSV Importer & OWASP-neutralized CSV Export
//!   (`ImportCloudBillingCsv`, `ListBillingImports`, `ReconcileBillingImport`,
//!   `DeleteBillingImport`, `ExportBillingReconciliationCsv`).
//! - `P2-3`: Encrypted Offline `.clustivo-case` Bundle Export, Open/Mount, Close & Replay
//!   Read-Only Interception (`ExportIncidentCase`, `OpenIncidentCase`, `CloseIncidentCase`).

use std::path::Path;
use std::sync::Arc;

use clustivo_analysis::{
    analyze_webhooks, parse_and_reconcile_billing_csv, reconcile_billing_report_with_snapshot,
    render_billing_reconciliation_csv, run_rca_playbook,
};
use clustivo_k8s::codec::{json_to_yaml, strip_neat_gitops_yaml};
use clustivo_platform::{MAX_BILLING_CSV_BYTES, read_bounded_local_file, write_export_file_atomic};
use clustivo_types::{
    AppError, BillingCsvImportRequest, BillingReconciliationReport, CaseRedactedLogExcerpt,
    ClusterCatalogEntry, ClusterConnectionState, ClusterId, CoreCommand, CoreEvent,
    ExportIncidentCaseRequest, LogStreamSpec, ObjectKey, RcaPlaybookRequest, RedactedSecret,
    ResourceKindRef, SweepAllFilter, SweepAllResult, WasmCatalogInstallRequest,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::case_replay::{
    CaseBundleBuildInput, MAX_CASE_LOG_EXCERPTS, MAX_CASE_LOG_LINES_PER_EXCERPT, close_case_replay,
    export_incident_case_file, mount_opened_case_replay, open_incident_case_file,
    replay_catalog_entries,
};
use crate::real::RealCoreBackend;
use crate::real_helpers::{
    ShardedClusterSnapshot, compute_used_by_refs, current_epoch_ms, strip_volatile_yaml_fields,
};
use crate::safety::{MountedCaseReplay, SafetyGuard};
use crate::wasm_catalog::{
    add_trusted_publisher_key, install_wasm_from_catalog, list_trusted_publisher_keys,
    refresh_wasm_catalogs, remove_trusted_publisher_key,
};

impl RealCoreBackend {
    /// Dispatches all P2 `CoreCommand` variants (`P2-1`–`P2-3`).
    #[inline(never)]
    pub(crate) fn execute_p2_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        match cmd {
            // --- P2-1: Signed WASM Extension Catalog ---
            CoreCommand::RefreshWasmCatalog { source_id } => Box::pin(async move {
                self.handle_refresh_wasm_catalog(source_id, &events, &cancel)
                    .await
            }),
            CoreCommand::InstallWasmFromCatalog(req) => Box::pin(async move {
                self.handle_install_wasm_from_catalog(req, &events, &cancel)
                    .await
            }),
            CoreCommand::AddTrustedWasmPublisherKey {
                label,
                minisign_pubkey,
            } => Box::pin(async move {
                self.handle_add_trusted_wasm_publisher_key(label, minisign_pubkey, &events)
                    .await
            }),
            CoreCommand::RemoveTrustedWasmPublisherKey { key_id_hex } => Box::pin(async move {
                self.handle_remove_trusted_wasm_publisher_key(key_id_hex, &events)
                    .await
            }),
            CoreCommand::ListTrustedWasmPublisherKeys => {
                Box::pin(async move { self.handle_list_trusted_wasm_publisher_keys(&events).await })
            }

            // --- P2-2: Local Cloud Billing CSV Importer ---
            CoreCommand::ImportCloudBillingCsv(req) => {
                Box::pin(async move { self.handle_import_cloud_billing_csv(req, &events).await })
            }
            CoreCommand::ListBillingImports => {
                Box::pin(async move { self.handle_list_billing_imports(&events).await })
            }
            CoreCommand::ReconcileBillingImport {
                import_id,
                cluster_id,
            } => Box::pin(async move {
                self.handle_reconcile_billing_import(import_id, cluster_id, &events)
                    .await
            }),
            CoreCommand::DeleteBillingImport { import_id } => {
                Box::pin(async move { self.handle_delete_billing_import(import_id, &events).await })
            }
            CoreCommand::ExportBillingReconciliationCsv {
                report,
                output_path,
            } => Box::pin(async move {
                self.handle_export_billing_reconciliation_csv(*report, output_path, &events)
                    .await
            }),

            // --- P2-3: Encrypted Offline `.clustivo-case` Replay ---
            CoreCommand::ExportIncidentCase(req) => {
                Box::pin(async move { self.handle_export_incident_case(*req, &events).await })
            }
            CoreCommand::OpenIncidentCase {
                file_path,
                passphrase,
            } => Box::pin(async move {
                self.handle_open_incident_case(file_path, passphrase, &events)
                    .await
            }),
            CoreCommand::CloseIncidentCase { replay_cluster_id } => Box::pin(async move {
                self.handle_close_incident_case(replay_cluster_id, &events)
                    .await
            }),

            _ => Box::pin(async {
                Err(AppError::internal(
                    "command unexpectedly routed to execute_p2_command",
                ))
            }),
        }
    }

    // -------------------------------------------------------------------------
    // P2-1: Signed WASM Extension Catalog
    // -------------------------------------------------------------------------

    async fn handle_refresh_wasm_catalog(
        &self,
        source_id: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let cfg = self.config();
        let cancel_bg = cancel.clone();
        let catalogs = tokio::task::spawn_blocking(move || {
            refresh_wasm_catalogs(&paths, &cfg, source_id.as_deref(), &cancel_bg)
        })
        .await
        .map_err(|e| AppError::internal(format!("WASM catalog refresh task failed: {e}")))??;
        drop(
            events
                .send(CoreEvent::WasmCatalogRefreshed { catalogs })
                .await,
        );
        Ok(())
    }

    async fn handle_install_wasm_from_catalog(
        &self,
        req: WasmCatalogInstallRequest,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let mut cfg = self.config();
        let cancel_bg = cancel.clone();
        let (extensions, updated_cfg) = tokio::task::spawn_blocking(move || {
            let exts = install_wasm_from_catalog(&paths, &mut cfg, &req, &cancel_bg)?;
            Ok::<_, AppError>((exts, cfg))
        })
        .await
        .map_err(|e| AppError::internal(format!("WASM catalog install task failed: {e}")))??;
        self.replace_in_memory_config(updated_cfg.clone());
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        drop(
            events
                .send(CoreEvent::ConfigLoaded(Box::new(updated_cfg)))
                .await,
        );
        Ok(())
    }

    async fn handle_add_trusted_wasm_publisher_key(
        &self,
        label: String,
        minisign_pubkey: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let mut cfg = self.config();
        let (keys, updated_cfg) = tokio::task::spawn_blocking(move || {
            let keys = add_trusted_publisher_key(&paths, &mut cfg, &label, &minisign_pubkey)?;
            Ok::<_, AppError>((keys, cfg))
        })
        .await
        .map_err(|e| AppError::internal(format!("trusted WASM key add task failed: {e}")))??;
        self.replace_in_memory_config(updated_cfg.clone());
        drop(
            events
                .send(CoreEvent::TrustedWasmPublisherKeysUpdated { keys })
                .await,
        );
        drop(
            events
                .send(CoreEvent::ConfigLoaded(Box::new(updated_cfg)))
                .await,
        );
        Ok(())
    }

    async fn handle_remove_trusted_wasm_publisher_key(
        &self,
        key_id_hex: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let mut cfg = self.config();
        let (keys, updated_cfg) = tokio::task::spawn_blocking(move || {
            let keys = remove_trusted_publisher_key(&paths, &mut cfg, &key_id_hex)?;
            Ok::<_, AppError>((keys, cfg))
        })
        .await
        .map_err(|e| AppError::internal(format!("trusted WASM key remove task failed: {e}")))??;
        self.replace_in_memory_config(updated_cfg.clone());
        drop(
            events
                .send(CoreEvent::TrustedWasmPublisherKeysUpdated { keys })
                .await,
        );
        drop(
            events
                .send(CoreEvent::ConfigLoaded(Box::new(updated_cfg)))
                .await,
        );
        Ok(())
    }

    async fn handle_list_trusted_wasm_publisher_keys(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let paths = self.paths();
        let cfg = self.config();
        let keys = tokio::task::spawn_blocking(move || list_trusted_publisher_keys(&paths, &cfg))
            .await
            .map_err(|e| AppError::internal(format!("trusted WASM key list task failed: {e}")))?;
        drop(
            events
                .send(CoreEvent::TrustedWasmPublisherKeysUpdated { keys })
                .await,
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // P2-2: Local Cloud Billing CSV Importer (100% Offline)
    // -------------------------------------------------------------------------

    async fn handle_import_cloud_billing_csv(
        &self,
        req: BillingCsvImportRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed_path = req.file_path.trim().to_owned();
        if trimmed_path.is_empty() {
            return Err(AppError::validation(
                "billing CSV file path must not be empty",
            ));
        }
        let snapshot = req
            .cluster_id
            .as_ref()
            .and_then(|cid| self.cached_snapshot(cid));
        let pricing = self.config().pricing;
        let store = Arc::clone(&self.store);
        let now_ms = current_epoch_ms();
        let provider_hint = req.provider_hint;
        let label = req.label;

        let (report, imports) = tokio::task::spawn_blocking(move || {
            let path = Path::new(&trimmed_path);
            let csv_bytes = read_bounded_local_file(path, MAX_BILLING_CSV_BYTES)?;
            let source_filename = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| trimmed_path.clone());
            let report = parse_and_reconcile_billing_csv(
                &csv_bytes,
                provider_hint,
                &source_filename,
                label.as_deref(),
                snapshot.as_ref(),
                &pricing,
                now_ms,
            )?;
            store.save_billing_import(&report)?;
            let imports = store.list_billing_imports()?;
            Ok::<_, AppError>((report, imports))
        })
        .await
        .map_err(|e| AppError::internal(format!("billing CSV import task failed: {e}")))??;

        drop(
            events
                .send(CoreEvent::BillingReconciliationReady(Box::new(report)))
                .await,
        );
        drop(
            events
                .send(CoreEvent::BillingImportsListed { imports })
                .await,
        );
        Ok(())
    }

    async fn handle_list_billing_imports(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let store = Arc::clone(&self.store);
        let imports = tokio::task::spawn_blocking(move || store.list_billing_imports())
            .await
            .map_err(|e| AppError::internal(format!("billing imports list task failed: {e}")))??;
        drop(
            events
                .send(CoreEvent::BillingImportsListed { imports })
                .await,
        );
        Ok(())
    }

    async fn handle_reconcile_billing_import(
        &self,
        import_id: String,
        cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed_id = import_id.trim().to_owned();
        if trimmed_id.is_empty() {
            return Err(AppError::validation("billing import_id must not be empty"));
        }
        let snapshot = cluster_id
            .as_ref()
            .and_then(|cid| self.cached_snapshot(cid));
        let pricing = self.config().pricing;
        let store = Arc::clone(&self.store);

        let report = tokio::task::spawn_blocking(move || {
            let saved = store
                .load_billing_import_report(&trimmed_id)?
                .ok_or_else(|| {
                    AppError::not_found(format!("billing import `{trimmed_id}` not found"))
                })?;
            Ok::<_, AppError>(reconcile_billing_report_with_snapshot(
                &saved,
                snapshot.as_ref(),
                &pricing,
            ))
        })
        .await
        .map_err(|e| AppError::internal(format!("billing reconcile task failed: {e}")))??;

        drop(
            events
                .send(CoreEvent::BillingReconciliationReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn handle_delete_billing_import(
        &self,
        import_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed_id = import_id.trim().to_owned();
        if trimmed_id.is_empty() {
            return Err(AppError::validation("billing import_id must not be empty"));
        }
        let store = Arc::clone(&self.store);
        let (deleted, imports) = tokio::task::spawn_blocking(move || {
            let deleted = store.delete_billing_import(&trimmed_id)?;
            let imports = store.list_billing_imports()?;
            Ok::<_, AppError>((deleted, imports))
        })
        .await
        .map_err(|e| AppError::internal(format!("billing import delete task failed: {e}")))??;

        if !deleted {
            return Err(AppError::not_found(format!(
                "billing import `{import_id}` not found"
            )));
        }
        drop(
            events
                .send(CoreEvent::BillingImportsListed { imports })
                .await,
        );
        Ok(())
    }

    async fn handle_export_billing_reconciliation_csv(
        &self,
        report: BillingReconciliationReport,
        output_path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed_out = output_path.trim().to_owned();
        if trimmed_out.is_empty() {
            return Err(AppError::validation(
                "billing CSV export output_path must not be empty",
            ));
        }
        let bytes_written = tokio::task::spawn_blocking(move || {
            let csv_text = render_billing_reconciliation_csv(&report)?;
            let bytes = csv_text.as_bytes();
            write_export_file_atomic(Path::new(&trimmed_out), bytes)?;
            Ok::<_, AppError>(bytes.len())
        })
        .await
        .map_err(|e| AppError::internal(format!("billing CSV export task failed: {e}")))??;

        drop(
            events
                .send(CoreEvent::BillingReconciliationExported {
                    output_path,
                    bytes_written,
                })
                .await,
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // P2-3: Encrypted Offline `.clustivo-case` Replay
    // -------------------------------------------------------------------------

    async fn handle_export_incident_case(
        &self,
        req: ExportIncidentCaseRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if SafetyGuard::is_replay_cluster_id(&req.cluster_id) {
            return Err(AppError::read_only_blocked(format!(
                "cannot re-export mounted Offline Case Replay bundle `{}`",
                req.cluster_id
            )));
        }
        let trimmed_out = req.output_path.trim().to_owned();
        if trimmed_out.is_empty() {
            return Err(AppError::validation(
                "incident case output_path must not be empty",
            ));
        }

        let snapshot = self.snapshot_or_empty(&req.cluster_id);
        let source_cluster_name = self
            .cached_catalog_entries()
            .into_iter()
            .find(|e| e.cluster_id == req.cluster_id)
            .map(|e| e.display_name)
            .unwrap_or_else(|| {
                if snapshot.cluster_name.trim().is_empty() {
                    req.cluster_id.0.clone()
                } else {
                    snapshot.cluster_name.clone()
                }
            });

        let log_excerpts = if req.include_logs {
            self.collect_buffered_log_excerpts(&req.cluster_id, req.namespace.as_deref())
        } else {
            Vec::new()
        };

        let now_ms = current_epoch_ms();
        let case_id = format!("case-{now_ms}");
        let ExportIncidentCaseRequest {
            cluster_id,
            title,
            notes,
            namespace,
            output_path,
            passphrase,
            include_rca,
            include_webhooks,
            include_helm_drift,
            include_logs,
        } = req;

        let (bytes_written, redaction_report) = tokio::task::spawn_blocking(move || {
            let input = CaseBundleBuildInput {
                case_id: &case_id,
                title: &title,
                notes: &notes,
                source_cluster_id: &cluster_id,
                source_cluster_name: &source_cluster_name,
                namespace_scope: namespace.as_deref(),
                clustivo_version: env!("CARGO_PKG_VERSION"),
                exported_at_epoch_ms: now_ms,
                snapshot: &snapshot,
                include_rca,
                include_webhooks,
                include_helm_drift,
                include_logs,
                helm_live_drift: &[],
                log_excerpts: &log_excerpts,
                rca_dossier: None,
                webhook_audit: None,
            };
            export_incident_case_file(Path::new(&trimmed_out), &input, &passphrase)
        })
        .await
        .map_err(|e| AppError::internal(format!("incident case export task failed: {e}")))??;

        drop(
            events
                .send(CoreEvent::IncidentCaseExported {
                    output_path,
                    bytes_written,
                    redaction_report,
                })
                .await,
        );
        Ok(())
    }

    fn collect_buffered_log_excerpts(
        &self,
        cluster_id: &ClusterId,
        namespace_scope: Option<&str>,
    ) -> Vec<CaseRedactedLogExcerpt> {
        let streams: Vec<(String, String, clustivo_types::LogStreamId)> = self
            .log_streams_arc()
            .read()
            .ok()
            .map(|guard| {
                guard
                    .iter()
                    .filter(|((cid, ns, _), _)| {
                        cid == cluster_id && namespace_scope.is_none_or(|scope| ns == scope)
                    })
                    .take(MAX_CASE_LOG_EXCERPTS)
                    .map(|((_, ns, pod), sid)| (ns.clone(), pod.clone(), sid.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let logs = self.logs_arc();
        let mut excerpts = Vec::with_capacity(streams.len());
        for (ns, pod, sid) in streams {
            let lines = logs.recent_lines(&sid, MAX_CASE_LOG_LINES_PER_EXCERPT);
            if lines.is_empty() {
                continue;
            }
            let container_name = lines
                .first()
                .map(|l| l.container_name.to_string())
                .unwrap_or_else(|| "default".to_owned());
            let text_lines: Vec<String> = lines
                .into_iter()
                .map(|l| l.raw_or_plain().to_owned())
                .collect();
            excerpts.push(CaseRedactedLogExcerpt {
                namespace: ns,
                pod_name: pod,
                container_name,
                previous: false,
                lines: text_lines,
            });
        }
        excerpts
    }

    async fn handle_open_incident_case(
        &self,
        file_path: String,
        passphrase: RedactedSecret,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed_path = file_path.trim().to_owned();
        if trimmed_path.is_empty() {
            return Err(AppError::validation(
                "incident case file_path must not be empty",
            ));
        }

        let bundle = tokio::task::spawn_blocking(move || {
            open_incident_case_file(Path::new(&trimmed_path), &passphrase)
        })
        .await
        .map_err(|e| AppError::internal(format!("incident case open task failed: {e}")))??;

        let mounted = mount_opened_case_replay(self.replay_store(), bundle, &file_path)?;
        self.install_replay_snapshot_shard(&mounted);

        drop(
            events
                .send(CoreEvent::IncidentCaseOpened(Box::new(
                    mounted.summary.clone(),
                )))
                .await,
        );
        self.emit_catalog_with_replays(events).await;
        self.emit_replay_hydration(&mounted, events).await;
        Ok(())
    }

    async fn handle_close_incident_case(
        &self,
        replay_cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        close_case_replay(self.replay_store(), &replay_cluster_id)?;
        self.remove_snapshot_shard(&replay_cluster_id);
        drop(
            events
                .send(CoreEvent::IncidentCaseClosed {
                    replay_cluster_id: replay_cluster_id.clone(),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::ClusterStateChanged {
                    cluster_id: replay_cluster_id,
                    state: ClusterConnectionState::Disconnected,
                    version: None,
                })
                .await,
        );
        self.emit_catalog_with_replays(events).await;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Offline Case Replay Snapshot & Interception Helpers (`real.rs`)
    // -------------------------------------------------------------------------

    pub(crate) fn merge_replay_catalog_entries(
        &self,
        mut entries: Vec<ClusterCatalogEntry>,
    ) -> Vec<ClusterCatalogEntry> {
        entries.retain(|e| !SafetyGuard::is_replay_cluster_id(&e.cluster_id));
        entries.extend(replay_catalog_entries(self.replay_store()));
        entries
    }

    async fn emit_catalog_with_replays(&self, events: &mpsc::Sender<CoreEvent>) {
        let entries = self.merge_replay_catalog_entries(self.cached_catalog_entries());
        drop(events.send(CoreEvent::CatalogUpdated(entries)).await);
    }

    fn install_replay_snapshot_shard(&self, mounted: &MountedCaseReplay) {
        let mut snap = mounted.bundle.snapshot.clone();
        snap.read_only = true;
        snap.connection_state = ClusterConnectionState::Connected;
        let cid = mounted.summary.replay_cluster_id.clone();
        let shard = self.snapshot_shard(&cid);
        if let Ok(mut entry) = shard.write() {
            *entry = ShardedClusterSnapshot::new(snap);
        }
    }

    async fn emit_replay_hydration(
        &self,
        mounted: &MountedCaseReplay,
        events: &mpsc::Sender<CoreEvent>,
    ) {
        let cluster_id = mounted.summary.replay_cluster_id.clone();
        let snap = &mounted.bundle.snapshot;
        drop(
            events
                .send(CoreEvent::ClusterStateChanged {
                    cluster_id: cluster_id.clone(),
                    state: ClusterConnectionState::Connected,
                    version: snap.server_version.clone(),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::NamespacesUpdated {
                    cluster_id: cluster_id.clone(),
                    namespaces: snap.namespaces.clone(),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::DiscoveredKindsUpdated {
                    cluster_id: cluster_id.clone(),
                    kinds: snap.discovered_kinds.clone(),
                })
                .await,
        );
        for records in snap.resources_by_kind.values() {
            if let Some(first) = records.first() {
                drop(
                    events
                        .send(CoreEvent::ResourceBatch {
                            cluster_id: cluster_id.clone(),
                            kind: first.key.kind.clone(),
                            is_reset: true,
                            upserts: records.iter().cloned().collect(),
                            deletes: Vec::new(),
                        })
                        .await,
                );
            }
        }
        if let Some(ref dossier) = mounted.bundle.rca_dossier {
            drop(
                events
                    .send(CoreEvent::RcaDossierReady(Box::new(dossier.clone())))
                    .await,
            );
        }
        if let Some(ref report) = mounted.bundle.webhook_audit {
            drop(
                events
                    .send(CoreEvent::WebhooksReady {
                        cluster_id: cluster_id.clone(),
                        report: report.clone(),
                    })
                    .await,
            );
        }
        if let Some(ref sanitizer) = mounted.bundle.sanitizer_report {
            drop(
                events
                    .send(CoreEvent::SanitizerCompleted(sanitizer.clone()))
                    .await,
            );
        }
        if !mounted.bundle.recent_events.is_empty() {
            drop(
                events
                    .send(CoreEvent::TimelineReady {
                        cluster_id: cluster_id.clone(),
                        entries: mounted.bundle.recent_events.clone(),
                    })
                    .await,
            );
        }
        if !mounted.bundle.redacted_logs.is_empty() {
            drop(
                events
                    .send(CoreEvent::IncidentCaseLogsLoaded {
                        replay_cluster_id: cluster_id,
                        excerpts: mounted.bundle.redacted_logs.clone(),
                    })
                    .await,
            );
        }
    }

    pub(crate) async fn handle_replay_connect_cluster(
        &self,
        cluster_id: &ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mounted = self.replay_store().get(cluster_id).ok_or_else(|| {
            AppError::not_found(format!("Offline Case Replay `{cluster_id}` is not mounted"))
        })?;
        self.install_replay_snapshot_shard(&mounted);
        self.emit_replay_hydration(&mounted, events).await;
        Ok(())
    }

    pub(crate) async fn handle_replay_disconnect_cluster(
        &self,
        cluster_id: &ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        self.handle_close_incident_case(cluster_id.clone(), events)
            .await
    }

    pub(crate) async fn handle_replay_watch_resource_kind(
        &self,
        cluster_id: &ClusterId,
        kind: &ResourceKindRef,
        namespace: Option<&str>,
        namespaces: Option<&[String]>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let snap = self.replay_store().snapshot(cluster_id).ok_or_else(|| {
            AppError::not_found(format!("Offline Case Replay `{cluster_id}` is not mounted"))
        })?;
        let upserts = snap
            .resources_by_kind
            .get(&kind.canonical_key())
            .map(|records| {
                records
                    .iter()
                    .filter(|r| record_matches_ns_filter(r, namespace, namespaces))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        drop(
            events
                .send(CoreEvent::ResourceBatch {
                    cluster_id: cluster_id.clone(),
                    kind: kind.clone(),
                    is_reset: true,
                    upserts,
                    deletes: Vec::new(),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) fn fetch_replay_resource_yaml(
        &self,
        key: &ObjectKey,
        strip_volatile: bool,
    ) -> Result<(String, Value), AppError> {
        if key.kind.kind.eq_ignore_ascii_case("Secret") {
            return Err(AppError::not_found(format!(
                "Secret `{}` is excluded from Offline Case Replay bundles",
                key.display_qualified()
            )));
        }
        let snap = self
            .replay_store()
            .snapshot(&key.cluster_id)
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "Offline Case Replay `{}` is not mounted",
                    key.cluster_id
                ))
            })?;
        let rec = snap
            .resources_by_kind
            .get(&key.kind.canonical_key())
            .and_then(|records| {
                records
                    .iter()
                    .find(|r| r.key.namespace == key.namespace && r.key.name == key.name)
            })
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "resource `{}` not present in Offline Case Replay `{}`",
                    key.display_qualified(),
                    key.cluster_id
                ))
            })?;
        let raw_json = rec
            .summary_json
            .as_ref()
            .map(|arc| (**arc).clone())
            .unwrap_or_else(|| {
                serde_json::json!({
                    "apiVersion": if key.kind.group.is_empty() {
                        key.kind.version.clone()
                    } else {
                        format!("{}/{}", key.kind.group, key.kind.version)
                    },
                    "kind": key.kind.kind,
                    "metadata": {
                        "name": key.name,
                        "namespace": key.namespace,
                    },
                    "status": { "phase": rec.status_phase }
                })
            });
        let raw_json = SafetyGuard::redact_json_secrets(&raw_json);
        let mut yaml = json_to_yaml(&raw_json).unwrap_or_else(|_| "{}".to_owned());
        if strip_volatile {
            yaml =
                strip_neat_gitops_yaml(&yaml).unwrap_or_else(|_| strip_volatile_yaml_fields(&yaml));
        }
        Ok((yaml, raw_json))
    }

    pub(crate) async fn handle_replay_fetch_resource_full(
        &self,
        key: ObjectKey,
        strip_managed_fields: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let (yaml, raw_json) = self.fetch_replay_resource_yaml(&key, strip_managed_fields)?;
        let (used_by, provenance) = self.with_snapshot(&key.cluster_id, |snap| {
            let used_by = compute_used_by_refs(snap, &key);
            let provenance =
                clustivo_analysis::trace_gitops_provenance(snap, &key, Some(&raw_json));
            (used_by, provenance)
        });
        let prov_key = key.clone();
        drop(
            events
                .send(CoreEvent::ResourceFullLoaded {
                    key: Box::new(key),
                    yaml,
                    triage: None,
                    used_by,
                    raw_json,
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::GitOpsProvenanceReady {
                    key: Box::new(prov_key),
                    chain: Box::new(provenance),
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_replay_start_log_stream(
        &self,
        spec: &LogStreamSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if !self.replay_store().is_open(&spec.cluster_id) {
            return Err(AppError::not_found(format!(
                "Offline Case Replay `{}` is not mounted",
                spec.cluster_id
            )));
        }
        let pod_filter = match &spec.target {
            clustivo_types::LogTarget::Pod { name, .. } => Some(name.as_str()),
            _ => None,
        };
        let ns_filter = if spec.namespace.trim().is_empty() {
            None
        } else {
            Some(spec.namespace.as_str())
        };
        let excerpts = self
            .replay_store()
            .logs_for_pod(&spec.cluster_id, ns_filter, pod_filter);
        drop(
            events
                .send(CoreEvent::IncidentCaseLogsLoaded {
                    replay_cluster_id: spec.cluster_id.clone(),
                    excerpts,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_replay_inspect_webhooks(
        &self,
        cluster_id: &ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mounted = self.replay_store().get(cluster_id).ok_or_else(|| {
            AppError::not_found(format!("Offline Case Replay `{cluster_id}` is not mounted"))
        })?;
        let report = mounted
            .bundle
            .webhook_audit
            .clone()
            .unwrap_or_else(|| analyze_webhooks(&mounted.bundle.snapshot, current_epoch_ms()));
        drop(
            events
                .send(CoreEvent::WebhooksReady {
                    cluster_id: cluster_id.clone(),
                    report,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_replay_build_change_timeline(
        &self,
        cluster_id: &ClusterId,
        namespace: Option<&str>,
        since_epoch_ms: Option<i64>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mounted = self.replay_store().get(cluster_id).ok_or_else(|| {
            AppError::not_found(format!("Offline Case Replay `{cluster_id}` is not mounted"))
        })?;
        let entries = mounted
            .bundle
            .recent_events
            .iter()
            .filter(|ev| {
                namespace.is_none_or(|ns| ev.namespace.as_deref() == Some(ns))
                    && since_epoch_ms.is_none_or(|ts| ev.timestamp_epoch_ms >= ts)
            })
            .cloned()
            .collect();
        drop(
            events
                .send(CoreEvent::TimelineReady {
                    cluster_id: cluster_id.clone(),
                    entries,
                })
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_replay_run_rca_playbook(
        &self,
        req: RcaPlaybookRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mounted = self.replay_store().get(&req.cluster_id).ok_or_else(|| {
            AppError::not_found(format!(
                "Offline Case Replay `{}` is not mounted",
                req.cluster_id
            ))
        })?;
        let dossier = if req.target.is_none() && req.alert_name.is_none() {
            if let Some(ref existing) = mounted.bundle.rca_dossier {
                existing.clone()
            } else {
                compute_replay_rca(&mounted, req)
            }
        } else {
            compute_replay_rca(&mounted, req)
        };
        drop(
            events
                .send(CoreEvent::RcaDossierReady(Box::new(dossier)))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn handle_replay_sweep_all_resources(
        &self,
        filter: &SweepAllFilter,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut records = Vec::new();
        let mut scanned_kinds = 0usize;
        for cid in &filter.cluster_ids {
            if !SafetyGuard::is_replay_cluster_id(cid) {
                continue;
            }
            if let Some(snap) = self.replay_store().snapshot(cid) {
                for (kind_key, list) in &snap.resources_by_kind {
                    if filter
                        .exclude_kinds
                        .iter()
                        .any(|ex| ex.eq_ignore_ascii_case(kind_key))
                    {
                        continue;
                    }
                    scanned_kinds = scanned_kinds.saturating_add(1);
                    for rec in list.iter() {
                        if let Some(ref ns) = filter.namespace
                            && rec.key.namespace.as_deref() != Some(ns.as_str())
                        {
                            continue;
                        }
                        records.push(rec.clone());
                    }
                }
            }
        }
        drop(
            events
                .send(CoreEvent::SweepAllResourcesReady(SweepAllResult {
                    records,
                    scanned_kinds,
                    truncated: false,
                }))
                .await,
        );
        Ok(())
    }
}

fn compute_replay_rca(
    mounted: &MountedCaseReplay,
    request: RcaPlaybookRequest,
) -> clustivo_types::RcaDossier {
    let flat_logs: Vec<String> = mounted
        .bundle
        .redacted_logs
        .iter()
        .flat_map(|e| e.lines.iter().cloned())
        .take(50)
        .collect();
    run_rca_playbook(&clustivo_analysis::RcaAnalysisInput {
        request,
        snapshot: Some(&mounted.bundle.snapshot),
        alerts: &[],
        events: &[],
        redacted_logs: &flat_logs,
        logs_rbac_denied: false,
        now_epoch_ms: mounted.bundle.exported_at_epoch_ms,
    })
}

fn record_matches_ns_filter(
    record: &clustivo_types::ResourceRecord,
    namespace: Option<&str>,
    namespaces: Option<&[String]>,
) -> bool {
    if let Some(list) = namespaces
        && !list.is_empty()
    {
        return record
            .key
            .namespace
            .as_deref()
            .is_some_and(|ns| list.iter().any(|allowed| allowed == ns));
    }
    if let Some(ns) = namespace {
        return record.key.namespace.as_deref() == Some(ns);
    }
    true
}

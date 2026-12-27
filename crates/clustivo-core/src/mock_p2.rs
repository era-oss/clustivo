//! Deterministic offline mock handlers for P2 (`P2-1`, `P2-2`, `P2-3`):
//! - `P2-1`: Signed WASM extension catalog & trusted publisher keys CRUD (respecting `air_gapped`
//!   network egress blocks on `HttpsUrl` sources; delegates to `crate::wasm_catalog` when real
//!   catalog sources or hermetic paths are configured).
//! - `P2-2`: Local Cloud Billing CSV import (uses real `read_bounded_local_file` +
//!   `parse_and_reconcile_billing_csv` when a real path is passed, or a deterministic seeded AWS CUR
//!   CSV for `demo://aws-cur` / empty path), SQLite persistence, re-reconciliation, deletion, and
//!   OWASP formula-neutralized CSV export.
//! - `P2-3`: Real `age` `.clustivo-case` export/open/close via `crate::case_replay` + ephemeral
//!   `ReplayStore`, strictly stripping all `Secret` objects and enforcing read-only on `replay:*`.

use std::path::Path;

use clustivo_analysis::billing_csv::{
    parse_and_reconcile_billing_csv, reconcile_billing_report_with_snapshot,
    render_billing_reconciliation_csv,
};
use clustivo_platform::updater::crypto::MinisignPublicKey;
use clustivo_platform::{MAX_BILLING_CSV_BYTES, read_bounded_local_file, write_export_file_atomic};
use clustivo_types::{
    AppError, BillingCsvImportRequest, BillingProviderKind, BillingReconciliationReport,
    CaseRedactedLogExcerpt, ClusterConnectionState, ClusterId, CoreCommand, CoreEvent, ErrorKind,
    ExportIncidentCaseRequest, RedactedSecret, TrustedWasmPublisherKey, WasmCatalogEntry,
    WasmCatalogInstallRequest, WasmCatalogSnapshot, WasmExtensionSummary,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::CoreBackend;
use crate::case_replay::{
    CaseBundleBuildInput, close_case_replay, export_incident_case_file, mount_opened_case_replay,
    open_incident_case_file,
};
use crate::mock::{MockCoreBackend, current_epoch_ms};
use crate::safety::SafetyGuard;
use crate::wasm_abi::CLUSTIVO_WASM_ABI_VERSION;
use crate::wasm_catalog::{
    add_trusted_publisher_key, install_wasm_from_catalog, list_trusted_publisher_keys,
    refresh_wasm_catalogs, remove_trusted_publisher_key,
};

const DEMO_LOCAL_CATALOG_ID: &str = "demo-local-catalog";
const DEMO_HTTPS_CATALOG_ID: &str = "demo-https-catalog";
const DEMO_PUBLISHER_KEY_ID: &str = "0123456789abcdef";
const DEMO_PUBLISHER_LABEL: &str = "Clustivo Demo Publisher";
const DEMO_BILLING_URI: &str = "demo://aws-cur";

impl MockCoreBackend {
    /// Dispatches all 13 P2 (`P2-1`, `P2-2`, `P2-3`) `CoreCommand` variants for [`MockCoreBackend`].
    #[inline(never)]
    pub(crate) fn execute_p2_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                // P2-1: Signed WASM Extension Catalog
                CoreCommand::RefreshWasmCatalog { source_id } => {
                    self.mock_refresh_wasm_catalog(source_id, &events, &cancel)
                        .await
                }
                CoreCommand::InstallWasmFromCatalog(req) => {
                    self.mock_install_wasm_from_catalog(req, &events, &cancel)
                        .await
                }
                CoreCommand::AddTrustedWasmPublisherKey {
                    label,
                    minisign_pubkey,
                } => {
                    self.mock_add_trusted_wasm_publisher_key(label, minisign_pubkey, &events)
                        .await
                }
                CoreCommand::RemoveTrustedWasmPublisherKey { key_id_hex } => {
                    self.mock_remove_trusted_wasm_publisher_key(key_id_hex, &events)
                        .await
                }
                CoreCommand::ListTrustedWasmPublisherKeys => {
                    self.mock_list_trusted_wasm_publisher_keys(&events).await
                }

                // P2-2: Local Cloud Billing CSV Importer
                CoreCommand::ImportCloudBillingCsv(req) => {
                    self.mock_import_cloud_billing_csv(req, &events).await
                }
                CoreCommand::ListBillingImports => self.mock_list_billing_imports(&events).await,
                CoreCommand::ReconcileBillingImport {
                    import_id,
                    cluster_id,
                } => {
                    self.mock_reconcile_billing_import(import_id, cluster_id, &events)
                        .await
                }
                CoreCommand::DeleteBillingImport { import_id } => {
                    self.mock_delete_billing_import(import_id, &events).await
                }
                CoreCommand::ExportBillingReconciliationCsv {
                    report,
                    output_path,
                } => {
                    self.mock_export_billing_reconciliation_csv(*report, output_path, &events)
                        .await
                }

                // P2-3: Encrypted Offline `.clustivo-case` Replay
                CoreCommand::ExportIncidentCase(req) => {
                    self.mock_export_incident_case(*req, &events).await
                }
                CoreCommand::OpenIncidentCase {
                    file_path,
                    passphrase,
                } => {
                    self.mock_open_incident_case(file_path, passphrase, &events)
                        .await
                }
                CoreCommand::CloseIncidentCase { replay_cluster_id } => {
                    self.mock_close_incident_case(replay_cluster_id, &events)
                        .await
                }

                other => Err(AppError::internal(format!(
                    "unhandled mock P2 command: {other:?}"
                ))),
            }
        })
    }

    fn uses_custom_mock_paths(&self) -> bool {
        self.paths.home != std::env::temp_dir().join("clustivo-mock")
    }

    // -------------------------------------------------------------------------
    // P2-1: Signed WASM Extension Catalog
    // -------------------------------------------------------------------------

    async fn mock_refresh_wasm_catalog(
        &self,
        source_id: Option<String>,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let catalogs = if !cfg.wasm_catalog_sources.is_empty() {
            refresh_wasm_catalogs(&self.paths, &cfg, source_id.as_deref(), cancel)?
        } else {
            let installed = self.mock_wasm_extensions_snapshot();
            let now_ms = self.mock_now_ms();
            let requested = source_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            match requested {
                Some(DEMO_HTTPS_CATALOG_ID) => {
                    SafetyGuard::check_network_egress("Signed WASM remote catalog refresh", &cfg)?;
                    vec![build_demo_https_catalog(&installed, now_ms)]
                }
                Some(id) if id.to_ascii_lowercase().contains("https") => {
                    SafetyGuard::check_network_egress("Signed WASM remote catalog refresh", &cfg)?;
                    return Err(AppError::not_found(format!(
                        "WASM catalog source `{id}` is not configured"
                    )));
                }
                Some(DEMO_LOCAL_CATALOG_ID) => {
                    vec![build_demo_local_catalog(&installed, now_ms)]
                }
                Some(other) => {
                    return Err(AppError::not_found(format!(
                        "WASM catalog source `{other}` is not configured"
                    )));
                }
                None => {
                    let mut list = vec![build_demo_local_catalog(&installed, now_ms)];
                    if !cfg.air_gapped {
                        list.push(build_demo_https_catalog(&installed, now_ms));
                    }
                    list
                }
            }
        };

        drop(
            events
                .send(CoreEvent::WasmCatalogRefreshed { catalogs })
                .await,
        );
        Ok(())
    }

    async fn mock_install_wasm_from_catalog(
        &self,
        req: WasmCatalogInstallRequest,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let has_real_source = cfg
            .wasm_catalog_sources
            .iter()
            .any(|s| s.id == req.source_id);

        if has_real_source {
            let extensions = install_wasm_from_catalog(&self.paths, &mut cfg, &req, cancel)?;
            if let Ok(mut guard) = self.config.write() {
                *guard = cfg;
            }
            if let Ok(mut ext_guard) = self.wasm_extensions.write() {
                *ext_guard = extensions.clone();
            }
            drop(
                events
                    .send(CoreEvent::WasmExtensionsListed { extensions })
                    .await,
            );
            return Ok(());
        }

        if req.source_id == DEMO_HTTPS_CATALOG_ID
            || req.source_id.to_ascii_lowercase().contains("https")
        {
            SafetyGuard::check_network_egress("Signed WASM remote catalog install", &cfg)?;
        }

        let installed = self.mock_wasm_extensions_snapshot();
        let now_ms = self.mock_now_ms();
        let demo_catalog = if req.source_id == DEMO_HTTPS_CATALOG_ID {
            build_demo_https_catalog(&installed, now_ms)
        } else if req.source_id == DEMO_LOCAL_CATALOG_ID {
            build_demo_local_catalog(&installed, now_ms)
        } else {
            return Err(AppError::not_found(format!(
                "WASM catalog source `{}` is not configured",
                req.source_id
            )));
        };

        let entry = demo_catalog
            .entries
            .into_iter()
            .find(|e| e.id == req.extension_id)
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "extension `{}` not found in catalog `{}`",
                    req.extension_id, req.source_id
                ))
            })?;

        let summary = WasmExtensionSummary {
            id: entry.id.clone(),
            name: entry.name,
            version: entry.version,
            abi_version: entry.abi_version,
            description: entry.description,
            author: entry.author,
            capabilities: entry.capabilities,
            entrypoint_wasm: "extension.wasm".to_owned(),
            wasm_bytes: usize::try_from(entry.size_bytes).unwrap_or(0),
            valid: true,
            error: None,
            sha256_hex: entry.wasm_sha256,
            enabled: req.enable_after_install,
            signature_verified: true,
            has_abi_v1_descriptor: true,
        };

        if let Ok(mut guard) = self.wasm_extensions.write() {
            if let Some(existing) = guard.iter_mut().find(|e| e.id == summary.id) {
                *existing = summary;
            } else {
                guard.push(summary);
            }
        }
        if req.enable_after_install
            && let Ok(mut cfg_guard) = self.config.write()
            && !cfg_guard
                .enabled_wasm_extensions
                .iter()
                .any(|id| id == &req.extension_id)
        {
            cfg_guard
                .enabled_wasm_extensions
                .push(req.extension_id.clone());
        }

        let extensions = self.mock_wasm_extensions_snapshot();
        drop(
            events
                .send(CoreEvent::WasmExtensionsListed { extensions })
                .await,
        );
        Ok(())
    }

    async fn mock_add_trusted_wasm_publisher_key(
        &self,
        label: String,
        minisign_pubkey: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let keys = if self.uses_custom_mock_paths() {
            let updated =
                add_trusted_publisher_key(&self.paths, &mut cfg, &label, &minisign_pubkey)?;
            if let Ok(mut guard) = self.config.write() {
                *guard = cfg;
            }
            updated
        } else {
            let clean_label = label.trim();
            if clean_label.is_empty() {
                return Err(AppError::validation("publisher label cannot be empty"));
            }
            if clean_label.chars().any(char::is_control) {
                return Err(AppError::validation(
                    "publisher label contains invalid control characters",
                ));
            }
            let parsed_pk = MinisignPublicKey::parse(&minisign_pubkey)?;
            let key_id_hex = parsed_pk.key_id_hex().to_ascii_lowercase();
            let entry = TrustedWasmPublisherKey {
                key_id_hex: key_id_hex.clone(),
                label: clean_label.to_owned(),
                minisign_pubkey: parsed_pk.to_minisign_string(),
                added_at_epoch_ms: current_epoch_ms(),
            };
            if let Some(existing) = cfg
                .trusted_wasm_publishers
                .iter_mut()
                .find(|k| k.key_id_hex.eq_ignore_ascii_case(&key_id_hex))
            {
                *existing = entry;
            } else {
                cfg.trusted_wasm_publishers.push(entry);
            }
            let out = cfg.trusted_wasm_publishers.clone();
            if let Ok(mut guard) = self.config.write() {
                *guard = cfg;
            }
            out
        };

        drop(
            events
                .send(CoreEvent::TrustedWasmPublisherKeysUpdated { keys })
                .await,
        );
        Ok(())
    }

    async fn mock_remove_trusted_wasm_publisher_key(
        &self,
        key_id_hex: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let mut cfg = self.config();
        let keys = if self.uses_custom_mock_paths() {
            let updated = remove_trusted_publisher_key(&self.paths, &mut cfg, &key_id_hex)?;
            if let Ok(mut guard) = self.config.write() {
                *guard = cfg;
            }
            updated
        } else {
            let clean_id = key_id_hex.trim().to_ascii_lowercase();
            if clean_id.len() != 16 || !clean_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AppError::validation(
                    "publisher key_id_hex must be exactly 16 hexadecimal characters",
                ));
            }
            cfg.trusted_wasm_publishers
                .retain(|k| !k.key_id_hex.eq_ignore_ascii_case(&clean_id));
            let out = cfg.trusted_wasm_publishers.clone();
            if let Ok(mut guard) = self.config.write() {
                *guard = cfg;
            }
            out
        };

        drop(
            events
                .send(CoreEvent::TrustedWasmPublisherKeysUpdated { keys })
                .await,
        );
        Ok(())
    }

    async fn mock_list_trusted_wasm_publisher_keys(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let cfg = self.config();
        let keys = if self.uses_custom_mock_paths() {
            list_trusted_publisher_keys(&self.paths, &cfg)
        } else {
            cfg.trusted_wasm_publishers.clone()
        };
        drop(
            events
                .send(CoreEvent::TrustedWasmPublisherKeysUpdated { keys })
                .await,
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // P2-2: Local Cloud Billing CSV Importer
    // -------------------------------------------------------------------------

    async fn mock_import_cloud_billing_csv(
        &self,
        req: BillingCsvImportRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed_path = req.file_path.trim();
        let (csv_bytes, source_filename, provider_hint) =
            if trimmed_path.is_empty() || trimmed_path == DEMO_BILLING_URI {
                (
                    demo_aws_cur_csv().into_bytes(),
                    "demo-aws-cur-2026-12.csv".to_owned(),
                    if req.provider_hint == BillingProviderKind::AutoDetect {
                        BillingProviderKind::AwsCur
                    } else {
                        req.provider_hint
                    },
                )
            } else {
                let path = Path::new(trimmed_path);
                let bytes = read_bounded_local_file(path, MAX_BILLING_CSV_BYTES)?;
                let filename = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("billing.csv")
                    .to_owned();
                (bytes, filename, req.provider_hint)
            };

        let snapshot = match req.cluster_id.as_ref() {
            Some(cid) => Some(self.replay_or_mock_snapshot(cid)?),
            None => None,
        };
        let cfg = self.config();
        let now_ms = self.mock_now_ms();
        let mut report = parse_and_reconcile_billing_csv(
            &csv_bytes,
            provider_hint,
            &source_filename,
            req.label.as_deref(),
            snapshot.as_ref(),
            &cfg.pricing,
            now_ms,
        )?;
        report.cluster_id = req.cluster_id;

        self.store().save_billing_import(&report)?;
        let imports = self.store().list_billing_imports()?;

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

    async fn mock_list_billing_imports(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let imports = self.store().list_billing_imports()?;
        drop(
            events
                .send(CoreEvent::BillingImportsListed { imports })
                .await,
        );
        Ok(())
    }

    async fn mock_reconcile_billing_import(
        &self,
        import_id: String,
        cluster_id: Option<ClusterId>,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let stored = self
            .store()
            .load_billing_import_report(&import_id)?
            .ok_or_else(|| {
                AppError::not_found(format!("billing import `{import_id}` not found"))
            })?;

        let snapshot = match cluster_id.as_ref() {
            Some(cid) => Some(self.replay_or_mock_snapshot(cid)?),
            None => None,
        };
        let cfg = self.config();
        let mut report =
            reconcile_billing_report_with_snapshot(&stored, snapshot.as_ref(), &cfg.pricing);
        report.cluster_id = cluster_id;
        self.store().save_billing_import(&report)?;

        drop(
            events
                .send(CoreEvent::BillingReconciliationReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn mock_delete_billing_import(
        &self,
        import_id: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let _ = self.store().delete_billing_import(&import_id)?;
        let imports = self.store().list_billing_imports()?;
        drop(
            events
                .send(CoreEvent::BillingImportsListed { imports })
                .await,
        );
        Ok(())
    }

    async fn mock_export_billing_reconciliation_csv(
        &self,
        report: BillingReconciliationReport,
        output_path: String,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed = output_path.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(AppError::validation(
                "billing CSV export output_path must be non-empty without control characters",
            ));
        }
        let path = Path::new(trimmed);
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(AppError::validation(
                "refusing to export billing CSV through a symlink destination",
            ));
        }
        let csv_text = render_billing_reconciliation_csv(&report)?;
        let bytes = csv_text.into_bytes();
        let bytes_written = bytes.len();
        write_export_file_atomic(path, &bytes)?;

        drop(
            events
                .send(CoreEvent::BillingReconciliationExported {
                    output_path: trimmed.to_owned(),
                    bytes_written,
                })
                .await,
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // P2-3: Encrypted Offline `.clustivo-case` Replay
    // -------------------------------------------------------------------------

    async fn mock_export_incident_case(
        &self,
        req: ExportIncidentCaseRequest,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        if SafetyGuard::is_replay_cluster_id(&req.cluster_id) {
            return Err(AppError::read_only_blocked(
                "cannot re-export an already-mounted Offline Case Replay bundle",
            ));
        }
        let trimmed_out = req.output_path.trim();
        if trimmed_out.is_empty() || trimmed_out.chars().any(char::is_control) {
            return Err(AppError::validation(
                "incident case output_path must be non-empty without control characters",
            ));
        }

        let snapshot = self.mock_cluster_snapshot(&req.cluster_id)?;
        let source_cluster_name = self
            .world
            .read()
            .ok()
            .and_then(|w| {
                w.clusters
                    .get(&req.cluster_id)
                    .map(|c| c.catalog.display_name.clone())
            })
            .unwrap_or_else(|| req.cluster_id.as_str().to_owned());

        let now_ms = self.mock_now_ms();
        let case_id = format!("case-{}-{now_ms}", req.cluster_id.as_str());
        let log_excerpts = if req.include_logs {
            build_mock_case_log_excerpts(&snapshot, req.namespace.as_deref())
        } else {
            Vec::new()
        };

        let input = CaseBundleBuildInput {
            case_id: &case_id,
            title: &req.title,
            notes: &req.notes,
            source_cluster_id: &req.cluster_id,
            source_cluster_name: &source_cluster_name,
            namespace_scope: req.namespace.as_deref(),
            clustivo_version: env!("CARGO_PKG_VERSION"),
            exported_at_epoch_ms: now_ms,
            snapshot: &snapshot,
            include_rca: req.include_rca,
            include_webhooks: req.include_webhooks,
            include_helm_drift: req.include_helm_drift,
            include_logs: req.include_logs,
            helm_live_drift: &[],
            log_excerpts: &log_excerpts,
            rca_dossier: None,
            webhook_audit: None,
        };

        let (bytes_written, redaction_report) =
            export_incident_case_file(Path::new(trimmed_out), &input, &req.passphrase)?;

        drop(
            events
                .send(CoreEvent::IncidentCaseExported {
                    output_path: trimmed_out.to_owned(),
                    bytes_written,
                    redaction_report,
                })
                .await,
        );
        Ok(())
    }

    async fn mock_open_incident_case(
        &self,
        file_path: String,
        passphrase: RedactedSecret,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let trimmed = file_path.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(AppError::validation(
                "incident case file_path must be non-empty without control characters",
            ));
        }

        let bundle = open_incident_case_file(Path::new(trimmed), &passphrase)?;
        let mounted = mount_opened_case_replay(&self.replay_store, bundle, trimmed)?;
        let summary = mounted.summary.clone();
        let replay_cluster_id = summary.replay_cluster_id.clone();

        drop(
            events
                .send(CoreEvent::IncidentCaseOpened(Box::new(summary)))
                .await,
        );
        drop(
            events
                .send(CoreEvent::CatalogUpdated(self.catalog_entries()))
                .await,
        );
        drop(
            events
                .send(CoreEvent::ClusterStateChanged {
                    cluster_id: replay_cluster_id.clone(),
                    state: ClusterConnectionState::Connected,
                    version: None,
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::NamespacesUpdated {
                    cluster_id: replay_cluster_id.clone(),
                    namespaces: mounted.bundle.snapshot.namespaces.clone(),
                })
                .await,
        );
        drop(
            events
                .send(CoreEvent::DiscoveredKindsUpdated {
                    cluster_id: replay_cluster_id.clone(),
                    kinds: mounted.bundle.snapshot.discovered_kinds.clone(),
                })
                .await,
        );

        for records in mounted.bundle.snapshot.resources_by_kind.values() {
            if let Some(first) = records.first() {
                drop(
                    events
                        .send(CoreEvent::ResourceBatch {
                            cluster_id: replay_cluster_id.clone(),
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
        if let Some(ref audit) = mounted.bundle.webhook_audit {
            drop(
                events
                    .send(CoreEvent::WebhooksReady {
                        cluster_id: replay_cluster_id.clone(),
                        report: audit.clone(),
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
                        cluster_id: replay_cluster_id.clone(),
                        entries: mounted.bundle.recent_events.clone(),
                    })
                    .await,
            );
        }
        if !mounted.bundle.redacted_logs.is_empty() {
            drop(
                events
                    .send(CoreEvent::IncidentCaseLogsLoaded {
                        replay_cluster_id,
                        excerpts: mounted.bundle.redacted_logs.clone(),
                    })
                    .await,
            );
        }

        Ok(())
    }

    async fn mock_close_incident_case(
        &self,
        replay_cluster_id: ClusterId,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let removed = close_case_replay(&self.replay_store, &replay_cluster_id)?;
        if removed.is_none() {
            return Err(AppError::not_found(format!(
                "offline case replay `{replay_cluster_id}` is not mounted"
            )));
        }
        drop(
            events
                .send(CoreEvent::IncidentCaseClosed { replay_cluster_id })
                .await,
        );
        drop(
            events
                .send(CoreEvent::CatalogUpdated(self.catalog_entries()))
                .await,
        );
        Ok(())
    }

    /// Returns a cloned snapshot for either a mounted `replay:*` bundle or a seeded mock cluster.
    pub(crate) fn replay_or_mock_snapshot(
        &self,
        cluster_id: &ClusterId,
    ) -> Result<clustivo_types::ClusterSnapshot, AppError> {
        if SafetyGuard::is_replay_cluster_id(cluster_id) {
            self.replay_store.snapshot(cluster_id).ok_or_else(|| {
                AppError::new(
                    ErrorKind::NotFound,
                    format!("offline case replay `{cluster_id}` is not mounted"),
                )
            })
        } else {
            self.mock_cluster_snapshot(cluster_id)
        }
    }

    /// Looks up a single resource inside a mounted `replay:*` snapshot.
    pub(crate) fn find_replay_resource(
        &self,
        key: &clustivo_types::ObjectKey,
    ) -> Option<clustivo_types::ResourceRecord> {
        let snap = self.replay_store.snapshot(&key.cluster_id)?;
        let records = snap.resources_by_kind.get(&key.kind.canonical_key())?;
        records
            .iter()
            .find(|r| {
                r.key.uid == key.uid || (r.key.name == key.name && r.key.namespace == key.namespace)
            })
            .cloned()
    }
}

fn build_demo_local_catalog(
    installed: &[WasmExtensionSummary],
    now_ms: i64,
) -> WasmCatalogSnapshot {
    let installed_version = |id: &str| {
        installed
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.version.clone())
    };
    WasmCatalogSnapshot {
        source_id: DEMO_LOCAL_CATALOG_ID.to_owned(),
        source_name: "Demo Local Signed Catalog".to_owned(),
        is_local: true,
        catalog_version: 1,
        verified_publisher_key_id: DEMO_PUBLISHER_KEY_ID.to_owned(),
        verified_publisher_label: DEMO_PUBLISHER_LABEL.to_owned(),
        catalog_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_owned(),
        entries: vec![
            WasmCatalogEntry {
                id: "clustivo.pod-doctor".to_owned(),
                name: "Pod Doctor Annotator".to_owned(),
                version: "1.2.0".to_owned(),
                abi_version: CLUSTIVO_WASM_ABI_VERSION,
                description: "Adds read-only topology annotations for CrashLoopBackOff and OOMKilled workloads.".to_owned(),
                author: Some("Clustivo Community".to_owned()),
                capabilities: vec![
                    "topology_annotation".to_owned(),
                    "sanitizer_rule".to_owned(),
                ],
                artifact_location: "pod-doctor-1.2.0.tar.gz".to_owned(),
                artifact_sha256:
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                wasm_sha256:
                    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_owned(),
                wasm_minisig: None,
                wasm_minisig_location: Some("pod-doctor-1.2.0.tar.gz.minisig".to_owned()),
                size_bytes: 184_320,
                min_clustivo_version: Some("0.2.0".to_owned()),
                catalog_source_id: DEMO_LOCAL_CATALOG_ID.to_owned(),
                verified_publisher_key_id: DEMO_PUBLISHER_KEY_ID.to_owned(),
                installed_version: installed_version("clustivo.pod-doctor"),
            },
            WasmCatalogEntry {
                id: "clustivo.cost-tagger".to_owned(),
                name: "Cost Allocation Tagger".to_owned(),
                version: "0.9.1".to_owned(),
                abi_version: CLUSTIVO_WASM_ABI_VERSION,
                description: "Flags workloads missing team or cost-center labels before CSV reconciliation.".to_owned(),
                author: Some("Clustivo Community".to_owned()),
                capabilities: vec!["sanitizer_rule".to_owned()],
                artifact_location: "cost-tagger-0.9.1.tar.gz".to_owned(),
                artifact_sha256:
                    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
                wasm_sha256:
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_owned(),
                wasm_minisig: None,
                wasm_minisig_location: Some("cost-tagger-0.9.1.tar.gz.minisig".to_owned()),
                size_bytes: 96_256,
                min_clustivo_version: Some("0.2.0".to_owned()),
                catalog_source_id: DEMO_LOCAL_CATALOG_ID.to_owned(),
                verified_publisher_key_id: DEMO_PUBLISHER_KEY_ID.to_owned(),
                installed_version: installed_version("clustivo.cost-tagger"),
            },
        ],
        refreshed_at_epoch_ms: now_ms,
    }
}

fn build_demo_https_catalog(
    installed: &[WasmExtensionSummary],
    now_ms: i64,
) -> WasmCatalogSnapshot {
    let installed_version = |id: &str| {
        installed
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.version.clone())
    };
    WasmCatalogSnapshot {
        source_id: DEMO_HTTPS_CATALOG_ID.to_owned(),
        source_name: "Demo HTTPS Signed Catalog".to_owned(),
        is_local: false,
        catalog_version: 1,
        verified_publisher_key_id: DEMO_PUBLISHER_KEY_ID.to_owned(),
        verified_publisher_label: DEMO_PUBLISHER_LABEL.to_owned(),
        catalog_sha256: "1111111111111111111111111111111111111111111111111111111111111111"
            .to_owned(),
        entries: vec![WasmCatalogEntry {
            id: "clustivo.ingress-auditor".to_owned(),
            name: "Ingress TLS Auditor".to_owned(),
            version: "1.0.4".to_owned(),
            abi_version: CLUSTIVO_WASM_ABI_VERSION,
            description: "Read-only sanitizer flagging Ingress hosts without TLS secret bindings."
                .to_owned(),
            author: Some("Clustivo Community".to_owned()),
            capabilities: vec!["sanitizer_rule".to_owned()],
            artifact_location: "https://catalog.example.invalid/ingress-auditor-1.0.4.tar.gz"
                .to_owned(),
            artifact_sha256: "2222222222222222222222222222222222222222222222222222222222222222"
                .to_owned(),
            wasm_sha256: "3333333333333333333333333333333333333333333333333333333333333333"
                .to_owned(),
            wasm_minisig: None,
            wasm_minisig_location: Some(
                "https://catalog.example.invalid/ingress-auditor-1.0.4.tar.gz.minisig".to_owned(),
            ),
            size_bytes: 122_880,
            min_clustivo_version: Some("0.2.0".to_owned()),
            catalog_source_id: DEMO_HTTPS_CATALOG_ID.to_owned(),
            verified_publisher_key_id: DEMO_PUBLISHER_KEY_ID.to_owned(),
            installed_version: installed_version("clustivo.ingress-auditor"),
        }],
        refreshed_at_epoch_ms: now_ms,
    }
}

fn demo_aws_cur_csv() -> String {
    [
        "lineItem/UsageStartDate,lineItem/UsageEndDate,lineItem/CurrencyCode,lineItem/LineItemDescription,lineItem/UsageAmount,lineItem/UnblendedCost,lineItem/NetUnblendedCost,pricing/publicOnDemandCost,product/instanceType,product/region,pricing/term,resourceTags/aws:eks:cluster-name,resourceTags/user:namespace",
        "2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,USD,EC2 m6i.xlarge OnDemand,24.0,4.61,4.15,4.61,m6i.xlarge,us-east-1,OnDemand,prod-us-east-eks,payments",
        "2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,USD,EC2 c6i.2xlarge Spot,24.0,3.20,2.88,8.16,c6i.2xlarge,us-east-1,Spot,prod-us-east-eks,checkout",
        "2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,USD,EC2 m6i.large SavingsPlan,24.0,2.30,1.61,2.30,m6i.large,us-east-1,SavingsPlan,prod-us-east-eks,kube-system",
        "2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,USD,NAT Gateway Data Processing,120.0,5.40,5.40,5.40,,us-east-1,OnDemand,,",
        "2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,USD,EC2 r6i.large Legacy Workload,24.0,3.02,2.72,3.02,r6i.large,us-east-1,OnDemand,prod-us-east-eks,legacy-billing",
    ]
    .join("\n")
}

fn build_mock_case_log_excerpts(
    snapshot: &clustivo_types::ClusterSnapshot,
    namespace_scope: Option<&str>,
) -> Vec<CaseRedactedLogExcerpt> {
    let mut pods = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            if !rec.key.kind.kind.eq_ignore_ascii_case("Pod") {
                continue;
            }
            if let Some(ns) = namespace_scope
                && rec.key.namespace.as_deref() != Some(ns)
            {
                continue;
            }
            pods.push(rec);
        }
    }
    pods.sort_by_key(|p| {
        let degraded = p.health != clustivo_types::HealthLevel::Healthy;
        (!degraded, p.key.namespace.as_deref(), p.key.name.as_str())
    });

    pods.into_iter()
        .take(3)
        .map(|pod| {
            let ns = pod
                .key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let container = pod
                .extra_columns
                .get("CONTAINER")
                .cloned()
                .unwrap_or_else(|| "app".to_owned());
            CaseRedactedLogExcerpt {
                namespace: ns,
                pod_name: pod.key.name.clone(),
                container_name: container,
                previous: pod.health == clustivo_types::HealthLevel::Error,
                lines: vec![
                    format!(
                        "2026-12-27T14:20:01Z INFO starting container for pod `{}`",
                        pod.key.name
                    ),
                    format!(
                        "2026-12-27T14:20:04Z WARN upstream health check slow (phase={})",
                        pod.status_phase
                    ),
                    "2026-12-27T14:20:05Z DEBUG Authorization: Bearer demo-placeholder-token"
                        .to_owned(),
                ],
            }
        })
        .collect()
}

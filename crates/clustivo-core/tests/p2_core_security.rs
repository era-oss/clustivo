//! P2 security & end-to-end integration tests for [`RealCoreBackend`] (`P2-1`, `P2-2`, `P2-3`).
//!
//! 1. `P2-1`: Tampered / unsigned / unpinned signed WASM catalog entries rejected fail-closed;
//!    `air_gapped = true` strictly blocks HTTPS catalog sources while allowing local dir catalogs.
//! 2. `P2-2`: Local Cloud Billing CSV import (AWS CUR with quoted JSON tags) + SQLite persistence
//!    + snapshot reconcile + OWASP formula-injection-neutralized CSV export (100% air-gapped).
//! 3. `P2-3`: `.clustivo-case` export strips ALL `Secret` objects completely and scrubs inline
//!    tokens/passwords/PEMs; wrong passphrase fails closed; mounting under `replay:*` enforces
//!    strict read-only blocking across mutations, `OpenTerminal`, Break-Glass unlock,
//!    `SetSessionImpersonation`, and `DryRunApplyYaml`, while read-only inspection works offline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use clustivo_core::{
    CaseBundleBuildInput, CoreBackend, RealCoreBackend, SafetyGuard, build_sanitized_case_bundle,
    encode_wasm_with_abi_v1_descriptor,
};
use clustivo_platform::case_bundle::open_case_bundle_bytes;
use clustivo_platform::updater::crypto::{
    Ed25519Keypair, MinisignAlgorithm, MinisignPublicKey, sha256_hex, sign_minisig_document,
};
use clustivo_platform::{KeychainBackend, StandardPaths, save_config_atomic};
use clustivo_types::{
    AppConfig, AppError, BillingCapacityType, BillingCsvImportRequest, BillingProviderKind,
    BreakGlassDuration, ClusterConnectionState, ClusterId, ClusterSnapshot, CoreCommand, CoreEvent,
    ErrorKind, ExportIncidentCaseRequest, ImpersonationSpec, LogStreamId, LogStreamSpec, LogTarget,
    ObjectKey, RedactedSecret, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    TerminalTarget, WasmCatalogInstallRequest, WasmCatalogSource, WasmCatalogSourceKind,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct NoopKeychain;

impl KeychainBackend for NoopKeychain {
    fn is_available(&self) -> bool {
        false
    }

    fn get_secret(&self, _service: &str, _account: &str) -> Result<Option<String>, AppError> {
        Ok(None)
    }

    fn set_secret(&self, _service: &str, _account: &str, _secret: &str) -> Result<(), AppError> {
        Ok(())
    }

    fn delete_secret(&self, _service: &str, _account: &str) -> Result<(), AppError> {
        Ok(())
    }
}

fn test_keypair(seed_byte: u8, key_id_byte: u8) -> (Ed25519Keypair, [u8; 8], MinisignPublicKey) {
    let kp = Ed25519Keypair::from_seed_bytes([seed_byte; 32]);
    let key_id = [key_id_byte; 8];
    let pk = MinisignPublicKey::from_parts(key_id, kp.public_key());
    (kp, key_id, pk)
}

fn sign_doc(kp: &Ed25519Keypair, key_id: [u8; 8], bytes: &[u8], filename: &str) -> String {
    sign_minisig_document(
        kp,
        key_id,
        MinisignAlgorithm::LegacyEd,
        bytes,
        "untrusted comment: p2 security test",
        &format!("trusted comment: file:{filename}"),
    )
}

fn write_signed_catalog_dir(
    dir: &Path,
    kp: &Ed25519Keypair,
    key_id: [u8; 8],
    ext_id: &str,
    wasm_bytes: &[u8],
    wasm_sig_override: Option<&str>,
    catalog_sig_override: Option<&str>,
) {
    let wasm_filename = format!("{ext_id}.wasm");
    fs::write(dir.join(&wasm_filename), wasm_bytes).unwrap();
    let wasm_sha = sha256_hex(wasm_bytes);
    let sig_filename = format!("{wasm_filename}.minisig");
    if let Some(sig) = wasm_sig_override {
        fs::write(dir.join(&sig_filename), sig).unwrap();
    } else {
        let wasm_sig = sign_doc(kp, key_id, wasm_bytes, &wasm_filename);
        fs::write(dir.join(&sig_filename), wasm_sig).unwrap();
    }

    let catalog_json = serde_json::json!({
        "catalog_version": 1,
        "entries": [{
            "id": ext_id,
            "name": "Acme Owner Column",
            "version": "1.0.0",
            "abi_version": 1,
            "description": "Adds owner column",
            "author": "Acme",
            "capabilities": ["custom_column"],
            "artifact_location": wasm_filename,
            "artifact_sha256": wasm_sha,
            "wasm_sha256": wasm_sha,
            "wasm_minisig_location": sig_filename,
            "size_bytes": wasm_bytes.len() as u64,
        }]
    });
    let catalog_bytes = serde_json::to_vec_pretty(&catalog_json).unwrap();
    fs::write(dir.join("catalog.json"), &catalog_bytes).unwrap();
    if let Some(sig) = catalog_sig_override {
        fs::write(dir.join("catalog.json.minisig"), sig).unwrap();
    } else {
        let catalog_sig = sign_doc(kp, key_id, &catalog_bytes, "catalog.json");
        fs::write(dir.join("catalog.json.minisig"), catalog_sig).unwrap();
    }
}

async fn exec_collect(
    backend: &RealCoreBackend,
    cmd: CoreCommand,
) -> (Result<(), AppError>, Vec<CoreEvent>) {
    let (tx, mut rx) = mpsc::channel(128);
    let res = backend.execute(cmd, tx, CancellationToken::new()).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    (res, events)
}

fn new_backend(home: &Path, cfg: &AppConfig) -> RealCoreBackend {
    let paths = StandardPaths::for_home(home.to_path_buf());
    save_config_atomic(&paths, cfg).unwrap();
    RealCoreBackend::new_with_paths(paths, Arc::new(NoopKeychain)).unwrap()
}

fn pod_kind() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Pod".to_owned(),
        plural: "pods".to_owned(),
        namespaced: true,
        short_names: vec!["po".to_owned()],
        category: ResourceCategory::Workloads,
    }
}

fn secret_kind() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Secret".to_owned(),
        plural: "secrets".to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Config,
    }
}

// -----------------------------------------------------------------------------
// P2-1: Signed WASM Catalog Security Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn p2_1_signed_wasm_catalog_rejects_tampered_unsigned_unpinned_and_air_gapped_https() {
    let home = tempfile::tempdir().unwrap();
    let local_dir = tempfile::tempdir().unwrap();
    let tampered_dir = tempfile::tempdir().unwrap();
    let unsigned_dir = tempfile::tempdir().unwrap();
    let unpinned_dir = tempfile::tempdir().unwrap();

    let (trusted_kp, trusted_kid, trusted_pk) = test_keypair(21, 0xC1);
    let (rogue_kp, rogue_kid, _rogue_pk) = test_keypair(42, 0xD2);
    let wasm = encode_wasm_with_abi_v1_descriptor(r#"{"custom_column":{"name":"Owner"}}"#);

    // 1. Valid local catalog
    write_signed_catalog_dir(
        local_dir.path(),
        &trusted_kp,
        trusted_kid,
        "acme-owner",
        &wasm,
        None,
        None,
    );

    // 2. Tampered .wasm (signed valid catalog, then flipped 1 byte in artifact after signing)
    write_signed_catalog_dir(
        tampered_dir.path(),
        &trusted_kp,
        trusted_kid,
        "acme-owner",
        &wasm,
        None,
        None,
    );
    let mut bad_wasm = wasm.clone();
    bad_wasm[0] ^= 0xFF;
    fs::write(tampered_dir.path().join("acme-owner.wasm"), bad_wasm).unwrap();

    // 3. Unsigned catalog (missing catalog.json.minisig)
    write_signed_catalog_dir(
        unsigned_dir.path(),
        &trusted_kp,
        trusted_kid,
        "acme-owner",
        &wasm,
        None,
        None,
    );
    fs::remove_file(unsigned_dir.path().join("catalog.json.minisig")).unwrap();

    // 4. Unpinned publisher catalog (signed by rogue key)
    write_signed_catalog_dir(
        unpinned_dir.path(),
        &rogue_kp,
        rogue_kid,
        "acme-owner",
        &wasm,
        None,
        None,
    );

    let cfg = AppConfig {
        air_gapped: true,
        wasm_catalog_sources: vec![
            WasmCatalogSource {
                id: "local-ok".to_owned(),
                name: "Local Signed".to_owned(),
                source: WasmCatalogSourceKind::LocalPath {
                    path: local_dir.path().to_string_lossy().into_owned(),
                },
                enabled: true,
            },
            WasmCatalogSource {
                id: "local-tampered".to_owned(),
                name: "Tampered".to_owned(),
                source: WasmCatalogSourceKind::LocalPath {
                    path: tampered_dir.path().to_string_lossy().into_owned(),
                },
                enabled: true,
            },
            WasmCatalogSource {
                id: "local-unsigned".to_owned(),
                name: "Unsigned".to_owned(),
                source: WasmCatalogSourceKind::LocalPath {
                    path: unsigned_dir.path().to_string_lossy().into_owned(),
                },
                enabled: true,
            },
            WasmCatalogSource {
                id: "local-unpinned".to_owned(),
                name: "Unpinned".to_owned(),
                source: WasmCatalogSourceKind::LocalPath {
                    path: unpinned_dir.path().to_string_lossy().into_owned(),
                },
                enabled: true,
            },
            WasmCatalogSource {
                id: "remote-https".to_owned(),
                name: "Remote HTTPS".to_owned(),
                source: WasmCatalogSourceKind::HttpsUrl {
                    url: "https://extensions.example.com/catalog.json".to_owned(),
                },
                enabled: true,
            },
        ],
        ..AppConfig::default()
    };
    let backend = new_backend(home.path(), &cfg);

    // Pin trusted publisher key through CoreCommand.
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::AddTrustedWasmPublisherKey {
            label: "Acme Official".to_owned(),
            minisign_pubkey: trusted_pk.to_minisign_string(),
        },
    )
    .await;
    assert!(res.is_ok(), "pin key failed: {res:?}");
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::TrustedWasmPublisherKeysUpdated { keys } if keys.len() == 1
    )));

    // Local dir catalog succeeds EVEN WHEN `air_gapped == true`.
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::RefreshWasmCatalog {
            source_id: Some("local-ok".to_owned()),
        },
    )
    .await;
    assert!(
        res.is_ok(),
        "air-gapped local catalog should succeed: {res:?}"
    );
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::WasmCatalogRefreshed { catalogs }
            if catalogs.len() == 1 && catalogs[0].entries.len() == 1
    )));

    // HTTPS catalog strictly blocked by Air-Gapped mode!
    let (res, _) = exec_collect(
        &backend,
        CoreCommand::RefreshWasmCatalog {
            source_id: Some("remote-https".to_owned()),
        },
    )
    .await;
    let err = res.expect_err("HTTPS catalog must be blocked when air_gapped=true");
    assert_eq!(err.kind, ErrorKind::Forbidden, "unexpected err: {err:?}");

    let (res, _) = exec_collect(
        &backend,
        CoreCommand::InstallWasmFromCatalog(WasmCatalogInstallRequest {
            source_id: "remote-https".to_owned(),
            extension_id: "acme-owner".to_owned(),
            enable_after_install: false,
        }),
    )
    .await;
    let err = res.expect_err("HTTPS install must be blocked when air_gapped=true");
    assert_eq!(err.kind, ErrorKind::Forbidden, "unexpected err: {err:?}");

    // Unsigned, unpinned, and tampered catalogs ALL fail closed!
    for bad_id in ["local-unsigned", "local-unpinned"] {
        let (res, _) = exec_collect(
            &backend,
            CoreCommand::RefreshWasmCatalog {
                source_id: Some(bad_id.to_owned()),
            },
        )
        .await;
        assert!(res.is_err(), "{bad_id} must fail closed on refresh");
    }

    let (res, _) = exec_collect(
        &backend,
        CoreCommand::InstallWasmFromCatalog(WasmCatalogInstallRequest {
            source_id: "local-tampered".to_owned(),
            extension_id: "acme-owner".to_owned(),
            enable_after_install: true,
        }),
    )
    .await;
    assert!(res.is_err(), "tampered .wasm artifact must fail closed");
    assert!(
        !backend
            .paths()
            .config_dir
            .join("extensions/acme-owner")
            .exists(),
        "rejected tampered extension must not be installed"
    );

    // Valid signed local install succeeds.
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::InstallWasmFromCatalog(WasmCatalogInstallRequest {
            source_id: "local-ok".to_owned(),
            extension_id: "acme-owner".to_owned(),
            enable_after_install: true,
        }),
    )
    .await;
    assert!(res.is_ok(), "valid local install failed: {res:?}");
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::WasmExtensionsListed { extensions }
            if extensions.iter().any(|e| e.id == "acme-owner" && e.signature_verified)
    )));
}

// -----------------------------------------------------------------------------
// P2-2: Local Cloud Billing CSV Importer & OWASP Neutralized Export
// -----------------------------------------------------------------------------

#[tokio::test]
async fn p2_2_billing_csv_import_sqlite_reconcile_and_formula_neutralized_export() {
    let home = tempfile::tempdir().unwrap();
    let csv_dir = tempfile::tempdir().unwrap();
    let cfg = AppConfig {
        air_gapped: true,
        ..AppConfig::default()
    };
    let backend = new_backend(home.path(), &cfg);

    let aws_cur = "\
lineItem/UsageStartDate,lineItem/UsageEndDate,lineItem/UnblendedCost,lineItem/NetUnblendedCost,lineItem/UsageAmount,product/region,product/instanceType,lineItem/UsageType,resource_tags
2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,24.00,18.00,10.0,us-east-1,m6i.large,BoxUsage:m6i.large,\"{\"\"user:namespace\"\":\"\"=cmd|'/C calc'!A0\"\",\"\"aws:eks:cluster-name\"\":\"\"prod-us\"\"}\"
2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,10.00,6.50,5.0,us-east-1,c6i.large,SpotUsage:c6i.large,\"{\"\"namespace\"\":\"\"payments\"\"}\"
2026-12-01T00:00:00Z,2026-12-02T00:00:00Z,3.25,3.25,2.0,us-west-2,r6i.large,BoxUsage:r6i.large,{}
";
    let csv_path = csv_dir.path().join("aws-cur.csv");
    fs::write(&csv_path, aws_cur).unwrap();

    // 1. Import offline (air_gapped = true)
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::ImportCloudBillingCsv(BillingCsvImportRequest {
            file_path: csv_path.to_string_lossy().into_owned(),
            provider_hint: BillingProviderKind::AutoDetect,
            label: Some("Dec AWS CUR".to_owned()),
            cluster_id: None,
        }),
    )
    .await;
    assert!(res.is_ok(), "billing import failed: {res:?}");

    let report = events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::BillingReconciliationReady(r) => Some((**r).clone()),
            _ => None,
        })
        .expect("expected BillingReconciliationReady event");

    assert_eq!(report.summary.provider, BillingProviderKind::AwsCur);
    assert_eq!(report.summary.total_rows_parsed, 3);
    assert!(report.summary.untagged_or_orphan_usd > 0.0);
    assert!(
        report
            .effective_rates
            .iter()
            .any(|r| r.capacity_type == BillingCapacityType::Spot)
    );
    let import_id = report.summary.import_id.clone();

    // 2. Verify SQLite persistence via ListBillingImports & ReconcileBillingImport
    let (res, events) = exec_collect(&backend, CoreCommand::ListBillingImports).await;
    assert!(res.is_ok(), "list billing imports failed: {res:?}");
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::BillingImportsListed { imports }
            if imports.iter().any(|i| i.import_id == import_id && i.label == "Dec AWS CUR")
    )));

    let (res, events) = exec_collect(
        &backend,
        CoreCommand::ReconcileBillingImport {
            import_id: import_id.clone(),
            cluster_id: None,
        },
    )
    .await;
    assert!(res.is_ok(), "reconcile billing import failed: {res:?}");
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, CoreEvent::BillingReconciliationReady(_)))
    );

    // 3. Export CSV and verify OWASP formula-injection neutralization!
    let export_path = csv_dir.path().join("reconciled-export.csv");
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::ExportBillingReconciliationCsv {
            report: Box::new(report),
            output_path: export_path.to_string_lossy().into_owned(),
        },
    )
    .await;
    assert!(res.is_ok(), "export CSV failed: {res:?}");
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::BillingReconciliationExported { bytes_written, .. } if *bytes_written > 0
    )));
    let exported_csv = fs::read_to_string(&export_path).unwrap();
    assert!(
        exported_csv.contains("'=cmd|'/C calc'!A0"),
        "expected formula-leading namespace cell to be neutralized with leading apostrophe, got:\n{exported_csv}"
    );

    // 4. Delete persisted import
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::DeleteBillingImport {
            import_id: import_id.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "delete billing import failed: {res:?}");
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::BillingImportsListed { imports } if imports.is_empty()
    )));
}

// -----------------------------------------------------------------------------
// P2-3: `.clustivo-case` Secret Stripping, AEAD Fail-Closed & Replay Forced RO
// -----------------------------------------------------------------------------

#[tokio::test]
async fn p2_3_incident_case_strips_secrets_scrubs_inline_and_blocks_all_replay_mutations() {
    let home = tempfile::tempdir().unwrap();
    let case_dir = tempfile::tempdir().unwrap();
    // Explicitly disable global_read_only to prove replay:* is unconditionally forced RO!
    let cfg = AppConfig {
        global_read_only: false,
        ..AppConfig::default()
    };
    let backend = new_backend(home.path(), &cfg);

    let secret_canary = "SUPER_SECRET_DB_PASSWORD_XYZ_9988";
    let bearer_canary = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.SECRET_PAYLOAD.SIG";
    let pem_canary =
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----";
    let passphrase_str = "correct-horse-battery-staple-42";

    let cluster_id = ClusterId::new("dev-local");
    let pk = pod_kind();
    let sk = secret_kind();

    let mut resources_by_kind = BTreeMap::new();
    resources_by_kind.insert(
        pk.canonical_key(),
        Arc::new(vec![ResourceRecord {
            key: ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: pk.clone(),
                namespace: Some("payments".to_owned()),
                name: "checkout-0".to_owned(),
                uid: ResourceUid::new("pod-uid-1"),
            },
            status_phase: "CrashLoopBackOff".to_owned(),
            summary_json: Some(Arc::new(serde_json::json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "checkout-0",
                    "namespace": "payments",
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration": format!(
                            "{{\"token\":\"Bearer {bearer_canary}\",\"pem\":\"{pem_canary}\"}}"
                        )
                    }
                },
                "spec": {
                    "containers": [{
                        "name": "app",
                        "image": "ghcr.io/acme/checkout:1.0.0",
                        "env": [{
                            "name": "DB_PASSWORD",
                            "value": secret_canary
                        }]
                    }]
                },
                "status": {
                    "phase": "CrashLoopBackOff"
                }
            }))),
            ..ResourceRecord::default()
        }]),
    );
    resources_by_kind.insert(
        sk.canonical_key(),
        Arc::new(vec![ResourceRecord {
            key: ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: sk.clone(),
                namespace: Some("payments".to_owned()),
                name: "db-credentials".to_owned(),
                uid: ResourceUid::new("secret-uid-1"),
            },
            status_phase: "Opaque".to_owned(),
            summary_json: Some(Arc::new(serde_json::json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "db-credentials",
                    "namespace": "payments"
                },
                "data": {
                    "password": "U1VQRVJfU0VDUkVUX0RCX1BBU1NXT1JEX1hZWl85OTg4"
                }
            }))),
            ..ResourceRecord::default()
        }]),
    );

    let snapshot = ClusterSnapshot {
        cluster_id: cluster_id.clone(),
        cluster_name: "dev-local".to_owned(),
        connection_state: ClusterConnectionState::Connected,
        read_only: false,
        namespaces: vec!["payments".to_owned()],
        discovered_kinds: vec![pk.clone(), sk.clone()],
        resources_by_kind,
        captured_at_epoch_ms: 1_766_840_000_000,
        ..ClusterSnapshot::default()
    };

    // Directly assert zero Secrets + zero canaries in built bundle JSON!
    let sanitized = build_sanitized_case_bundle(&CaseBundleBuildInput {
        case_id: "case-sec-1",
        title: "Checkout crash",
        notes: &format!("Saw token Bearer {bearer_canary} and key {pem_canary}"),
        source_cluster_id: &cluster_id,
        source_cluster_name: "dev-local",
        namespace_scope: None,
        clustivo_version: env!("CARGO_PKG_VERSION"),
        exported_at_epoch_ms: 1_766_840_000_000,
        snapshot: &snapshot,
        include_rca: true,
        include_webhooks: true,
        include_helm_drift: true,
        include_logs: true,
        helm_live_drift: &[],
        log_excerpts: &[],
        rca_dossier: None,
        webhook_audit: None,
    })
    .unwrap();
    assert_eq!(sanitized.redaction_report.stripped_secret_objects, 1);
    assert!(sanitized.redaction_report.secrets_excluded);
    assert!(sanitized.snapshot.read_only);
    let sanitized_json = serde_json::to_string(&sanitized).unwrap();
    assert!(
        sanitized
            .snapshot
            .resources_by_kind
            .values()
            .flat_map(|v| v.iter())
            .all(|rec| !rec.key.kind.kind.eq_ignore_ascii_case("Secret"))
    );
    assert!(!sanitized_json.contains("db-credentials"));
    assert!(!sanitized_json.contains("secret-uid-1"));
    assert!(!sanitized_json.contains("U1VQRVJfU0VDUkVUX0RCX1BBU1NXT1JEX1hZWl85OTg4"));
    assert!(!sanitized_json.contains(secret_canary));
    assert!(!sanitized_json.contains(bearer_canary));
    assert!(!sanitized_json.contains("MIIEvQIBADANBgkqhkiG9w0"));

    // Seed backend snapshot via ExportIncidentCase path (populate snapshot shard using mock?
    // RealCoreBackend::snapshot_shard is crate-private; write a sealed bundle via platform directly
    // and open via CoreCommand::OpenIncidentCase + also exercise ExportIncidentCase!)
    let case_path = case_dir.path().join("incident.clustivo-case");
    let export_cmd = CoreCommand::ExportIncidentCase(Box::new(ExportIncidentCaseRequest {
        cluster_id: cluster_id.clone(),
        title: "Checkout outage".to_owned(),
        notes: format!("DB_PASSWORD={secret_canary} Bearer {bearer_canary}"),
        namespace: None,
        output_path: case_path.to_string_lossy().into_owned(),
        passphrase: RedactedSecret::new(passphrase_str),
        include_rca: true,
        include_webhooks: true,
        include_helm_drift: false,
        include_logs: true,
    }));
    // Debug formatting must redact passphrase!
    let export_debug = format!("{export_cmd:?}");
    assert!(!export_debug.contains(passphrase_str));
    assert!(export_debug.contains("[REDACTED]"));

    let (res, events) = exec_collect(&backend, export_cmd).await;
    assert!(res.is_ok(), "ExportIncidentCase failed: {res:?}");
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, CoreEvent::IncidentCaseExported { .. }))
    );

    // Verify encrypted on-disk file doesn't contain plaintext canaries and fails with wrong passphrase.
    let encrypted_bytes = fs::read(&case_path).unwrap();
    let raw_str = String::from_utf8_lossy(&encrypted_bytes);
    assert!(!raw_str.contains(secret_canary));
    assert!(!raw_str.contains(bearer_canary));
    let wrong_err = open_case_bundle_bytes(
        &encrypted_bytes,
        &RedactedSecret::new("definitely-wrong-passphrase"),
    )
    .expect_err("wrong passphrase must fail closed");
    assert_eq!(wrong_err.kind, ErrorKind::Auth);

    let (res, _) = exec_collect(
        &backend,
        CoreCommand::OpenIncidentCase {
            file_path: case_path.to_string_lossy().into_owned(),
            passphrase: RedactedSecret::new("wrong-passphrase-12345"),
        },
    )
    .await;
    assert_eq!(
        res.expect_err("OpenIncidentCase with wrong passphrase must fail")
            .kind,
        ErrorKind::Auth
    );

    // Now write our Secret-bearing sanitized bundle to disk and open via CoreCommand!
    let rich_case_path = case_dir.path().join("rich.clustivo-case");
    clustivo_platform::write_case_bundle_file(
        &rich_case_path,
        &sanitized,
        &RedactedSecret::new(passphrase_str),
    )
    .unwrap();
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::OpenIncidentCase {
            file_path: rich_case_path.to_string_lossy().into_owned(),
            passphrase: RedactedSecret::new(passphrase_str),
        },
    )
    .await;
    assert!(res.is_ok(), "OpenIncidentCase failed: {res:?}");

    let opened = events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::IncidentCaseOpened(s) => Some((**s).clone()),
            _ => None,
        })
        .expect("expected IncidentCaseOpened event");
    let replay_cid = opened.replay_cluster_id.clone();
    assert!(SafetyGuard::is_replay_cluster_id(&replay_cid));
    assert!(SafetyGuard::is_effective_read_only(&replay_cid, &cfg));
    assert_eq!(opened.redaction_report.stripped_secret_objects, 1);

    // Strictly verify SafetyGuard blocks ALL mutations, OpenTerminal, BreakGlass,
    // SetSessionImpersonation, and DryRunApplyYaml on `replay:*`!
    let pod_key = ObjectKey {
        cluster_id: replay_cid.clone(),
        kind: pk.clone(),
        namespace: Some("payments".to_owned()),
        name: "checkout-0".to_owned(),
        uid: ResourceUid::new("pod-uid-1"),
    };
    let blocked_commands = vec![
        CoreCommand::DeleteResource {
            key: pod_key.clone(),
            force: false,
            confirmation_name: Some(replay_cid.0.clone()),
        },
        CoreCommand::ApplyYaml {
            cluster_id: replay_cid.clone(),
            yaml: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n".to_owned(),
            force_conflicts: false,
            confirmation_name: Some(replay_cid.0.clone()),
        },
        CoreCommand::DryRunApplyYaml {
            cluster_id: replay_cid.clone(),
            yaml: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n".to_owned(),
        },
        CoreCommand::OpenTerminal {
            session_id: clustivo_types::TerminalSessionId::new("t1"),
            target: TerminalTarget::PodExec {
                cluster_id: replay_cid.clone(),
                namespace: "payments".to_owned(),
                pod: "checkout-0".to_owned(),
                container: "app".to_owned(),
                command: vec!["/bin/sh".to_owned()],
            },
            size: clustivo_types::TerminalSize { cols: 80, rows: 24 },
        },
        CoreCommand::UnlockClusterTemporarily {
            cluster_id: replay_cid.clone(),
            confirmation_name: replay_cid.0.clone(),
            duration: BreakGlassDuration::Minutes15,
            reason: None,
        },
        CoreCommand::SetSessionImpersonation {
            cluster_id: replay_cid.clone(),
            spec: ImpersonationSpec {
                user: "viewer".to_owned(),
                groups: Vec::new(),
                uid: None,
                extra: BTreeMap::new(),
                allow_mutations: false,
            },
        },
        CoreCommand::RevealSecret {
            key: ObjectKey {
                cluster_id: replay_cid.clone(),
                kind: sk,
                namespace: Some("payments".to_owned()),
                name: "db-credentials".to_owned(),
                uid: ResourceUid::new("secret-uid-1"),
            },
        },
    ];
    for cmd in blocked_commands {
        let label = format!("{cmd:?}");
        let (res, _) = exec_collect(&backend, cmd).await;
        let err = match res {
            Ok(()) => panic!("expected ReadOnlyBlocked for {label}"),
            Err(err) => err,
        };
        assert_eq!(
            err.kind,
            ErrorKind::ReadOnlyBlocked,
            "expected ReadOnlyBlocked for {label}, got {err:?}"
        );
    }

    // Read-only replay operations MUST succeed offline!
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::FetchResourceFull {
            key: pod_key,
            strip_managed_fields: true,
        },
    )
    .await;
    assert!(
        res.is_ok(),
        "replay FetchResourceFull should succeed: {res:?}"
    );
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, CoreEvent::ResourceFullLoaded { .. }))
    );

    let (res, events) = exec_collect(
        &backend,
        CoreCommand::StartLogStream(Box::new(LogStreamSpec {
            stream_id: LogStreamId::new("replay-log-1"),
            cluster_id: replay_cid.clone(),
            namespace: "payments".to_owned(),
            target: LogTarget::Pod {
                name: "checkout-0".to_owned(),
                container: None,
            },
            follow: false,
            previous: false,
            timestamps: false,
            tail_lines: Some(50),
            since_seconds: None,
            max_concurrent_streams: 1,
            include_init_containers: false,
            watch_rollout: false,
            additional_namespaces: Vec::new(),
            additional_cluster_ids: Vec::new(),
        })),
    )
    .await;
    assert!(
        res.is_ok(),
        "replay StartLogStream should serve logs: {res:?}"
    );
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, CoreEvent::IncidentCaseLogsLoaded { .. }))
    );

    // Verify ReloadKubeconfigs includes the mounted replay cluster as read_only = true!
    let (res, events) = exec_collect(&backend, CoreCommand::ReloadKubeconfigs).await;
    assert!(res.is_ok());
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::CatalogUpdated(entries)
            if entries.iter().any(|e| e.cluster_id == replay_cid && e.read_only)
    )));

    // Cleanly unmount replay bundle.
    let (res, events) = exec_collect(
        &backend,
        CoreCommand::CloseIncidentCase {
            replay_cluster_id: replay_cid.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "CloseIncidentCase failed: {res:?}");
    assert!(events.iter().any(|ev| matches!(
        ev,
        CoreEvent::IncidentCaseClosed { replay_cluster_id } if replay_cluster_id == &replay_cid
    )));
    assert!(!backend.replay_store().is_open(&replay_cid));
}

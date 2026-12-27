//! Integration tests for P2 Layer 0.5 platform primitives:
//! - Encrypted offline `.clustivo-case` bundles (`age` scrypt + ChaCha20-Poly1305)
//! - Bounded non-symlink local file reads (`read_bounded_local_file`)
//! - Additive `billing_imports` SQLite CRUD keeping `LATEST_SCHEMA_VERSION = 4`

use std::fs;
use std::io::Write;
use std::sync::Arc;

use age::secrecy::SecretString;
use clustivo_platform::{
    LATEST_SCHEMA_VERSION, LocalStore, MAX_CASE_UNCOMPRESSED_BYTES, StandardPaths,
    open_case_bundle_bytes, read_bounded_local_file, read_case_bundle_file, seal_case_bundle_bytes,
    write_case_bundle_file,
};
use clustivo_types::{
    BillingCapacityType, BillingEffectiveRate, BillingImportSummary,
    BillingNamespaceReconciliationRow, BillingOrphanSpendEntry, BillingProviderKind,
    BillingReconciliationReport, CASE_BUNDLE_FORMAT_MAGIC, CASE_BUNDLE_SCHEMA_VERSION,
    CaseRedactionReport, ClusterConnectionState, ClusterId, ClusterSnapshot, CostAttributionSource,
    ErrorKind, IncidentCaseBundle, ObjectKey, RedactedSecret, ResourceKindRef, ResourceRecord,
};
use flate2::Compression;
use flate2::write::GzEncoder;

fn sample_bundle() -> IncidentCaseBundle {
    IncidentCaseBundle {
        format_magic: CASE_BUNDLE_FORMAT_MAGIC.to_owned(),
        schema_version: CASE_BUNDLE_SCHEMA_VERSION,
        case_id: "case-test-001".to_owned(),
        title: "Checkout 503 outage".to_owned(),
        notes: "Redacted triage snapshot for offline replay".to_owned(),
        clustivo_version: "0.1.0".to_owned(),
        exported_at_epoch_ms: 1_735_300_000_000,
        source_cluster_id: ClusterId::from("prod-us-east-1"),
        source_cluster_name: "prod-us-east-1".to_owned(),
        namespace_scope: Some("checkout".to_owned()),
        redaction_report: CaseRedactionReport {
            stripped_secret_objects: 3,
            redacted_text_matches: 12,
            secrets_excluded: true,
        },
        snapshot: ClusterSnapshot {
            cluster_id: ClusterId::from("prod-us-east-1"),
            cluster_name: "prod-us-east-1".to_owned(),
            server_version: Some("v1.34.1".to_owned()),
            connection_state: ClusterConnectionState::Connected,
            read_only: true,
            namespaces: vec!["checkout".to_owned()],
            discovered_kinds: Vec::new(),
            resources_by_kind: Default::default(),
            control_plane: None,
            captured_at_epoch_ms: 1_735_300_000_000,
        },
        ..IncidentCaseBundle::default()
    }
}

#[allow(clippy::unwrap_used)]
fn encrypt_raw_gzip_with_low_work_factor(raw_payload: &[u8], passphrase: &str) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(raw_payload).unwrap();
    let compressed = gz.finish().unwrap();

    let mut recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
    recipient.set_work_factor(10);
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .unwrap();
    let mut encrypted = Vec::new();
    let mut writer = encryptor.wrap_output(&mut encrypted).unwrap();
    writer.write_all(&compressed).unwrap();
    writer.finish().unwrap();
    encrypted
}

#[test]
fn case_bundle_roundtrip_wrong_passphrase_tamper_and_truncation() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle_path = tmp.path().join("incident.clustivo-case");
    let bundle = sample_bundle();
    let good_pass = RedactedSecret::new("correct-horse-battery-staple");
    let wrong_pass = RedactedSecret::new("wrong-horse-battery-staple");

    let written = write_case_bundle_file(&bundle_path, &bundle, &good_pass).unwrap();
    assert!(written > 0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&bundle_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "case bundle must be written with 0600 perms");
    }

    let reopened = read_case_bundle_file(&bundle_path, &good_pass).unwrap();
    assert_eq!(reopened, bundle);
    assert!(reopened.snapshot.read_only);

    // Wrong passphrase must fail closed with Auth error.
    let err = read_case_bundle_file(&bundle_path, &wrong_pass)
        .expect_err("wrong passphrase must fail closed");
    assert_eq!(err.kind, ErrorKind::Auth);

    // Empty passphrase must fail closed on decrypt.
    let err = read_case_bundle_file(&bundle_path, &RedactedSecret::new(""))
        .expect_err("empty passphrase must fail closed on open");
    assert_eq!(err.kind, ErrorKind::Auth);

    // Single-bit tamper inside ciphertext body must fail closed.
    let raw = fs::read(&bundle_path).unwrap();
    let mut tampered = raw.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let err = open_case_bundle_bytes(&tampered, &good_pass)
        .expect_err("tampered ciphertext must fail closed");
    assert_eq!(err.kind, ErrorKind::Auth);

    // Truncated ciphertext must fail closed.
    let truncated = &raw[..raw.len() / 2];
    let err = open_case_bundle_bytes(truncated, &good_pass)
        .expect_err("truncated ciphertext must fail closed");
    assert!(matches!(err.kind, ErrorKind::Auth | ErrorKind::Validation));
}

#[test]
fn case_bundle_rejects_empty_passphrase_and_unsafe_bundles_on_seal() {
    let bundle = sample_bundle();

    let err = seal_case_bundle_bytes(&bundle, &RedactedSecret::new(""))
        .expect_err("empty passphrase must be rejected");
    assert_eq!(err.kind, ErrorKind::Validation);

    let err = seal_case_bundle_bytes(&bundle, &RedactedSecret::new("short"))
        .expect_err("short passphrase must be rejected");
    assert_eq!(err.kind, ErrorKind::Validation);

    let mut unredacted = bundle.clone();
    unredacted.redaction_report.secrets_excluded = false;
    let err = seal_case_bundle_bytes(&unredacted, &RedactedSecret::new("valid-passphrase-123"))
        .expect_err("secrets_excluded=false must fail closed");
    assert_eq!(err.kind, ErrorKind::Validation);

    let mut writable = bundle.clone();
    writable.snapshot.read_only = false;
    let err = seal_case_bundle_bytes(&writable, &RedactedSecret::new("valid-passphrase-123"))
        .expect_err("writable snapshot must fail closed");
    assert_eq!(err.kind, ErrorKind::Validation);

    let mut with_secret = bundle;
    with_secret.snapshot.resources_by_kind.insert(
        "/v1/Secret".to_owned(),
        Arc::new(vec![ResourceRecord {
            key: ObjectKey {
                kind: ResourceKindRef {
                    kind: "Secret".to_owned(),
                    plural: "secrets".to_owned(),
                    ..ResourceKindRef::default()
                },
                name: "db-creds".to_owned(),
                ..ObjectKey::default()
            },
            ..ResourceRecord::default()
        }]),
    );
    let err = seal_case_bundle_bytes(&with_secret, &RedactedSecret::new("valid-passphrase-123"))
        .expect_err("bundle containing Secret object must fail closed");
    assert_eq!(err.kind, ErrorKind::Validation);
}

#[test]
fn case_bundle_rejects_invalid_magic_schema_and_zip_bomb() {
    let pass_str = "zip-bomb-test-pass";
    let pass = RedactedSecret::new(pass_str);

    // Invalid format magic.
    let mut bad_magic = sample_bundle();
    bad_magic.format_magic = "NOT_A_CASE".to_owned();
    let enc =
        encrypt_raw_gzip_with_low_work_factor(&serde_json::to_vec(&bad_magic).unwrap(), pass_str);
    let err = open_case_bundle_bytes(&enc, &pass).expect_err("invalid magic must fail closed");
    assert_eq!(err.kind, ErrorKind::Validation);

    // Unsupported schema version.
    let mut bad_schema = sample_bundle();
    bad_schema.schema_version = CASE_BUNDLE_SCHEMA_VERSION + 99;
    let enc =
        encrypt_raw_gzip_with_low_work_factor(&serde_json::to_vec(&bad_schema).unwrap(), pass_str);
    let err = open_case_bundle_bytes(&enc, &pass).expect_err("unsupported schema must fail closed");
    assert_eq!(err.kind, ErrorKind::Validation);

    // Zip-bomb: 65 MiB of zeroes compresses to ~65 KiB, easily under 32 MiB encrypted cap
    // but exceeds MAX_CASE_UNCOMPRESSED_BYTES (64 MiB).
    let oversized_json = vec![b' '; MAX_CASE_UNCOMPRESSED_BYTES + 1024];
    let enc_bomb = encrypt_raw_gzip_with_low_work_factor(&oversized_json, pass_str);
    assert!(enc_bomb.len() < 1024 * 1024);
    let err =
        open_case_bundle_bytes(&enc_bomb, &pass).expect_err("zip-bomb payload must be rejected");
    assert_eq!(err.kind, ErrorKind::Validation);
}

#[test]
fn case_bundle_forces_read_only_even_if_payload_sets_false() {
    let pass_str = "force-ro-test-pass";
    let pass = RedactedSecret::new(pass_str);
    let mut bundle = sample_bundle();
    bundle.snapshot.read_only = false;
    let enc =
        encrypt_raw_gzip_with_low_work_factor(&serde_json::to_vec(&bundle).unwrap(), pass_str);
    let opened = open_case_bundle_bytes(&enc, &pass).unwrap();
    assert!(
        opened.snapshot.read_only,
        "opened case bundle snapshot must always be forced read_only"
    );
}

#[test]
fn read_bounded_local_file_enforces_size_dir_and_symlink_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let regular = tmp.path().join("billing.csv");
    fs::write(&regular, b"col1,col2\n1,2\n").unwrap();

    assert_eq!(
        read_bounded_local_file(&regular, 64).unwrap(),
        b"col1,col2\n1,2\n"
    );

    let err = read_bounded_local_file(&regular, 5).expect_err("oversized file must be rejected");
    assert_eq!(err.kind, ErrorKind::Validation);

    let err = read_bounded_local_file(tmp.path(), 1024).expect_err("directory must be rejected");
    assert_eq!(err.kind, ErrorKind::Validation);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = tmp.path().join("billing-link.csv");
        symlink(&regular, &link).unwrap();
        let err = read_bounded_local_file(&link, 1024).expect_err("symlink must be rejected");
        assert_eq!(err.kind, ErrorKind::Validation);

        let err = read_case_bundle_file(&link, &RedactedSecret::new("any-passphrase-here"))
            .expect_err("case bundle symlink read must be rejected");
        assert_eq!(err.kind, ErrorKind::Validation);
    }
}

#[test]
fn billing_imports_sqlite_crud_roundtrip_keeps_schema_v4() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let store = LocalStore::open(&paths).unwrap();
    assert_eq!(LATEST_SCHEMA_VERSION, 4);

    let report_a = BillingReconciliationReport {
        summary: BillingImportSummary {
            import_id: "imp-001".to_owned(),
            label: "January AWS CUR".to_owned(),
            provider: BillingProviderKind::AwsCur,
            source_filename: "jan-cur.csv".to_owned(),
            currency: "USD".to_owned(),
            period_start: Some("2026-01-01".to_owned()),
            period_end: Some("2026-01-31".to_owned()),
            total_rows_parsed: 1200,
            skipped_rows: 2,
            total_billed_usd: 4520.50,
            tagged_billed_usd: 4100.25,
            untagged_or_orphan_usd: 420.25,
            imported_at_epoch_ms: 1_738_000_000_000,
        },
        cluster_id: Some(ClusterId::from("prod-us-east-1")),
        effective_rates: vec![BillingEffectiveRate {
            provider: BillingProviderKind::AwsCur,
            region: "us-east-1".to_owned(),
            instance_type: "m7i.large".to_owned(),
            capacity_type: BillingCapacityType::OnDemand,
            effective_hourly_usd: 0.082,
            list_hourly_usd: Some(0.1008),
            effective_discount_pct: Some(18.65),
            total_usage_hours: 720.0,
            total_billed_usd: 59.04,
            row_count: 720,
        }],
        namespace_rows: vec![BillingNamespaceReconciliationRow {
            cluster_match: Some("prod-us-east-1".to_owned()),
            namespace: "checkout".to_owned(),
            billed_usd: 2500.0,
            estimated_usd: 2300.0,
            variance_usd: 200.0,
            variance_pct: Some(8.7),
            attribution_source: CostAttributionSource::ReconciledLocalCsv,
            matched_in_cluster: true,
            row_count: 500,
        }],
        orphan_spend: vec![BillingOrphanSpendEntry {
            reason: "untagged".to_owned(),
            service_or_sku: "AmazonEC2".to_owned(),
            region: "us-east-1".to_owned(),
            instance_type: Some("c6i.xlarge".to_owned()),
            billed_usd: 420.25,
            pct_of_total: 9.3,
            row_count: 42,
        }],
        calibrated_pricing: None,
        warnings: vec!["2 malformed rows skipped".to_owned()],
    };

    let mut report_b = report_a.clone();
    report_b.summary.import_id = "imp-002".to_owned();
    report_b.summary.label = "February GCP Export".to_owned();
    report_b.summary.provider = BillingProviderKind::GcpBilling;
    report_b.summary.imported_at_epoch_ms = 1_740_000_000_000;

    store.save_billing_import(&report_a).unwrap();
    store.save_billing_import(&report_b).unwrap();

    // Newest-first listing.
    let listed = store.list_billing_imports().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].import_id, "imp-002");
    assert_eq!(listed[0].provider, BillingProviderKind::GcpBilling);
    assert_eq!(listed[1].import_id, "imp-001");
    assert_eq!(listed[1].provider, BillingProviderKind::AwsCur);

    // Load full report round-trip.
    let loaded = store
        .load_billing_import_report("imp-001")
        .unwrap()
        .expect("imp-001 should exist");
    assert_eq!(loaded, report_a);
    assert!(
        store
            .load_billing_import_report("missing-id")
            .unwrap()
            .is_none()
    );

    // Delete round-trip.
    assert!(store.delete_billing_import("imp-001").unwrap());
    assert!(!store.delete_billing_import("imp-001").unwrap());
    let remaining = store.list_billing_imports().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].import_id, "imp-002");
}

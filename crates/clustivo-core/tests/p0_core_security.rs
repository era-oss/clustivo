#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use clustivo_analysis::build_environment_compare_matrix;
use clustivo_core::daemon::is_idempotent_retryable_command;
use clustivo_core::mock_seed::b64_encode;
use clustivo_core::{CoreBackend, RealCoreBackend, SafetyGuard};
use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_platform::{MockKeychainBackend, StandardPaths, save_config_atomic};
use clustivo_types::{
    AppConfig, BreakGlassDuration, ClusterEnvironment, ClusterId, ClusterSnapshot,
    ClusterUserSettings, CompareEnvironmentTarget, CoreCommand, CoreEvent, ErrorKind,
    ImageInspectSource, ImpersonationSpec, MultiClusterCompareSpec, ObjectKey, RcaExportFormat,
    RcaPlaybookKind, RcaPlaybookRequest, ResourceCategory, ResourceKindRef, ResourceRecord,
    ResourceUid,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Minimal ustar tar writer so `p0_core_security.rs` creates real `.tar` archives without adding
/// `tar` to `clustivo-core/Cargo.toml`.
fn push_tar_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    // mode: 0644
    header[100..108].copy_from_slice(b"0000644\0");
    // uid/gid: 0
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    // size in octal
    let size_str = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_str.as_bytes());
    // mtime
    header[136..148].copy_from_slice(b"00000000000\0");
    // checksum placeholder (8 spaces)
    header[148..156].copy_from_slice(b"        ");
    // typeflag '0' (regular file)
    header[156] = b'0';
    // ustar magic & version
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let chksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chksum_str = format!("{chksum:06o}\0 ");
    header[148..156].copy_from_slice(chksum_str.as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn finish_tar(mut out: Vec<u8>) -> Vec<u8> {
    out.resize(out.len() + 1024, 0);
    out
}

fn build_synthetic_docker_save_tar(dest: &Path) {
    let mut layer1 = Vec::new();
    push_tar_entry(&mut layer1, "app/server.bin", &vec![0xAB; 2048]);
    push_tar_entry(&mut layer1, "tmp/cache.bin", &vec![0xCD; 4096]);
    let layer1 = finish_tar(layer1);

    let mut layer2 = Vec::new();
    push_tar_entry(&mut layer2, "tmp/.wh.cache.bin", b"");
    push_tar_entry(&mut layer2, "app/config.yaml", b"mode: prod\n");
    let layer2 = finish_tar(layer2);

    let config_json = json!({
        "os": "linux",
        "architecture": "amd64",
        "config": {
            "User": "0",
            "Env": [
                "APP_MODE=prod",
                "API_TOKEN=sk-super-secret-env-value-123456"
            ],
            "ExposedPorts": { "8080/tcp": {} },
            "Cmd": ["/app/server.bin"]
        },
        "history": [
            { "created_by": "ADD app and cache" },
            { "created_by": "RUN rm -f /tmp/cache.bin && add config" }
        ],
        "rootfs": {
            "type": "layers",
            "diff_ids": [
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "sha256:2222222222222222222222222222222222222222222222222222222222222222"
            ]
        }
    });
    let manifest_json = json!([
        {
            "Config": "config.json",
            "RepoTags": ["registry.internal/demo/app:1.0.0"],
            "Layers": ["layer1.tar", "layer2.tar"]
        }
    ]);

    let mut archive = Vec::new();
    push_tar_entry(
        &mut archive,
        "manifest.json",
        serde_json::to_vec(&manifest_json).unwrap().as_slice(),
    );
    push_tar_entry(
        &mut archive,
        "config.json",
        serde_json::to_vec(&config_json).unwrap().as_slice(),
    );
    push_tar_entry(&mut archive, "layer1.tar", &layer1);
    push_tar_entry(&mut archive, "layer2.tar", &layer2);
    std::fs::write(dest, finish_tar(archive)).unwrap();
}

fn make_backend(tmp: &Path, cfg: &AppConfig) -> Arc<RealCoreBackend> {
    let paths = StandardPaths::for_home(tmp.to_path_buf());
    save_config_atomic(&paths, cfg).unwrap();
    Arc::new(RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap())
}

async fn run_cmd(
    backend: &RealCoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, clustivo_types::AppError> {
    let (tx, mut rx) = mpsc::channel(128);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    res.map(|()| events)
}

fn find_connected_cluster_id(events: &[CoreEvent]) -> ClusterId {
    for ev in events {
        if let CoreEvent::CatalogUpdated(entries) = ev
            && let Some(first) = entries.first()
        {
            return first.cluster_id.clone();
        }
    }
    panic!("expected CatalogUpdated with at least one cluster");
}

#[tokio::test]
async fn p0_1_impersonation_forces_read_only_audits_and_clears() {
    let tmp = tempfile::tempdir().unwrap();
    let server = FakeKubeServer::start().await.unwrap();
    server.set_impersonate_ssar_allowed(Some(true));
    let kc_path = tmp.path().join("kubeconfig.yaml");
    server.write_kubeconfig(&kc_path, "dev-local").unwrap();

    let mut cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        global_read_only: false,
        ..AppConfig::default()
    };
    let backend = make_backend(tmp.path(), &cfg);

    let catalog_events = run_cmd(&backend, CoreCommand::ReloadKubeconfigs)
        .await
        .unwrap();
    let cid = find_connected_cluster_id(&catalog_events);

    // Ensure cluster is explicitly marked Development & writable.
    cfg.cluster_overrides.insert(
        cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    run_cmd(&backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .unwrap();
    run_cmd(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
    )
    .await
    .unwrap();

    // Activate read-only impersonation (default `allow_mutations == false`).
    let ro_spec = ImpersonationSpec::service_account("ci", "readonly");
    let expected_label = ro_spec.display_summary();
    let imp_events = run_cmd(
        &backend,
        CoreCommand::SetSessionImpersonation {
            cluster_id: cid.clone(),
            spec: ro_spec,
        },
    )
    .await
    .unwrap();
    assert!(imp_events.iter().any(|e| matches!(
        e,
        CoreEvent::SessionImpersonationUpdated(st) if st.forced_read_only && st.spec.is_some()
    )));
    assert!(backend.impersonation().is_forcing_read_only(&cid));

    // Even an active Break-Glass unlock MUST NOT bypass forced read-only impersonation!
    backend
        .break_glass()
        .unlock(
            &cid,
            "dev-local",
            "dev-local",
            BreakGlassDuration::Minutes15,
            Some("testing".to_owned()),
            &cfg,
            1_000,
        )
        .unwrap();

    let deploy_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::deployment(),
        namespace: Some("default".to_owned()),
        name: "api".to_owned(),
        uid: ResourceUid::new("uid-api"),
    };
    let scale_err = run_cmd(
        &backend,
        CoreCommand::ScaleWorkload {
            key: deploy_key.clone(),
            replicas: 3,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(scale_err.kind, ErrorKind::ReadOnlyBlocked);

    // SQLite audit log MUST record the blocked mutation WITH `impersonated_as`.
    let entries = backend.list_audit_entries(Some(&cid), 20).unwrap();
    let blocked = entries
        .iter()
        .find(|e| e.action == "scale_workload" && e.diff_summary.contains("BLOCKED:"))
        .expect("expected blocked scale_workload audit entry");
    assert_eq!(
        blocked.impersonated_as.as_deref(),
        Some(expected_label.as_str())
    );

    // Clearing impersonation restores normal access & clears in-memory state.
    let clear_events = run_cmd(
        &backend,
        CoreCommand::ClearSessionImpersonation {
            cluster_id: cid.clone(),
        },
    )
    .await
    .unwrap();
    assert!(clear_events.iter().any(|e| matches!(
        e,
        CoreEvent::SessionImpersonationUpdated(st) if !st.forced_read_only && st.spec.is_none()
    )));
    assert!(!backend.impersonation().is_forcing_read_only(&cid));

    // Confirm SafetyGuard allows mutation again once impersonation is cleared.
    SafetyGuard::check_command_full(
        &CoreCommand::ScaleWorkload {
            key: deploy_key,
            replicas: 3,
        },
        &cfg,
        backend.break_glass(),
        backend.impersonation(),
        2_000,
        &[],
    )
    .unwrap();

    backend.shutdown().await;
}

#[tokio::test]
async fn p0_1_impersonation_denied_by_ssar_never_activates() {
    let tmp = tempfile::tempdir().unwrap();
    let server = FakeKubeServer::start().await.unwrap();
    server.set_impersonate_ssar_allowed(Some(false));
    let kc_path = tmp.path().join("kubeconfig.yaml");
    server.write_kubeconfig(&kc_path, "dev-denied").unwrap();

    let cfg = AppConfig {
        kubeconfig_paths: vec![kc_path.to_string_lossy().into_owned()],
        ..AppConfig::default()
    };
    let backend = make_backend(tmp.path(), &cfg);
    let catalog_events = run_cmd(&backend, CoreCommand::ReloadKubeconfigs)
        .await
        .unwrap();
    let cid = find_connected_cluster_id(&catalog_events);
    run_cmd(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
    )
    .await
    .unwrap();

    let err = run_cmd(
        &backend,
        CoreCommand::SetSessionImpersonation {
            cluster_id: cid.clone(),
            spec: ImpersonationSpec::service_account("kube-system", "admin"),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Forbidden);
    assert!(backend.impersonation().get(&cid).is_none());

    let entries = backend.list_audit_entries(Some(&cid), 10).unwrap();
    assert!(entries.iter().any(|e| {
        e.action == "impersonation_denied"
            && e.impersonated_as
                .as_deref()
                .is_some_and(|s| s.contains("system:serviceaccount:kube-system:admin"))
    }));

    backend.shutdown().await;
}

#[tokio::test]
async fn p0_2_air_gapped_blocks_registry_pull_and_allows_local_tar() {
    let tmp = tempfile::tempdir().unwrap();
    let tar_path = tmp.path().join("demo-image.tar");
    build_synthetic_docker_save_tar(&tar_path);

    let cfg = AppConfig {
        air_gapped: true,
        ..AppConfig::default()
    };
    let backend = make_backend(tmp.path(), &cfg);

    // Remote registry pull MUST be blocked before making any network call.
    let err = run_cmd(
        &backend,
        CoreCommand::InspectImageLayers {
            source: ImageInspectSource::Registry {
                image_ref: "ghcr.io/example/service:1.2.3".to_owned(),
                cluster_id: None,
                preferred_arch: Some("amd64".to_owned()),
            },
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Forbidden);
    assert!(err.message.contains("Air-Gapped"));

    // Local `.tar` archive inspection MUST succeed even in Air-Gapped mode!
    let events = run_cmd(
        &backend,
        CoreCommand::InspectImageLayers {
            source: ImageInspectSource::LocalArchive {
                path: tar_path.to_string_lossy().into_owned(),
            },
        },
    )
    .await
    .unwrap();
    let report = events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::ImageLayersInspected(r) => Some(r.as_ref()),
            _ => None,
        })
        .expect("expected ImageLayersInspected event");
    assert!(report.is_running_as_root);
    assert_eq!(report.layers.len(), 2);
    assert!(report.whiteout_bytes >= 4096);
    let report_json = serde_json::to_string(report).unwrap();
    assert!(!report_json.contains("sk-super-secret-env-value-123456"));
}

#[tokio::test]
async fn p0_3_compare_environments_strictly_omits_secret_values() {
    let tmp = tempfile::tempdir().unwrap();
    let backend = make_backend(tmp.path(), &AppConfig::default());

    let dev_id = ClusterId::new("dev-cluster");
    let prod_id = ClusterId::new("prod-cluster");
    let secret_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Secret".to_owned(),
        plural: "secrets".to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Config,
    };

    let secret_val = "TOP-SECRET-DB-PASS-987654321";
    let dev_secret = ResourceRecord {
        key: ObjectKey {
            cluster_id: dev_id.clone(),
            kind: secret_kind.clone(),
            namespace: Some("app".to_owned()),
            name: "db-creds".to_owned(),
            uid: ResourceUid::new("uid-dev-sec"),
        },
        summary_json: Some(Arc::new(json!({
            "kind": "Secret",
            "metadata": { "name": "db-creds", "namespace": "app" },
            "data": { "DB_USER": b64_encode(b"devuser"), "DB_PASS": b64_encode(secret_val.as_bytes()) },
            "stringData": { "API_KEY": secret_val }
        }))),
        ..ResourceRecord::default()
    };
    let prod_secret = ResourceRecord {
        key: ObjectKey {
            cluster_id: prod_id.clone(),
            kind: secret_kind.clone(),
            namespace: Some("app".to_owned()),
            name: "db-creds".to_owned(),
            uid: ResourceUid::new("uid-prod-sec"),
        },
        summary_json: Some(Arc::new(json!({
            "kind": "Secret",
            "metadata": { "name": "db-creds", "namespace": "app" },
            "data": { "DB_USER": b64_encode(b"prod-user") }
        }))),
        ..ResourceRecord::default()
    };

    let mut dev_map = BTreeMap::new();
    dev_map.insert(secret_kind.canonical_key(), Arc::new(vec![dev_secret]));
    let dev_snap = ClusterSnapshot {
        cluster_id: dev_id.clone(),
        cluster_name: "dev".to_owned(),
        resources_by_kind: dev_map,
        ..ClusterSnapshot::default()
    };
    let mut prod_map = BTreeMap::new();
    prod_map.insert(secret_kind.canonical_key(), Arc::new(vec![prod_secret]));
    let prod_snap = ClusterSnapshot {
        cluster_id: prod_id.clone(),
        cluster_name: "prod".to_owned(),
        resources_by_kind: prod_map,
        ..ClusterSnapshot::default()
    };

    let targets = vec![
        CompareEnvironmentTarget {
            cluster_id: dev_id,
            label: "dev".to_owned(),
            namespace: Some("app".to_owned()),
        },
        CompareEnvironmentTarget {
            cluster_id: prod_id,
            label: "prod".to_owned(),
            namespace: Some("app".to_owned()),
        },
    ];
    let spec = MultiClusterCompareSpec {
        targets: targets.clone(),
        kinds: vec!["Secret".to_owned()],
        only_drifted: false,
        name_filter: None,
    };
    let matrix = build_environment_compare_matrix(
        &spec,
        &[
            (targets[0].clone(), &dev_snap),
            (targets[1].clone(), &prod_snap),
        ],
        1_000,
    );
    assert_eq!(matrix.secret_key_skew_count, 1);

    let matrix_json = serde_json::to_string(&matrix).unwrap();
    assert!(!matrix_json.contains(secret_val));
    assert!(matrix_json.contains("DB_PASS"));

    // Export Markdown & CSV through RealCoreBackend and verify zero secret leakage.
    let md_path = tmp.path().join("compare.md");
    run_cmd(
        &backend,
        CoreCommand::ExportCompareMatrix {
            matrix: Box::new(matrix.clone()),
            format: RcaExportFormat::Markdown,
            output_path: Some(md_path.to_string_lossy().into_owned()),
        },
    )
    .await
    .unwrap();
    let md_text = std::fs::read_to_string(&md_path).unwrap();
    assert!(!md_text.contains(secret_val));
    assert!(md_text.contains("SecretKeySkew"));
    assert!(md_text.contains("db-creds"));
    assert!(md_text.contains("values are never read"));

    let csv_path = tmp.path().join("compare.csv");
    run_cmd(
        &backend,
        CoreCommand::ExportCompareMatrix {
            matrix: Box::new(matrix),
            format: RcaExportFormat::Markdown,
            output_path: Some(csv_path.to_string_lossy().into_owned()),
        },
    )
    .await
    .unwrap();
    let csv_text = std::fs::read_to_string(&csv_path).unwrap();
    assert!(!csv_text.contains(secret_val));
    assert!(csv_text.contains("SecretKeySkew"));
    assert!(csv_text.contains("db-creds"));
}

#[tokio::test]
async fn p0_4_rca_playbook_offline_and_secret_scrubbing() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AppConfig {
        air_gapped: true,
        ..AppConfig::default()
    };
    let backend = make_backend(tmp.path(), &cfg);

    let raw_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let raw_sk = "sk-live-secret-token-1234567890";
    let raw_pw = "hunter2supersecret";

    let events = run_cmd(
        &backend,
        CoreCommand::RunRcaPlaybook(RcaPlaybookRequest {
            cluster_id: ClusterId::new("offline-cluster"),
            playbook: RcaPlaybookKind::GenericWorkloadTriage,
            target: None,
            namespace: Some("default".to_owned()),
            alert_name: Some(format!(
                "AuthFail Bearer {raw_jwt} {raw_sk} password={raw_pw}"
            )),
            incident_id: None,
            max_log_lines: 50,
        }),
    )
    .await
    .unwrap();
    let dossier = events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RcaDossierReady(d) => Some(d.as_ref().clone()),
            _ => None,
        })
        .expect("expected RcaDossierReady");
    assert!(dossier.deterministic_offline);
    let dossier_json_mem = serde_json::to_string(&dossier).unwrap();
    assert!(!dossier_json_mem.contains(raw_jwt));
    assert!(!dossier_json_mem.contains(raw_sk));
    assert!(!dossier_json_mem.contains(raw_pw));

    let md_path = tmp.path().join("rca.md");
    let md_events = run_cmd(
        &backend,
        CoreCommand::ExportRcaDossier {
            dossier: Box::new(dossier.clone()),
            format: RcaExportFormat::Markdown,
            output_path: Some(md_path.to_string_lossy().into_owned()),
        },
    )
    .await
    .unwrap();
    assert!(md_events.iter().any(|e| matches!(
        e,
        CoreEvent::RcaDossierExported { format: RcaExportFormat::Markdown, bytes_written, .. } if *bytes_written > 0
    )));
    let md_text = std::fs::read_to_string(&md_path).unwrap();
    assert!(!md_text.contains(raw_jwt));
    assert!(!md_text.contains(raw_sk));
    assert!(!md_text.contains(raw_pw));

    let json_path = tmp.path().join("rca.json");
    let json_events = run_cmd(
        &backend,
        CoreCommand::ExportRcaDossier {
            dossier: Box::new(dossier),
            format: RcaExportFormat::Json,
            output_path: Some(json_path.to_string_lossy().into_owned()),
        },
    )
    .await
    .unwrap();
    assert!(json_events.iter().any(|e| matches!(
        e,
        CoreEvent::RcaDossierExported { format: RcaExportFormat::Json, bytes_written, .. } if *bytes_written > 0
    )));
    let json_text = std::fs::read_to_string(&json_path).unwrap();
    assert!(!json_text.contains(raw_jwt));
    assert!(!json_text.contains(raw_sk));
    assert!(!json_text.contains(raw_pw));
}

#[test]
fn daemon_client_classifies_all_p0_commands() {
    let cid = ClusterId::new("c1");
    assert!(is_idempotent_retryable_command(
        &CoreCommand::InspectImageLayers {
            source: ImageInspectSource::LocalArchive {
                path: "/tmp/img.tar".to_owned(),
            },
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::CompareEnvironments(MultiClusterCompareSpec::default(),)
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::RunRcaPlaybook(RcaPlaybookRequest {
            cluster_id: cid.clone(),
            ..RcaPlaybookRequest::default()
        },)
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::InspectPodCertificateRequests {
            cluster_id: cid.clone(),
            namespace: None,
        }
    ));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::InspectKueueAndJobSet {
            cluster_id: cid.clone(),
            namespace: None,
        }
    ));

    assert!(!is_idempotent_retryable_command(
        &CoreCommand::SetSessionImpersonation {
            cluster_id: cid.clone(),
            spec: ImpersonationSpec::service_account("ns", "sa"),
        }
    ));
    assert!(!is_idempotent_retryable_command(
        &CoreCommand::ClearSessionImpersonation { cluster_id: cid }
    ));
    assert!(!is_idempotent_retryable_command(
        &CoreCommand::ExportCompareMatrix {
            matrix: Box::default(),
            format: RcaExportFormat::Markdown,
            output_path: None,
        }
    ));
    assert!(!is_idempotent_retryable_command(
        &CoreCommand::ExportRcaDossier {
            dossier: Box::default(),
            format: RcaExportFormat::Json,
            output_path: None,
        }
    ));
}

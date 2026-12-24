//! Integration test suite for Wave B1 (`T3-01`..`T3-38` standalone core fixes & `F-23.1`..`F-23.10`
//! core subsystem modules).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clustivo_core::gitops_pr::{
    orchestrate_optimization_plan, preview_gitops_pr, validate_gitops_branch_name,
    validate_repo_and_relative_file,
};
use clustivo_core::local_clusters::{
    MAX_LOCAL_CLUSTER_WORKERS, managed_local_kubeconfig_path, validate_local_cluster_action,
    validate_local_cluster_name,
};
use clustivo_core::mcp::{LocalMcpServer, StaticMcpDataSource, dispatch_jsonrpc_message};
use clustivo_core::runtime_sec::{
    FALCO_WEBHOOK_BIND_ADDR, FalcoWebhookReceiver, MAX_FALCO_WEBHOOK_BODY_BYTES, RuntimeAlertRing,
};
use clustivo_core::team_sync::{
    build_sanitized_team_payload, open_team_payload, pull_team_sync_space,
    push_team_sync_space_with_iterations, resolve_team_sync_conflict_with_iterations,
    seal_team_payload_with_iterations, store_team_sync_secrets, verify_payload_contains_no_secrets,
};
use clustivo_core::traffic_intercept::{
    preview_traffic_intercept, validate_traffic_intercept_spec,
};
use clustivo_core::updater::{build_active_sessions_warning_with_dirty, sha256_file};
use clustivo_core::wasm_abi::encode_wasm_with_abi_v1_descriptor;
use clustivo_core::wasm_registry::{
    MAX_WASM_DISPATCH_INPUT_BYTES, dispatch_wasm_extension_readonly, install_wasm_extension,
    remove_wasm_extension, set_wasm_extension_enabled,
};
use clustivo_core::web_assets::{
    APP_CSS, APP_JS, INDEX_HTML, MAX_WEB_ASSETS_TOTAL_BYTES, total_web_assets_bytes,
};
use clustivo_core::web_server::{WebConsoleServer, validate_web_server_config};
use clustivo_core::{DEV_CLUSTER_ID, MockCoreBackend};
use clustivo_platform::sync_crypto::MIN_SYNC_KDF_ITERATIONS;
use clustivo_platform::updater::crypto::{extract_binary_from_archive_file_to_path, sha256_hex};
use clustivo_platform::updater::trampoline::{
    StageUpdateRequest, TrampolineOptions, ensure_trampoline_not_target_exe, handoff_manifest_path,
    run_staged_update_trampoline_with_options, stage_and_verify_update, stage_trampoline_copy,
};
use clustivo_platform::{
    LocalStore, MockKeychainBackend, PluginsFile, StandardPaths, load_plugins_or_default,
    save_plugins_atomic,
};
use clustivo_types::{
    AppConfig, ClusterId, ClusterSnapshot, GitForgeCliKind, GitOpsPrRequest, InstallOrigin,
    LocalClusterActionKind, LocalClusterActionSpec, LocalClusterProvider, McpConfig, ObjectKey,
    OrphanSweepReport, PluginActionDef, PluginScope, RedactedSecret, ResourceKindRef,
    ResourceRecord, ResourceUid, RollbackState, SanitizerReport, SyncConflictResolution,
    TeamSpacePayload, TeamSyncBackendKind, TeamSyncConfig, TrafficInterceptMode,
    TrafficInterceptSpec, TrafficInterceptTool, WasmExtensionInstallSpec, WasmHostDispatchRequest,
    WebAuthMode, WebServerConfig,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Minimal pure-Rust POSIX USTAR tar builder (avoids adding `tar` dev-dependency to `clustivo-core`).
fn build_ustar_tar(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data, mode) in entries {
        let mut hdr = [0_u8; 512];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(100);
        hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        let mode_str = format!("{mode:07o}\0");
        hdr[100..108].copy_from_slice(mode_str.as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_str = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_str.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0'; // regular file
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(cksum_str.as_bytes());

        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    // Two 512-byte zero EOF blocks.
    out.resize(out.len() + 1024, 0);
    out
}

async fn send_raw_tcp(addr: &str, payload: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    drop(stream.write_all(payload).await);
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

// ============================================================================
// 1. T3-01 & T3-02: MCP Raw TCP Auth Rejection + Default Cluster-Scoped Denial
// ============================================================================

#[tokio::test]
async fn t3_01_t3_02_mcp_rejects_raw_tcp_auth_bypass_and_denies_cluster_scoped_by_default() {
    let cid = ClusterId::from("mcp-audit");
    let mut snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };
    snap.resources_by_kind.insert(
        ResourceKindRef::node().canonical_key(),
        std::sync::Arc::new(vec![ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::node(),
                namespace: None,
                name: "control-plane-1".to_owned(),
                uid: ResourceUid::from("node-cp-1"),
            },
            ..ResourceRecord::default()
        }]),
    );
    snap.resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        std::sync::Arc::new(vec![ResourceRecord {
            key: ObjectKey {
                cluster_id: cid.clone(),
                kind: ResourceKindRef::pod(),
                namespace: Some("app".to_owned()),
                name: "api-0".to_owned(),
                uid: ResourceUid::from("pod-api-0"),
            },
            ..ResourceRecord::default()
        }]),
    );

    let mut ds = StaticMcpDataSource::default();
    ds.snapshots.insert(cid, snap);
    let ds = Arc::new(ds);

    let cfg = McpConfig {
        enabled: true,
        bind_address: "127.0.0.1".to_owned(),
        port: 0,
        read_only: true,
        ..McpConfig::default()
    };
    assert!(cfg.allowed_namespaces.is_empty());
    assert!(!cfg.allow_cluster_scoped);

    // T3-02: Default McpConfig denies cluster-scoped resources even when allowed_namespaces is empty.
    let list_res = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "list_resources",
                "arguments": { "cluster_id": "mcp-audit" }
            }
        })
        .to_string(),
        ds.as_ref(),
        &cfg,
    );
    let list_text = list_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(list_text.contains("api-0"));
    assert!(
        !list_text.contains("control-plane-1"),
        "default McpConfig leaked cluster-scoped Node: {list_text}"
    );

    // T3-01: Raw TCP JSON-RPC payload without HTTP headers/auth MUST be rejected with 400.
    let server = LocalMcpServer::new();
    let state = server.start(cfg, ds).await.unwrap();
    let addr = format!("127.0.0.1:{}", state.port);
    let raw_resp = send_raw_tcp(
        &addr,
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    )
    .await;
    assert!(
        raw_resp.starts_with("HTTP/1.1 400 Bad Request"),
        "raw TCP payload must fail closed with 400, got: {raw_resp}"
    );
    assert_eq!(server.status().request_count, 0);

    server.stop_async().await;
}

// ============================================================================
// 2. T3-03, T3-04, T3-35: StandaloneBinary Archive -> Extracted SHA-256 -> Trampoline E2E
// ============================================================================

#[test]
fn t3_03_t3_04_standalone_archive_extracted_sha256_trampoline_e2e_and_windows_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let stage_dir = tmp.path().join("stage");
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&stage_dir).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();

    let target_exe = bin_dir.join(if cfg!(windows) {
        "clustivo.exe"
    } else {
        "clustivo"
    });
    std::fs::write(&target_exe, b"old-binary-v0.1.0").unwrap();

    // T3-04: Windows trampoline copy lives inside stage_dir and never self-locks target_exe.
    let trampoline_copy = stage_trampoline_copy(&target_exe, &stage_dir).unwrap();
    assert!(trampoline_copy.starts_with(&stage_dir));
    assert!(ensure_trampoline_not_target_exe(&trampoline_copy, &target_exe).is_ok());
    assert!(ensure_trampoline_not_target_exe(&target_exe, &target_exe).is_err());

    // T3-35: Dirty YAML warning surfaced alongside active sessions.
    let warn = build_active_sessions_warning_with_dirty(1, 0, true).unwrap();
    assert!(warn.contains("Unsaved YAML"));

    // T3-03: Build a real `.tar` archive containing the updated binary payload, extract it,
    // verify `archive_sha != extracted_sha`, and prove trampoline swap succeeds with extracted SHA.
    let new_binary_payload: &[u8] = if cfg!(unix) {
        b"#!/bin/sh\necho \"clustivo 0.2.0\"\n"
    } else {
        b"MZ_FAKE_UPDATED_CLUSTIVO_V0.2.0"
    };
    let tar_bytes = build_ustar_tar(&[("clustivo-dist/clustivo", new_binary_payload, 0o755)]);
    let archive_path = stage_dir.join("clustivo-0.2.0.tar");
    std::fs::write(&archive_path, &tar_bytes).unwrap();
    let archive_sha = sha256_hex(&tar_bytes);

    let extracted = stage_dir.join(if cfg!(windows) {
        "clustivo.exe"
    } else {
        "clustivo"
    });
    extract_binary_from_archive_file_to_path(
        &archive_path,
        "clustivo-0.2.0.tar",
        "clustivo",
        &extracted,
    )
    .unwrap();
    let extracted_sha = sha256_file(&extracted).unwrap();
    assert_ne!(
        archive_sha, extracted_sha,
        "outer archive SHA-256 must differ from extracted binary SHA-256"
    );

    // Passing the outer archive SHA-256 (the pre-T3-03 bug) MUST fail trampoline verification.
    let bad_state_dir = tmp.path().join("state-bad");
    std::fs::create_dir_all(&bad_state_dir).unwrap();
    let _bad_manifest = stage_and_verify_update(&StageUpdateRequest {
        state_dir: bad_state_dir.clone(),
        previous_version: "0.1.0".to_owned(),
        target_version: "0.2.0".to_owned(),
        sha256_verified: archive_sha,
        origin: InstallOrigin::StandaloneBinary {
            exe_path: target_exe.to_string_lossy().into_owned(),
        },
        staged_binary: extracted.clone(),
        target_binary: target_exe.clone(),
        relaunch_target: None,
        relaunch_args: Vec::new(),
        pending_msi: None,
        pending_dmg: None,
        macos_app_bundle: None,
        run_smoke_probe: false,
        already_swapped: false,
    })
    .unwrap();
    let bad_mpath = handoff_manifest_path(&bad_state_dir);
    assert!(
        run_staged_update_trampoline_with_options(
            &bad_mpath,
            TrampolineOptions {
                parent_wait_timeout: Duration::from_millis(50),
                crash_watchdog_duration: Duration::from_millis(50),
            },
        )
        .is_err(),
        "trampoline must fail when manifest holds archive SHA instead of extracted binary SHA"
    );

    // Passing `sha256_file(&extracted)` (our T3-03 fix) succeeds end-to-end (including Unix smoke probe!).
    let manifest = stage_and_verify_update(&StageUpdateRequest {
        state_dir: state_dir.clone(),
        previous_version: "0.1.0".to_owned(),
        target_version: "0.2.0".to_owned(),
        sha256_verified: extracted_sha.clone(),
        origin: InstallOrigin::StandaloneBinary {
            exe_path: target_exe.to_string_lossy().into_owned(),
        },
        staged_binary: extracted,
        target_binary: target_exe.clone(),
        relaunch_target: if cfg!(windows) {
            Some(std::path::PathBuf::from(
                std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_owned()),
            ))
        } else {
            None
        },
        relaunch_args: if cfg!(windows) {
            vec!["/C".to_owned(), "exit".to_owned(), "0".to_owned()]
        } else {
            Vec::new()
        },
        pending_msi: None,
        pending_dmg: None,
        macos_app_bundle: None,
        run_smoke_probe: cfg!(unix),
        already_swapped: false,
    })
    .unwrap();
    assert_eq!(manifest.sha256_verified, extracted_sha);

    let mpath = handoff_manifest_path(&state_dir);
    let outcome = run_staged_update_trampoline_with_options(
        &mpath,
        TrampolineOptions {
            parent_wait_timeout: Duration::from_millis(50),
            crash_watchdog_duration: Duration::from_millis(50),
        },
    )
    .unwrap();
    assert_eq!(outcome.state, RollbackState::AppliedUnverified);
    assert_eq!(std::fs::read(&target_exe).unwrap(), new_binary_payload);
    let backup = outcome.backup_path.expect("backup path created on swap");
    assert_eq!(std::fs::read(backup).unwrap(), b"old-binary-v0.1.0");
}

// ============================================================================
// 3. F-23.1: Team Sync Encrypt / Decrypt / Conflict / Secret-Rejection Round-Trip
// ============================================================================

#[tokio::test]
async fn f23_1_team_sync_encrypt_decrypt_conflict_and_secret_rejection() {
    let sync_dir = tempfile::tempdir().unwrap();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let paths_a = StandardPaths::for_home(home_a.path().to_path_buf());
    let paths_b = StandardPaths::for_home(home_b.path().to_path_buf());
    let store_a = LocalStore::open(&paths_a).unwrap();
    let store_b = LocalStore::open(&paths_b).unwrap();
    let kc = MockKeychainBackend::new();

    // 1. Pre-seal secret rejection fails closed.
    let mut dirty_payload = TeamSpacePayload {
        schema_version: 1,
        space_id: "sre-team".to_owned(),
        space_name: "SRE Team".to_owned(),
        revision: 1,
        updated_by_label: "alice".to_owned(),
        updated_at_epoch_ms: 1_760_000_000_000,
        ..TeamSpacePayload::default()
    };
    dirty_payload.preset_bundle.aliases.insert(
        "leak".to_owned(),
        "github_pat_11ABCDEF1234567890SECRET".to_owned(),
    );
    assert!(verify_payload_contains_no_secrets(&dirty_payload).is_err());
    assert!(
        seal_team_payload_with_iterations(
            &dirty_payload,
            "passphrase-1234",
            MIN_SYNC_KDF_ITERATIONS
        )
        .is_err()
    );

    // 2. Clean seal -> open round-trip + tamper rejection.
    let mut cfg_a = AppConfig::default();
    cfg_a.aliases.insert("pods".to_owned(), "po".to_owned());
    cfg_a.team_sync = TeamSyncConfig {
        enabled: true,
        space_id: "sre-team".to_owned(),
        space_name: "SRE Team".to_owned(),
        backend: TeamSyncBackendKind::LocalDirectory {
            path: sync_dir.path().to_string_lossy().into_owned(),
        },
        allow_import_plugins: false,
        ..TeamSyncConfig::default()
    };
    store_team_sync_secrets(
        &mut cfg_a.team_sync,
        Some(&RedactedSecret::new("super-strong-team-passphrase")),
        None,
        &kc,
    )
    .unwrap();

    let clean_payload = build_sanitized_team_payload(
        &cfg_a,
        &paths_a,
        &store_a,
        "sre-team",
        "SRE Team",
        1,
        "alice",
        1_760_000_000_000,
    )
    .unwrap();
    let mut env = seal_team_payload_with_iterations(
        &clean_payload,
        "super-strong-team-passphrase",
        MIN_SYNC_KDF_ITERATIONS,
    )
    .unwrap();
    let opened = open_team_payload(&env, "super-strong-team-passphrase").unwrap();
    assert_eq!(opened.space_id, "sre-team");
    assert!(open_team_payload(&env, "wrong-passphrase").is_err());
    env.space_id = "other-space".to_owned();
    assert!(open_team_payload(&env, "super-strong-team-passphrase").is_err());

    // 3. Push/Pull/Conflict/Resolve + SEC-06 plugin opt-in default.
    save_plugins_atomic(
        &paths_a,
        &PluginsFile {
            plugins: vec![PluginActionDef {
                id: "custom-neat".to_owned(),
                name: "Custom Neat".to_owned(),
                description: "Strip boilerplate".to_owned(),
                shortcut: None,
                scope: PluginScope::Resource,
                kinds: Vec::new(),
                command: "kubectl".to_owned(),
                args: vec!["neat".to_owned()],
                confirm: false,
                background: false,
                read_only_safe: true,
            }],
        },
    )
    .unwrap();

    let p1 = push_team_sync_space_with_iterations(
        "sre-team",
        false,
        MIN_SYNC_KDF_ITERATIONS,
        &mut cfg_a,
        &paths_a,
        &store_a,
        &kc,
        1_760_000_001_000,
    )
    .await
    .unwrap();
    assert_eq!(p1.revision, 1);

    let mut cfg_b = AppConfig {
        team_sync: TeamSyncConfig {
            enabled: true,
            space_id: "sre-team".to_owned(),
            space_name: "SRE Team".to_owned(),
            backend: cfg_a.team_sync.backend.clone(),
            keychain_passphrase_ref: cfg_a.team_sync.keychain_passphrase_ref.clone(),
            allow_import_plugins: false,
            ..TeamSyncConfig::default()
        },
        ..AppConfig::default()
    };
    let pull_b = pull_team_sync_space(
        "sre-team",
        false,
        &mut cfg_b,
        &paths_b,
        &store_b,
        &kc,
        1_760_000_002_000,
    )
    .await
    .unwrap();
    assert_eq!(pull_b.action, "pulled");
    assert_eq!(cfg_b.aliases.get("pods").map(String::as_str), Some("po"));
    assert!(
        load_plugins_or_default(&paths_b)
            .unwrap()
            .plugins
            .is_empty()
    );

    // Divergent edit on B -> conflict on A -> AcceptRemote syncs A to rev 2.
    cfg_b
        .aliases
        .insert("svc".to_owned(), "services".to_owned());
    let p2 = push_team_sync_space_with_iterations(
        "sre-team",
        false,
        MIN_SYNC_KDF_ITERATIONS,
        &mut cfg_b,
        &paths_b,
        &store_b,
        &kc,
        1_760_000_003_000,
    )
    .await
    .unwrap();
    assert_eq!(p2.revision, 2);

    let conflict = push_team_sync_space_with_iterations(
        "sre-team",
        false,
        MIN_SYNC_KDF_ITERATIONS,
        &mut cfg_a,
        &paths_a,
        &store_a,
        &kc,
        1_760_000_004_000,
    )
    .await
    .unwrap();
    assert!(conflict.conflict_detected);

    let resolved = resolve_team_sync_conflict_with_iterations(
        "sre-team",
        SyncConflictResolution::AcceptRemote,
        MIN_SYNC_KDF_ITERATIONS,
        &mut cfg_a,
        &paths_a,
        &store_a,
        &kc,
        1_760_000_005_000,
    )
    .await
    .unwrap();
    assert_eq!(resolved.action, "pulled");
    assert_eq!(resolved.revision, 2);
    assert_eq!(
        cfg_a.aliases.get("svc").map(String::as_str),
        Some("services")
    );
}

// ============================================================================
// 4. F-23.2: Web Server Hardening, OIDC Trusted Proxy, Secrets, RO & Assets
// ============================================================================

#[tokio::test]
async fn f23_2_web_server_fail_closed_security_headers_oidc_secret_redaction_and_ro() {
    // Embedded assets budget & zero CDN check
    assert!(total_web_assets_bytes() < MAX_WEB_ASSETS_TOTAL_BYTES);
    assert!(!INDEX_HTML.contains("https://"));
    assert!(!APP_CSS.contains("https://"));
    assert!(!APP_JS.contains("https://"));

    // Fail-closed remote validation
    assert!(
        validate_web_server_config(&WebServerConfig {
            bind_address: "0.0.0.0:8787".to_owned(),
            allow_remote: false,
            ..WebServerConfig::default()
        })
        .is_err()
    );
    assert!(
        validate_web_server_config(&WebServerConfig {
            bind_address: "0.0.0.0:8787".to_owned(),
            allow_remote: true,
            auth_mode: WebAuthMode::BearerToken,
            auth_token: None,
            ..WebServerConfig::default()
        })
        .is_err()
    );

    // Start server in BearerOrOidcProxy mode with trusted_proxy_cidrs NOT matching 127.0.0.1
    // so we can deterministically prove untrusted peer OIDC header spoofing is rejected!
    let backend = Arc::new(MockCoreBackend::new());
    let server = WebConsoleServer::new();
    let state = server
        .start(
            WebServerConfig {
                enabled: true,
                bind_address: "127.0.0.1:0".to_owned(),
                allow_remote: false,
                read_only: true,
                auth_mode: WebAuthMode::BearerOrOidcProxy,
                oidc_user_header: Some("X-Forwarded-User".to_owned()),
                trusted_proxy_cidrs: vec!["10.99.0.0/24".to_owned()],
                ..WebServerConfig::default()
            },
            backend.clone(),
        )
        .await
        .unwrap();
    let addr = state.bind_address.clone();
    let token = server.active_auth_token().unwrap();

    // 1. DNS-rebinding Host -> 403
    let rebind = send_raw_tcp(
        &addr,
        format!(
            "GET /api/v1/clusters HTTP/1.1\r\nHost: rebind.evil.test\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(rebind.starts_with("HTTP/1.1 403 Forbidden"), "{rebind}");

    // 2. Cross-site Origin & Sec-Fetch-Site -> 403
    let cross_origin = send_raw_tcp(
        &addr,
        format!(
            "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        cross_origin.starts_with("HTTP/1.1 403 Forbidden"),
        "{cross_origin}"
    );
    let cross_sfs = send_raw_tcp(
        &addr,
        format!(
            "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: cross-site\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        cross_sfs.starts_with("HTTP/1.1 403 Forbidden"),
        "{cross_sfs}"
    );

    // 3. CSRF guard on POST without X-Clustivo-CSRF or Bearer -> 403
    let csrf_fail = send_raw_tcp(
        &addr,
        format!(
            "POST /api/v1/clusters/{DEV_CLUSTER_ID}/actions/restart HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        csrf_fail.starts_with("HTTP/1.1 403 Forbidden"),
        "{csrf_fail}"
    );

    // 4. OIDC header from UNTRUSTED proxy peer IP (127.0.0.1 not in 10.99.0.0/24) -> 403
    let oidc_untrusted = send_raw_tcp(
        &addr,
        format!(
            "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nX-Forwarded-User: spoofed-admin\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        oidc_untrusted.starts_with("HTTP/1.1 403 Forbidden"),
        "spoofed OIDC proxy header from untrusted IP must be 403, got: {oidc_untrusted}"
    );

    // 5. Loopback Bearer auth -> 200 OK across clusters, resources, pulse, error-logs & assets
    let clusters_resp = send_raw_tcp(
        &addr,
        format!(
            "GET /api/v1/clusters HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        clusters_resp.starts_with("HTTP/1.1 200 OK"),
        "{clusters_resp}"
    );
    assert!(clusters_resp.contains(DEV_CLUSTER_ID));

    let js_resp = send_raw_tcp(
        &addr,
        format!("GET /app.js HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(js_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(js_resp.contains("Content-Security-Policy:"));

    // 6. Secret YAML endpoint unconditionally redacts Secret data!
    let secrets_list = send_raw_tcp(
        &addr,
        format!(
            "GET /api/v1/clusters/{DEV_CLUSTER_ID}/resources/Secret HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(secrets_list.starts_with("HTTP/1.1 200 OK"));
    let (_, list_body) = secrets_list.split_once("\r\n\r\n").unwrap();
    let list_json: Value = serde_json::from_str(list_body).unwrap();
    if let Some(first_sec) = list_json["resources"].as_array().and_then(|a| a.first()) {
        let sec_ns = first_sec["namespace"].as_str().unwrap_or("default");
        let sec_name = first_sec["name"].as_str().unwrap();
        let yaml_resp = send_raw_tcp(
            &addr,
            format!(
                "GET /api/v1/clusters/{DEV_CLUSTER_ID}/yaml/Secret/{sec_ns}/{sec_name} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(yaml_resp.starts_with("HTTP/1.1 200 OK"), "{yaml_resp}");
        assert!(
            yaml_resp.contains("[REDACTED]"),
            "Secret YAML response must contain [REDACTED]: {yaml_resp}"
        );
    }

    // 7. Read-Only enforcement blocks POST actions with 403 even with valid Bearer + CSRF!
    let body = r#"{"namespace":"default","name":"api","kind":"Deployment"}"#;
    let ro_resp = send_raw_tcp(
        &addr,
        format!(
            "POST /api/v1/clusters/{DEV_CLUSTER_ID}/actions/restart HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nX-Clustivo-CSRF: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(ro_resp.starts_with("HTTP/1.1 403 Forbidden"), "{ro_resp}");

    // 8. SSE Logs endpoint streams `text/event-stream` cleanly (`?follow=false` snapshot mode).
    let sse_resp = send_raw_tcp(
        &addr,
        format!(
            "GET /api/v1/clusters/{DEV_CLUSTER_ID}/logs/payments/checkout-api?follow=false HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(sse_resp.starts_with("HTTP/1.1 200 OK"), "{sse_resp}");
    assert!(sse_resp.contains("Content-Type: text/event-stream"));

    server.stop_async().await;
}

// ============================================================================
// 5. F-23.4, F-23.5, F-23.6, F-23.8, F-23.10 Subsystem Security Tests
// ============================================================================

#[test]
fn f23_4_gitops_pr_refuses_protected_branches_and_path_escapes() {
    for protected in ["main", "master", "production", "MAIN", "refs/heads/main"] {
        assert!(
            validate_gitops_branch_name(protected).is_err(),
            "protected branch `{protected}` must be rejected"
        );
    }
    assert!(validate_gitops_branch_name("clustivo/opt-2026-01").is_ok());

    let repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    assert!(validate_repo_and_relative_file(repo.path(), "../outside.yaml").is_err());
    assert!(validate_repo_and_relative_file(repo.path(), "/etc/passwd").is_err());
    assert!(validate_repo_and_relative_file(repo.path(), "apps/payments/deploy.yaml").is_ok());

    let snap = ClusterSnapshot {
        cluster_id: ClusterId::from("prod"),
        ..ClusterSnapshot::default()
    };
    let plan = orchestrate_optimization_plan(
        &snap,
        &[],
        &OrphanSweepReport::default(),
        &SanitizerReport::default(),
        None,
        None,
        1_760_000_000_000,
    );
    let bad_req = GitOpsPrRequest {
        cluster_id: ClusterId::from("prod"),
        repo_path: repo.path().to_string_lossy().into_owned(),
        branch_name: "main".to_owned(),
        base_branch: "main".to_owned(),
        commit_message: "chore: optimize".to_owned(),
        pr_title: "Optimize".to_owned(),
        pr_body_markdown: String::new(),
        proposal_ids: Vec::new(),
        forge_cli: GitForgeCliKind::GitHubGh,
        draft: true,
        dry_run: true,
    };
    assert!(preview_gitops_pr(&bad_req, &plan).is_err());
}

#[test]
fn f23_5_local_clusters_validation_confirmation_and_isolated_kubeconfig() {
    assert!(validate_local_cluster_name("dev-k3d-01").is_ok());
    assert!(validate_local_cluster_name("-bad").is_err());
    assert!(validate_local_cluster_name("Bad_Upper").is_err());
    assert!(validate_local_cluster_name("a..b").is_err());

    let too_many_workers = LocalClusterActionSpec {
        provider: LocalClusterProvider::K3d,
        action: LocalClusterActionKind::Create,
        cluster_name: "dev-local".to_owned(),
        workers: MAX_LOCAL_CLUSTER_WORKERS + 1,
        ..LocalClusterActionSpec::default()
    };
    assert!(validate_local_cluster_action(&too_many_workers).is_err());

    let unconfirmed_delete = LocalClusterActionSpec {
        provider: LocalClusterProvider::Kind,
        action: LocalClusterActionKind::Delete,
        cluster_name: "dev-local".to_owned(),
        confirmation_name: None,
        ..LocalClusterActionSpec::default()
    };
    assert!(validate_local_cluster_action(&unconfirmed_delete).is_err());

    let confirmed_delete = LocalClusterActionSpec {
        confirmation_name: Some("dev-local".to_owned()),
        ..unconfirmed_delete
    };
    assert!(validate_local_cluster_action(&confirmed_delete).is_ok());

    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let kc_path =
        managed_local_kubeconfig_path(&paths, LocalClusterProvider::K3d, "dev-local").unwrap();
    assert!(kc_path.starts_with(paths.config_dir.join("kubeconfigs")));
}

#[test]
fn f23_6_traffic_intercept_preview_steal_warning_and_bpf_guard() {
    let target = ObjectKey {
        cluster_id: ClusterId::from("staging"),
        kind: ResourceKindRef::deployment(),
        namespace: Some("checkout".to_owned()),
        name: "orders-api".to_owned(),
        uid: ResourceUid::from("dep-orders"),
    };
    let steal_spec = TrafficInterceptSpec {
        tool: TrafficInterceptTool::MirrorD,
        mode: TrafficInterceptMode::Steal,
        target: target.clone(),
        http_header_filter: Some("x-debug-user: alice".to_owned()),
        local_command: vec!["cargo".to_owned(), "run".to_owned()],
        ..TrafficInterceptSpec::default()
    };
    let preview =
        preview_traffic_intercept(&steal_spec, Some(Path::new("/tmp/intercept-cfg.json"))).unwrap();
    assert!(
        preview
            .warnings
            .iter()
            .any(|w| w.to_ascii_lowercase().contains("steal")),
        "expected explicit high-risk --steal warning: {:?}",
        preview.warnings
    );
    assert!(preview.generated_config_json.is_some());

    let bad_bpf = TrafficInterceptSpec {
        tool: TrafficInterceptTool::KubectlSniff,
        mode: TrafficInterceptMode::Sniff,
        target,
        bpf_filter: Some("tcp port 80; rm -rf /".to_owned()),
        ..TrafficInterceptSpec::default()
    };
    assert!(validate_traffic_intercept_spec(&bad_bpf).is_err());
}

#[tokio::test]
async fn f23_8_falco_loopback_webhook_enforces_bearer_auth_256kib_cap_and_redaction() {
    let receiver = FalcoWebhookReceiver::new(Arc::new(RuntimeAlertRing::new()));

    // Non-loopback bind MUST fail closed.
    assert!(
        receiver
            .start("0.0.0.0", 0, None, ClusterId::from("prod"), None,)
            .await
            .is_err()
    );

    let state = receiver
        .start(
            FALCO_WEBHOOK_BIND_ADDR,
            0,
            None,
            ClusterId::from("prod"),
            None,
        )
        .await
        .unwrap();
    assert!(state.running);
    let addr = format!("127.0.0.1:{}", state.port);
    let token = receiver.active_auth_token().unwrap();

    // 1. Missing Bearer token -> 401
    let falco_body = r#"{"rule":"Terminal shell in container","priority":"Critical","output":"Shell opened with Bearer super_secret_token_999","output_fields":{"k8s.ns.name":"payments","k8s.pod.name":"checkout-0","container.name":"app","proc.name":"sh"}}"#;
    let unauth = send_raw_tcp(
        &addr,
        format!(
            "POST /falco HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{falco_body}",
            falco_body.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"), "{unauth}");

    // 2. Oversized body (> 256 KiB) -> 413
    let too_big = MAX_FALCO_WEBHOOK_BODY_BYTES + 128;
    let oversize = send_raw_tcp(
        &addr,
        format!(
            "POST /falco HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: {too_big}\r\nConnection: close\r\n\r\n{{"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        oversize.starts_with("HTTP/1.1 413 Payload Too Large"),
        "{oversize}"
    );

    // 3. Valid Bearer token -> 200 OK and secret scrubbed inside RuntimeAlertRing!
    let ok = send_raw_tcp(
        &addr,
        format!(
            "POST /falco HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{falco_body}",
            falco_body.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");

    let alerts = receiver.ring().list_alerts(&ClusterId::from("prod"), None);
    assert_eq!(alerts.len(), 1);
    assert!(!alerts[0].message.contains("super_secret_token_999"));

    receiver.stop_async().await;
}

#[test]
fn f23_10_wasm_archive_install_sha256_zipslip_rejection_and_bounded_abi_v1_dispatch() {
    let home = tempfile::tempdir().unwrap();
    let pkg_dir = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(home.path().to_path_buf());
    let mut cfg = AppConfig::default();

    let descriptor = r#"{
        "custom_column": { "name": "Cost Center", "annotation_key": "finops.io/cost-center", "default_value": "unallocated" },
        "sanitizer_rule": { "rule_id": "WASM-TAG", "severity": "error", "forbid_image_tag": "latest" }
    }"#;
    let wasm_bytes = encode_wasm_with_abi_v1_descriptor(descriptor);
    let wasm_sha = sha256_hex(&wasm_bytes);
    let manifest_bytes = br#"
id = "finops.tags"
name = "FinOps Cost Tags"
version = "0.3.0"
abi_version = 1
entrypoint_wasm = "tags.wasm"
capabilities = [
    "custom_column",
    "sanitizer_rule",
]
"#;

    // 1. Zip-slip archive MUST fail closed!
    let evil_tar = build_ustar_tar(&[
        ("clustivo-extension.toml", manifest_bytes, 0o644),
        ("../../evil.wasm", &wasm_bytes, 0o644),
    ]);
    let evil_path = pkg_dir.path().join("evil-ext.tar");
    std::fs::write(&evil_path, &evil_tar).unwrap();
    assert!(
        install_wasm_extension(
            &paths,
            &mut cfg,
            &WasmExtensionInstallSpec {
                source_path: evil_path.to_string_lossy().into_owned(),
                expected_sha256: Some(wasm_sha.clone()),
                enable_after_install: true,
            },
        )
        .is_err()
    );

    // 2. Clean `.tar` package installs atomically with SHA-256 verification and enables cleanly.
    let good_tar = build_ustar_tar(&[
        ("pkg/clustivo-extension.toml", manifest_bytes, 0o644),
        ("pkg/tags.wasm", &wasm_bytes, 0o644),
    ]);
    let good_path = pkg_dir.path().join("finops-tags.tar");
    std::fs::write(&good_path, &good_tar).unwrap();

    let installed = install_wasm_extension(
        &paths,
        &mut cfg,
        &WasmExtensionInstallSpec {
            source_path: good_path.to_string_lossy().into_owned(),
            expected_sha256: Some(wasm_sha),
            enable_after_install: true,
        },
    )
    .unwrap();
    assert_eq!(installed.len(), 1);
    assert!(installed[0].enabled);
    assert!(installed[0].has_abi_v1_descriptor);

    // 3. Bounded read-only ABI v1 dispatch evaluates sanitizer_rule & redacts Secrets.
    let res = dispatch_wasm_extension_readonly(
        &paths,
        &cfg,
        &WasmHostDispatchRequest {
            extension_id: "finops.tags".to_owned(),
            capability: "sanitizer_rule".to_owned(),
            cluster_id: Some(ClusterId::from("prod")),
            input_json: r#"{"kind":"Pod","spec":{"containers":[{"name":"web","image":"nginx:latest"}]},"data":{"token":"NEVER_ECHO_THIS"}}"#.to_owned(),
        },
    )
    .unwrap();
    assert!(res.ok);
    assert!(!res.output_json.contains("NEVER_ECHO_THIS"));
    let out_val: Value = serde_json::from_str(&res.output_json).unwrap();
    assert_eq!(out_val["passed"].as_bool(), Some(false));
    assert_eq!(out_val["findings"].as_array().map(Vec::len), Some(1));

    // 4. Input cap (> 64 KiB) rejected; disable & remove clean up properly.
    assert!(
        dispatch_wasm_extension_readonly(
            &paths,
            &cfg,
            &WasmHostDispatchRequest {
                extension_id: "finops.tags".to_owned(),
                capability: "custom_column".to_owned(),
                cluster_id: None,
                input_json: "x".repeat(MAX_WASM_DISPATCH_INPUT_BYTES + 1),
            },
        )
        .is_err()
    );
    let disabled = set_wasm_extension_enabled(&paths, &mut cfg, "finops.tags", false).unwrap();
    assert!(!disabled[0].enabled);
    let removed = remove_wasm_extension(&paths, &mut cfg, "finops.tags").unwrap();
    assert!(removed.is_empty());
}

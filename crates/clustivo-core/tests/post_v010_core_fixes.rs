//! Regression tests for all post-v0.1.0 audit fixes in `clustivo-types` and `clustivo-core`.
//!
//! Covers:
//! - `BUG-03`, `BUG-04`, `BUG-05`: Minisign dynamic checksum basename, tag binding, & updater proxy
//! - `BUG-P1-01`: Binary-safe Secret reveal (`raw_base64`, `binary_keys`) & raw Base64 patch
//! - `BUG-P1-02`, `BUG-12`: `SafetyGuard::check_command_with_unlock_flag` & Prod alias parity
//! - `BUG-P1-06`, `BUG-P2-07`, `BUG-P2-14`: Aliases (`aliases.toml`), PromQL (`promql.toml`), PF delete
//! - `BUG-P2-01`: Live logs timestamp stripping before ANSI parse (zero duplicate timestamps)
//! - `BUG-19`, `BUG-20`: AI Prod confirmation peek-before-take, `agent_id` routing, `--model` flags
//! - `BUG-21`, `BUG-P5-05`, `BUG-P5-24`: Copyable ephemeral Bearer tokens & MCP `GET /` 200 OK
//! - `BUG-P5-23`, `BUG-P5-25`: Chunked HTTP Falco webhook + standalone observer push delivery
//! - `BUG-07`, `BUG-08`, `BUG-09`, `BUG-15`: Dual log merge, `UpdateCheckUnavailable` skip,
//!   daemon idle accounting for Web/Falco, namespace-scoped `:attackpaths`
//! - `BUG-P5-12`, `BUG-P5-01`, `BUG-P5-28`, `BUG-P5-06`, `BUG-P5-10`, `BUG-22`, `BUG-P1-13`,
//!   `BUG-13`: GitOps push-before-PR, `ConfigLoaded` + Keychain ref preservation, SSE pod logs,
//!   Hubble windowed RPS, WASM `DataCount` section rank, NodeTopologyCard metadata, Trivy SbomOnly
//! - Addendum A & B: Idempotent `StopPortForward` & ASCII ` - ` timestamp ranges in `diagnostics.rs`

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use clustivo_core::{
    APP_JS, ClustivoDiagnosticEnv, CoreBackend, DEV_CLUSTER_ID, LocalMcpServer, MockCoreBackend,
    PROD_CLUSTER_ID, RealCoreBackend, SafetyGuard, StaticMcpDataSource, WebConsoleServer,
    build_acp_cli_args, build_hubble_batch_from_records, encode_wasm_with_abi_v1_descriptor,
    extract_url_basename, format_single_error_markdown, preview_gitops_pr,
    resolve_updater_proxy_url, run_ai_prompt, secret_entries_to_base64_updates_and_removals,
    strip_leading_rfc3339_timestamp, verify_wasm_binary_header,
};
use clustivo_platform::{
    CLUSTIVO_KEYCHAIN_SERVICE, KeychainBackend, MockKeychainBackend, StandardPaths,
};
use clustivo_types::{
    AiConfig, AiProviderKind, AiSessionId, AppConfig, AppErrorLogEntry, AppErrorLogFilter,
    AppErrorLogOrigin, AppErrorSeverity, AppErrorSource, ClusterEnvironment, ClusterId,
    ClusterUserSettings, CoreCommand, CoreEvent, ErrorKind, GitForgeCliKind, GitOpsPrRequest,
    HubbleFlowRecord, HubbleL7Protocol, HubbleVerdict, McpConfig, MetricUnit, NetworkProfile,
    NetworkTransport, ObjectKey, OptimizationCategory, OptimizationPlan, OptimizationProposal,
    PlatformProfile, PortForwardId, PortForwardSpec, PortForwardTarget, RedactedSecret,
    ResourceKindRef, ResourceUid, SavedPromQlSnippet, SecretPatchEntry, SecurityReportKind,
    TeamSyncBackendKind, TeamSyncConfig, WasmExtensionInstallSpec, WebServerConfig,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn run_cmd(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> (Result<(), clustivo_types::AppError>, Vec<CoreEvent>) {
    let (tx, mut rx) = mpsc::channel(128);
    let res = backend.execute(cmd, tx, CancellationToken::new()).await;
    let mut events = Vec::new();
    while let Some(ev) = rx.recv().await {
        events.push(ev);
    }
    (res, events)
}

#[test]
fn bug_03_04_05_updater_basename_and_proxy_resolution() {
    assert_eq!(
        extract_url_basename(
            "https://github.com/era-oss/clustivo/releases/download/v0.2.0/sha256.sum?sig=1#top"
        )
        .expect("extract sha256.sum"),
        "sha256.sum"
    );
    assert_eq!(
        extract_url_basename(
            "https://github.com/era-oss/clustivo/releases/download/v0.2.0/SHA256SUMS"
        )
        .expect("extract SHA256SUMS"),
        "SHA256SUMS"
    );
    assert!(extract_url_basename("https://github.com/era-oss/..").is_err());

    let kc = MockKeychainBackend::new();
    kc.set_secret(CLUSTIVO_KEYCHAIN_SERVICE, "corp-proxy-pw", "s3cr3t")
        .unwrap();
    let mut cfg = AppConfig::default();
    cfg.network_profiles.push(NetworkProfile {
        id: "corp-http".to_owned(),
        name: "Corporate HTTP".to_owned(),
        transport: NetworkTransport::HttpProxy {
            url: "http://proxy.corp.local:8080".to_owned(),
            username: Some("alice".to_owned()),
        },
        no_proxy: vec![".internal.local".to_owned()],
        keychain_secret_ref: Some("corp-proxy-pw".to_owned()),
    });
    let resolved = resolve_updater_proxy_url(&cfg, "https://api.github.com/repos/a/b", Some(&kc));
    assert_eq!(
        resolved.as_deref(),
        Some("http://alice:s3cr3t@proxy.corp.local:8080")
    );

    // `no_proxy` bypass must return None.
    cfg.network_profiles[0]
        .no_proxy
        .push("github.com".to_owned());
    let bypassed = resolve_updater_proxy_url(&cfg, "https://api.github.com/repos/a/b", Some(&kc));
    assert_eq!(bypassed, None);
}

#[tokio::test]
async fn bug_p1_01_binary_safe_secret_reveal_and_patch() {
    // Non-UTF-8 binary keystore bytes `[0x30, 0x82, 0xff, 0xfe, 0x00, 0x1f]` -> base64 `"MIK//gAf"`.
    let bin_b64 = "MIK//gAf";
    let entries = vec![
        SecretPatchEntry {
            key: "keystore.p12".to_owned(),
            value_utf8: None,
            value_base64: Some(bin_b64.to_owned()),
            delete: false,
        },
        SecretPatchEntry {
            key: "db_pass".to_owned(),
            value_utf8: Some("plain-utf8-pass".to_owned()),
            value_base64: None,
            delete: false,
        },
    ];
    let (updates_b64, removals) =
        secret_entries_to_base64_updates_and_removals(&entries).expect("binary base64 allowed");
    assert!(removals.is_empty());
    assert_eq!(
        updates_b64.get("keystore.p12").map(String::as_str),
        Some(bin_b64)
    );

    let backend = MockCoreBackend::new();
    let secret_key = ObjectKey {
        cluster_id: ClusterId::from(DEV_CLUSTER_ID),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: clustivo_types::ResourceCategory::Config,
        },
        namespace: Some("default".to_owned()),
        name: "app-keystore".to_owned(),
        uid: ResourceUid::new("uid-bin-secret"),
    };
    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::PatchSecretData {
            key: secret_key.clone(),
            entries,
        },
    )
    .await;
    assert!(res.is_ok(), "binary PatchSecretData failed: {res:?}");
    let revealed = evs.iter().find_map(|e| match e {
        CoreEvent::SecretRevealed {
            decoded_keys,
            raw_base64,
            binary_keys,
            ..
        } => Some((decoded_keys, raw_base64, binary_keys)),
        _ => None,
    });
    let (decoded_keys, raw_base64, binary_keys) = revealed.expect("SecretRevealed expected");
    assert_eq!(
        raw_base64.get("keystore.p12").map(String::as_str),
        Some(bin_b64)
    );
    assert!(binary_keys.iter().any(|k| k == "keystore.p12"));
    assert_eq!(
        decoded_keys.get("keystore.p12").map(String::as_str),
        Some("<binary:6 bytes>")
    );
    assert_eq!(
        decoded_keys.get("db_pass").map(String::as_str),
        Some("plain-utf8-pass")
    );
}

#[test]
fn bug_p1_02_and_bug_12_break_glass_unlock_flag_and_prod_aliases() {
    let prod_cid = ClusterId::from("arn:aws:eks:us-east-1:123456789012:cluster/prod-core");
    let mut cfg = AppConfig::default();
    cfg.cluster_overrides.insert(
        prod_cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: true,
            ..ClusterUserSettings::default()
        },
    );

    let pod_key = ObjectKey {
        cluster_id: prod_cid.clone(),
        kind: ResourceKindRef::pod(),
        namespace: Some("payments".to_owned()),
        name: "checkout-0".to_owned(),
        uid: ResourceUid::new("uid-1"),
    };

    // Confirmed delete fails without unlock flag because cluster is read-only.
    let confirmed_delete = CoreCommand::DeleteResource {
        key: pod_key.clone(),
        force: false,
        confirmation_name: Some("checkout-0".to_owned()),
    };
    assert_eq!(
        SafetyGuard::check_command(&confirmed_delete, &cfg)
            .unwrap_err()
            .kind,
        ErrorKind::ReadOnlyBlocked
    );

    // With unlock flag true + matching confirmation, delete passes!
    assert!(SafetyGuard::check_command_with_unlock_flag(&confirmed_delete, &cfg, true).is_ok());

    // Even with unlock flag true, missing Prod typed confirmation MUST still fail.
    let unconfirmed_delete = CoreCommand::DeleteResource {
        key: pod_key.clone(),
        force: false,
        confirmation_name: None,
    };
    assert_eq!(
        SafetyGuard::check_command_with_unlock_flag(&unconfirmed_delete, &cfg, true)
            .unwrap_err()
            .kind,
        ErrorKind::ConfirmationRequired
    );

    // Even with unlock flag true, `global_read_only = true` MUST still block!
    let mut global_ro = cfg.clone();
    global_ro.global_read_only = true;
    assert_eq!(
        SafetyGuard::check_command_with_unlock_flag(&confirmed_delete, &global_ro, true)
            .unwrap_err()
            .kind,
        ErrorKind::ReadOnlyBlocked
    );

    // BUG-12: `:kor` orphan delete accepts catalog display name / context name alias on Prod!
    let orphan_cmd = CoreCommand::DeleteOrphanedResources {
        cluster_id: prod_cid,
        keys: vec![pod_key],
        confirmation_name: Some("prod-us-east".to_owned()),
    };
    assert!(
        SafetyGuard::check_command_with_unlock_flag_and_aliases(
            &orphan_cmd,
            &cfg,
            true,
            &["prod-us-east", "eks-prod-ctx"],
        )
        .is_ok()
    );
}

#[tokio::test]
async fn bug_p1_06_p2_07_p2_14_aliases_promql_and_pf_preset_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let backend =
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap();

    // 1. Aliases round-trip via aliases.toml (`BUG-P1-06`).
    let mut global = BTreeMap::new();
    global.insert("pp".to_owned(), "pods".to_owned());
    let mut clusters = BTreeMap::new();
    clusters.insert(
        "prod-east".to_owned(),
        BTreeMap::from([("gw".to_owned(), "gateways".to_owned())]),
    );
    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::SaveAliases {
            aliases: global.clone(),
            cluster_aliases: clusters.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "SaveAliases failed: {res:?}");
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::AliasesLoaded { global: g, clusters: c } if g == &global && c == &clusters
    )));
    let (res, evs) = run_cmd(&backend, CoreCommand::LoadAliases).await;
    assert!(res.is_ok());
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::AliasesLoaded { global: g, clusters: c } if g == &global && c == &clusters
    )));

    // 2. PromQL snippets round-trip via promql.toml (`BUG-P2-07`).
    let snippets = vec![SavedPromQlSnippet {
        id: "err-rate".to_owned(),
        name: "HTTP 5xx Rate".to_owned(),
        category: "golden".to_owned(),
        query: "sum(rate(http_requests_total{status=~\"5..\"}[5m]))".to_owned(),
        description: "5xx RPS".to_owned(),
        unit: MetricUnit::CountPerSec,
    }];
    let (res, _) = run_cmd(
        &backend,
        CoreCommand::SavePromQlSnippets {
            snippets: snippets.clone(),
        },
    )
    .await;
    assert!(res.is_ok(), "SavePromQlSnippets failed: {res:?}");
    let (res, evs) = run_cmd(&backend, CoreCommand::LoadPromQlSnippets).await;
    assert!(res.is_ok());
    assert!(
        evs.iter()
            .any(|e| matches!(e, CoreEvent::PromQlSnippetsLoaded(s) if s == &snippets))
    );

    // 3. PortForward preset Save -> Delete persists to SQLite (`BUG-P2-14`).
    let pf_id = PortForwardId::new("pf-preset-1");
    let spec = PortForwardSpec {
        id: pf_id.clone(),
        cluster_id: ClusterId::from("dev"),
        namespace: "default".to_owned(),
        target: PortForwardTarget::Service {
            name: "api".to_owned(),
            service_port: 8080,
        },
        local_host: "127.0.0.1".to_owned(),
        local_port: 18080,
        friendly_alias: Some("api.localhost".to_owned()),
        auto_reconnect: true,
        allow_non_loopback: false,
    };
    let (res, evs) = run_cmd(&backend, CoreCommand::SavePortForwardPreset(spec)).await;
    assert!(res.is_ok());
    assert!(
        evs.iter()
            .any(|e| matches!(e, CoreEvent::SavedPortForwardsLoaded(list) if list.len() == 1))
    );

    let (res, evs) = run_cmd(&backend, CoreCommand::DeletePortForwardPreset { id: pf_id }).await;
    assert!(res.is_ok(), "DeletePortForwardPreset failed: {res:?}");
    assert!(
        evs.iter()
            .any(|e| matches!(e, CoreEvent::SavedPortForwardsLoaded(list) if list.is_empty()))
    );

    // Verify deleted preset stays deleted on fresh LoadSavedPortForwards.
    let (res, evs) = run_cmd(&backend, CoreCommand::LoadSavedPortForwards).await;
    assert!(res.is_ok());
    assert!(
        evs.iter()
            .any(|e| matches!(e, CoreEvent::SavedPortForwardsLoaded(list) if list.is_empty()))
    );

    backend.shutdown().await;
}

#[test]
fn bug_p2_01_strip_leading_rfc3339_timestamp_preserves_json_and_ansi() {
    let raw_json = "2026-12-20T17:20:33.123456789Z {\"level\":\"info\",\"msg\":\"ready\"}";
    let stripped =
        strip_leading_rfc3339_timestamp(raw_json, Some("2026-12-20T17:20:33.123456789Z"));
    assert_eq!(stripped, "{\"level\":\"info\",\"msg\":\"ready\"}");
    let parsed: serde_json::Value = serde_json::from_str(stripped).expect("valid JSON body");
    assert_eq!(parsed["msg"], "ready");

    // Also works without explicit `known_timestamp`.
    let raw_ansi = "2026-12-20T17:20:33Z \x1b[32mOK\x1b[0m booted";
    assert_eq!(
        strip_leading_rfc3339_timestamp(raw_ansi, None),
        "\x1b[32mOK\x1b[0m booted"
    );

    // Does NOT strip non-timestamp prefixes.
    assert_eq!(
        strip_leading_rfc3339_timestamp("INFO server started", None),
        "INFO server started"
    );
}

#[tokio::test]
async fn bug_19_and_bug_20_ai_prod_confirm_peek_and_agent_routing() {
    // 1. `build_acp_cli_args` passes `--model` for all ACP CLIs and ignores `"default"`.
    assert_eq!(
        build_acp_cli_args("claude", Some("claude-sonnet-4-5")).unwrap(),
        vec!["--print", "--model", "claude-sonnet-4-5"]
    );
    assert_eq!(
        build_acp_cli_args("codex", Some("o4-mini")).unwrap(),
        vec!["exec", "--model", "o4-mini", "-"]
    );
    assert_eq!(
        build_acp_cli_args("gemini", Some("gemini-2.5-pro")).unwrap()[0..2],
        ["--model", "gemini-2.5-pro"]
    );
    assert_eq!(
        build_acp_cli_args("opencode", Some("gpt-5")).unwrap(),
        vec!["run", "--model", "gpt-5"]
    );
    assert_eq!(
        build_acp_cli_args("aider", Some("sonnet")).unwrap()[0..2],
        ["--model", "sonnet"]
    );
    assert_eq!(
        build_acp_cli_args("claude", Some("default")).unwrap(),
        vec!["--print"]
    );
    assert!(build_acp_cli_args("claude", Some("--evil-flag")).is_err());

    // 2. `agent_id == "byok-http"` routes to HTTP BYOK even when `provider == AcpCli` (`BUG-20`).
    let ai_cfg = AiConfig {
        enabled: true,
        provider: AiProviderKind::AcpCli,
        endpoint_url: None,
        ..AiConfig::default()
    };
    let err = run_ai_prompt(
        &AiSessionId::new("sess-byok"),
        "byok-http",
        "why is pod crashing?",
        None,
        None,
        None,
        &ai_cfg,
        &MockKeychainBackend::new(),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        err.message.contains("endpoint_url"),
        "byok-http should route to HTTP BYOK (not `unknown ACP agent`), got: {}",
        err.message
    );

    // 3. `ApproveAiAction` peeks before `take()` on Prod so failed confirmation can retry (`BUG-19`).
    let backend = MockCoreBackend::new();
    let mut cfg = backend.config();
    let prod_cid = ClusterId::from(PROD_CLUSTER_ID);
    cfg.cluster_overrides.insert(
        prod_cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    let (res, _) = run_cmd(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await;
    assert!(res.is_ok());

    let (_, watch_evs) = run_cmd(
        &backend,
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![prod_cid.clone()],
            kind: ResourceKindRef::pod(),
            namespace: None,
            namespaces: Vec::new(),
        },
    )
    .await;
    let pod_key = watch_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ResourceBatch { upserts, .. } => upserts.first().map(|r| r.key.clone()),
            _ => None,
        })
        .expect("seeded prod pod expected");
    let pod_name = pod_key.name.clone();
    let (send_res, send_evs) = run_cmd(
        &backend,
        CoreCommand::SendAiPrompt {
            session_id: AiSessionId::new("sess-prod"),
            agent_id: "ollama".to_owned(),
            cluster_id: Some(prod_cid),
            context_key: Some(pod_key),
            prompt: format!("Please delete pod {pod_name}"),
        },
    )
    .await;
    assert!(send_res.is_ok(), "SendAiPrompt failed: {send_res:?}");
    let proposal_id = send_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::AiEvent(ev) => match ev.as_ref() {
                clustivo_types::AiEvent::ApprovalRequired(p) => Some(p.proposal_id.clone()),
                _ => None,
            },
            _ => None,
        })
        .expect("expected ApprovalRequired for delete prompt");

    // First attempt without confirmation_name fails with ConfirmationRequired...
    let (err_res, _) = run_cmd(
        &backend,
        CoreCommand::ApproveAiAction {
            proposal_id: proposal_id.clone(),
            confirmation_name: None,
        },
    )
    .await;
    assert_eq!(err_res.unwrap_err().kind, ErrorKind::ConfirmationRequired);

    // ...and proposal is STILL pending so retry with exact pod name succeeds!
    let (ok_res, evs) = run_cmd(
        &backend,
        CoreCommand::ApproveAiAction {
            proposal_id: proposal_id.clone(),
            confirmation_name: Some(pod_name),
        },
    )
    .await;
    assert!(
        ok_res.is_ok(),
        "retry ApproveAiAction with confirmation_name should succeed: {ok_res:?}"
    );
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::AiEvent(ai) if matches!(ai.as_ref(), clustivo_types::AiEvent::ActionApproved { proposal_id: id, .. } if id == &proposal_id)
    )));
}

#[tokio::test]
async fn bug_21_p5_05_p5_24_ephemeral_auth_tokens_and_mcp_get() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::new()))
            .unwrap(),
    );
    let dyn_backend: Arc<dyn CoreBackend> = Arc::clone(&backend) as Arc<dyn CoreBackend>;
    backend.set_web_server_backend(&dyn_backend);

    // Configure MCP on ephemeral port 0.
    let mut cfg = backend.config();
    cfg.mcp_config.port = 0;
    cfg.mcp_config.auth_token = None;
    let (res, _) = run_cmd(backend.as_ref(), CoreCommand::SaveConfig(Box::new(cfg))).await;
    assert!(res.is_ok());

    // Start MCP, Web Server, and Falco Webhook with auto-generated ephemeral tokens.
    let (res, _) = run_cmd(backend.as_ref(), CoreCommand::StartMcpServer).await;
    assert!(res.is_ok(), "StartMcpServer failed: {res:?}");
    let (res, _) = run_cmd(
        backend.as_ref(),
        CoreCommand::StartWebServer(Box::new(WebServerConfig {
            bind_address: "127.0.0.1:0".to_owned(),
            auth_token: None,
            ..WebServerConfig::default()
        })),
    )
    .await;
    assert!(res.is_ok(), "StartWebServer failed: {res:?}");
    let (res, _) = run_cmd(
        backend.as_ref(),
        CoreCommand::StartFalcoWebhookReceiver {
            port: 0,
            auth_token: None,
            cluster_id: Some(ClusterId::from("test-cluster")),
        },
    )
    .await;
    assert!(res.is_ok(), "StartFalcoWebhookReceiver failed: {res:?}");

    // Daemon idle checks see active web & falco listeners (`BUG-09`).
    assert!(backend.is_web_server_running());
    assert!(backend.is_falco_webhook_running());

    for svc in ["mcp", "web", "falco"] {
        let (res, evs) = run_cmd(
            backend.as_ref(),
            CoreCommand::GetEphemeralAuthToken {
                service: svc.to_owned(),
            },
        )
        .await;
        assert!(res.is_ok(), "GetEphemeralAuthToken({svc}) failed: {res:?}");
        let tok = evs.iter().find_map(|e| match e {
            CoreEvent::EphemeralAuthTokenReady { service, token } if service == svc => {
                token.as_ref().map(|s| s.expose_secret().to_owned())
            }
            _ => None,
        });
        let raw_tok = tok.unwrap_or_else(|| panic!("missing live token for {svc}"));
        assert!(raw_tok.len() >= 32, "expected high-entropy token for {svc}");
        // Must NEVER be persisted to config.toml!
        let cfg_text = std::fs::read_to_string(paths.config_toml_path()).unwrap_or_default();
        assert!(!cfg_text.contains(&raw_tok));
    }

    // MCP `GET /` returns 200 OK JSON capability metadata (not -32700 Parse error) (`BUG-21`).
    let mcp = LocalMcpServer::new();
    let mcp_cfg = McpConfig {
        port: 0,
        ..McpConfig::default()
    };
    let ds = Arc::new(StaticMcpDataSource::default());
    let state = mcp.start(mcp_cfg, ds).await.unwrap();
    let mcp_tok = mcp.active_auth_token().unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", state.port)).await.unwrap();
    let req = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {mcp_tok}\r\nConnection: close\r\n\r\n",
        state.port
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();
    let resp = String::from_utf8_lossy(&resp_bytes);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("\"clustivo-mcp\""), "{resp}");
    assert!(!resp.contains("-32700"), "{resp}");
    mcp.stop_async().await;

    backend.shutdown().await;
    assert!(!backend.is_web_server_running());
    assert!(!backend.is_falco_webhook_running());
}

#[tokio::test]
async fn bug_p5_23_p5_25_falco_webhook_chunked_and_standalone_observer() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let backend =
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap();

    let (pushed_tx, mut pushed_rx) = mpsc::channel::<CoreEvent>(16);
    backend.set_background_event_observer(Some(Arc::new(move |ev: &CoreEvent| {
        drop(pushed_tx.try_send(ev.clone()));
    })));

    let target_cid = ClusterId::from("prod-edge");
    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::StartFalcoWebhookReceiver {
            port: 0,
            auth_token: None,
            cluster_id: Some(target_cid.clone()),
        },
    )
    .await;
    assert!(res.is_ok());
    let bound_port = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::FalcoWebhookStatusUpdated(st) => Some(st.port),
            _ => None,
        })
        .expect("FalcoWebhookStatusUpdated");

    let (_, tok_evs) = run_cmd(
        &backend,
        CoreCommand::GetEphemeralAuthToken {
            service: "falco".to_owned(),
        },
    )
    .await;
    let bearer = tok_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::EphemeralAuthTokenReady {
                token: Some(secret),
                ..
            } => Some(secret.expose_secret().to_owned()),
            _ => None,
        })
        .expect("falco bearer token");

    // Send HTTP/1.1 `Transfer-Encoding: chunked` Falco JSON alert split across 2 chunks!
    let json_body = json!({
        "rule": "Terminal shell in container",
        "priority": "Warning",
        "output": "A shell was spawned in payments/api-0",
        "time": "2026-12-20T17:20:00Z",
        "output_fields": {
            "k8s.ns.name": "payments",
            "k8s.pod.name": "api-0"
        }
    })
    .to_string();
    let mid = json_body.len() / 2;
    let c1 = &json_body[..mid];
    let c2 = &json_body[mid..];
    let chunked_req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nAuthorization: Bearer {bearer}\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{:x}\r\n{c1}\r\n{:x}\r\n{c2}\r\n0\r\n\r\n",
        c1.len(),
        c2.len()
    );
    let mut stream = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
    stream.write_all(chunked_req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();
    let resp = String::from_utf8_lossy(&resp_bytes);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    // Standalone observer receives the live alert batch tagged with `target_cid`!
    let pushed = tokio::time::timeout(Duration::from_secs(3), pushed_rx.recv())
        .await
        .expect("standalone observer should receive live webhook push")
        .expect("channel open");
    match pushed {
        CoreEvent::RuntimeSecurityAlertsBatch { cluster_id, alerts } => {
            assert_eq!(cluster_id, target_cid);
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].rule_name, "Terminal shell in container");
        }
        other => panic!("expected RuntimeSecurityAlertsBatch, got {other:?}"),
    }

    // Oversized chunked body (> 256 KiB) must be rejected with 413 Payload Too Large.
    let big_chunk = "a".repeat(300 * 1024);
    let big_req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nAuthorization: Bearer {bearer}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{big_chunk}\r\n0\r\n\r\n",
        big_chunk.len()
    );
    let big_stream = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
    let (mut big_reader, mut big_writer) = big_stream.into_split();
    let req_bytes = big_req.into_bytes();
    let writer_task = tokio::spawn(async move {
        drop(big_writer.write_all(&req_bytes).await);
        drop(big_writer.shutdown().await);
    });
    let mut big_resp = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        big_reader.read_to_end(&mut big_resp),
    )
    .await
    .expect("413 response should arrive promptly")
    .unwrap();
    drop(writer_task.await);
    let big_str = String::from_utf8_lossy(&big_resp);
    assert!(
        big_str.starts_with("HTTP/1.1 413 Payload Too Large"),
        "{big_str}"
    );

    backend.shutdown().await;
}

#[tokio::test]
async fn bug_07_dual_log_merge_and_addendum_a_b() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    std::fs::create_dir_all(&paths.state_dir).unwrap();
    std::fs::write(
        paths.clustivo_log_file(),
        "2026-12-20T17:00:01Z ERROR clustivo_gui: gui log entry\n",
    )
    .unwrap();
    std::fs::write(
        paths.clustivo_daemon_log_file(),
        "2026-12-20T17:00:02Z ERROR clustivo_core::daemon: daemon log entry\n",
    )
    .unwrap();

    let backend =
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap();
    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::ListAppErrorLogs {
            filter: AppErrorLogFilter::default(),
        },
    )
    .await;
    assert!(res.is_ok());
    let entries = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsLoaded { entries, .. } => Some(entries),
            _ => None,
        })
        .expect("AppErrorLogsLoaded");
    assert!(
        entries.iter().any(|e| e.message.contains("gui log entry")),
        "expected gui log entry in merged logs: {entries:?}"
    );
    assert!(
        entries
            .iter()
            .any(|e| e.message.contains("daemon log entry")),
        "expected daemon log entry in merged logs: {entries:?}"
    );

    // Addendum A: Idempotent StopPortForward on missing/already-stopped PF returns Ok(()).
    let (stop_real, _) = run_cmd(
        &backend,
        CoreCommand::StopPortForward {
            id: PortForwardId::new("pf-already-stopped"),
        },
    )
    .await;
    assert!(
        stop_real.is_ok(),
        "RealCoreBackend StopPortForward must be idempotent: {stop_real:?}"
    );
    let mock = MockCoreBackend::new();
    let (stop_mock, _) = run_cmd(
        &mock,
        CoreCommand::StopPortForward {
            id: PortForwardId::new("pf-already-stopped"),
        },
    )
    .await;
    assert!(stop_mock.is_ok());

    // Addendum B: ASCII ` - ` (no em-dash `—`) in Occurrences Markdown timestamp range.
    let entry = AppErrorLogEntry {
        id: 1,
        timestamp_epoch_ms: 1_750_000_000_000,
        severity: AppErrorSeverity::Error,
        source: AppErrorSource::Core,
        target: "clustivo_core".to_owned(),
        error_kind: None,
        error_code: None,
        os_errno: None,
        cluster_id: None,
        message: "sample error".to_owned(),
        detail: None,
        callsite: None,
        thread_name: None,
        span_trace: Vec::new(),
        session_id: None,
        app_version: None,
        schema_version: None,
        origin: AppErrorLogOrigin::Live,
        occurrence_count: 3,
        first_seen_epoch_ms: Some(1_750_000_000_000),
        last_seen_epoch_ms: Some(1_750_000_060_000),
    };
    let (md, _) = format_single_error_markdown(
        &entry,
        &PlatformProfile::default(),
        &ClustivoDiagnosticEnv::default(),
    );
    assert!(md.contains("- **Occurrences:** `3x ("), "{md}");
    assert!(!md.contains('—'), "Occurrences must use ASCII ` - `: {md}");

    backend.shutdown().await;
}

#[tokio::test]
async fn bug_p5_01_p5_28_config_loaded_and_keychain_preservation() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let sync_dir = tmp.path().join("sync-space");
    std::fs::create_dir_all(&sync_dir).unwrap();

    let backend =
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap();

    // 1. ConfigureTeamSync stores passphrase ref & emits `ConfigLoaded`.
    let base_sync = TeamSyncConfig {
        enabled: true,
        space_id: "platform-team".to_owned(),
        space_name: "Platform Team".to_owned(),
        backend: TeamSyncBackendKind::LocalDirectory {
            path: sync_dir.to_string_lossy().into_owned(),
        },
        keychain_passphrase_ref: None,
        allow_import_plugins: false,
        last_synced_revision: 0,
        last_synced_sha256: None,
    };
    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::ConfigureTeamSync {
            config: Box::new(base_sync.clone()),
            passphrase: Some(RedactedSecret::new("team-passphrase-super-secret")),
            backend_secret: None,
        },
    )
    .await;
    assert!(res.is_ok(), "ConfigureTeamSync failed: {res:?}");
    let loaded_cfg = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ConfigLoaded(cfg) => Some(cfg.as_ref()),
            _ => None,
        })
        .expect("ConfigureTeamSync must emit ConfigLoaded");
    let stored_ref = loaded_cfg
        .team_sync
        .keychain_passphrase_ref
        .clone()
        .expect("keychain_passphrase_ref must be set");

    // 2. Re-saving TeamSync with `keychain_passphrase_ref: None, passphrase: None` preserves ref!
    let mut toggled = base_sync;
    toggled.allow_import_plugins = true;
    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::ConfigureTeamSync {
            config: Box::new(toggled),
            passphrase: None,
            backend_secret: None,
        },
    )
    .await;
    assert!(res.is_ok());
    let loaded_cfg2 = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ConfigLoaded(cfg) => Some(cfg.as_ref()),
            _ => None,
        })
        .expect("second ConfigureTeamSync must emit ConfigLoaded");
    assert_eq!(
        loaded_cfg2.team_sync.keychain_passphrase_ref.as_deref(),
        Some(stored_ref.as_str())
    );
    assert!(loaded_cfg2.team_sync.allow_import_plugins);

    // 3. WASM Install / Enable / Remove ALL emit `ConfigLoaded` (`BUG-P5-28`).
    let ext_src = tmp.path().join("ext-src");
    std::fs::create_dir_all(&ext_src).unwrap();
    std::fs::write(
        ext_src.join("clustivo-extension.toml"),
        "id = \"owner-col\"\nname = \"Owner Col\"\nversion = \"0.1.0\"\nabi_version = 1\nentrypoint_wasm = \"ext.wasm\"\ncapabilities = [\"custom_column\"]\n",
    )
    .unwrap();
    let wasm = encode_wasm_with_abi_v1_descriptor(
        r#"{"abi_version":1,"custom_column":{"header":"Owner","json_pointer":"/metadata/labels/team","default":"-"}}"#,
    );
    std::fs::write(ext_src.join("ext.wasm"), wasm).unwrap();

    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::InstallWasmExtension(WasmExtensionInstallSpec {
            source_path: ext_src.to_string_lossy().into_owned(),
            expected_sha256: None,
            enable_after_install: true,
        }),
    )
    .await;
    assert!(res.is_ok());
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::ConfigLoaded(cfg) if cfg.enabled_wasm_extensions.iter().any(|id| id == "owner-col")
    )));

    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::SetWasmExtensionEnabled {
            extension_id: "owner-col".to_owned(),
            enabled: false,
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::ConfigLoaded(cfg) if !cfg.enabled_wasm_extensions.iter().any(|id| id == "owner-col")
    )));

    let (res, evs) = run_cmd(
        &backend,
        CoreCommand::RemoveWasmExtension {
            extension_id: "owner-col".to_owned(),
        },
    )
    .await;
    assert!(res.is_ok());
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::ConfigLoaded(_))));

    backend.shutdown().await;
}

#[test]
fn bug_p5_12_p5_10_bug_22_and_web_assets_sse_parsing() {
    // 1. `BUG-P5-12`: GitOps PR preview includes `git push --set-upstream -- origin HEAD:<branch>`
    // BEFORE `gh pr create` / `glab mr create`, and omits push for `GitLocalOnly`.
    let repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    let plan = OptimizationPlan {
        cluster_id: ClusterId::from("prod"),
        proposals: vec![OptimizationProposal {
            id: "opt-1".to_owned(),
            category: OptimizationCategory::Rightsizing,
            target: ObjectKey {
                cluster_id: ClusterId::from("prod"),
                kind: ResourceKindRef::deployment(),
                namespace: Some("payments".to_owned()),
                name: "api".to_owned(),
                uid: ResourceUid::new("u1"),
            },
            title: "Rightsize api".to_owned(),
            rationale: "Lower CPU".to_owned(),
            risk_level: "low".to_owned(),
            suggested_file_path: "apps/payments/api.yaml".to_owned(),
            before_yaml: "replicas: 2\n".to_owned(),
            after_yaml: "replicas: 2\n".to_owned(),
            unified_diff: String::new(),
            estimated_monthly_savings_usd: Some(10.0),
        }],
        total_estimated_monthly_savings_usd: 10.0,
        pr_title: "chore: optimize".to_owned(),
        pr_body_markdown: "summary".to_owned(),
        generated_at_epoch_ms: 0,
    };

    for (forge, cli_prefix) in [
        (GitForgeCliKind::GitHubGh, "gh pr create"),
        (GitForgeCliKind::GitLabGlab, "glab mr create"),
    ] {
        let preview = preview_gitops_pr(
            &GitOpsPrRequest {
                cluster_id: ClusterId::from("prod"),
                repo_path: repo.path().to_string_lossy().into_owned(),
                branch_name: "clustivo/opt-42".to_owned(),
                base_branch: "main".to_owned(),
                forge_cli: forge,
                dry_run: true,
                ..GitOpsPrRequest::default()
            },
            &plan,
        )
        .unwrap();
        let push_pos = preview
            .command_preview
            .iter()
            .position(|c| c == "git push --set-upstream -- origin HEAD:clustivo/opt-42")
            .expect("push must appear in command_preview");
        let forge_pos = preview
            .command_preview
            .iter()
            .position(|c| c.starts_with(cli_prefix))
            .expect("forge command must appear in command_preview");
        assert!(push_pos < forge_pos, "git push must run before forge CLI");
    }

    let local_preview = preview_gitops_pr(
        &GitOpsPrRequest {
            cluster_id: ClusterId::from("prod"),
            repo_path: repo.path().to_string_lossy().into_owned(),
            branch_name: "clustivo/opt-42".to_owned(),
            base_branch: "main".to_owned(),
            forge_cli: GitForgeCliKind::GitLocalOnly,
            dry_run: true,
            ..GitOpsPrRequest::default()
        },
        &plan,
    )
    .unwrap();
    assert!(
        !local_preview
            .command_preview
            .iter()
            .any(|c| c.starts_with("git push")),
        "GitLocalOnly must not push"
    );

    // 2. `BUG-P5-10`: `build_hubble_batch_from_records` computes true windowed RPS.
    let mut flows = Vec::with_capacity(300);
    for i in 0..300_i64 {
        flows.push(HubbleFlowRecord {
            timestamp_epoch_ms: 1_750_000_000_000 + i * 1_000,
            source_namespace: "payments".to_owned(),
            source_workload: "gateway".to_owned(),
            source_pod: "gateway-0".to_owned(),
            dest_namespace: "payments".to_owned(),
            dest_workload: "checkout".to_owned(),
            dest_pod: "checkout-0".to_owned(),
            protocol: HubbleL7Protocol::Http,
            verdict: HubbleVerdict::Forwarded,
            l7_summary: Some("GET /checkout 200".to_owned()),
            status_code: Some(200),
            latency_ms: Some(12.0),
            ..HubbleFlowRecord::default()
        });
    }
    let batch = build_hubble_batch_from_records(ClusterId::from("prod"), flows);
    assert_eq!(batch.topology_edges.len(), 1);
    let rps = batch.topology_edges[0].requests_per_sec;
    assert!(
        (rps - 1.0).abs() < 0.05,
        "expected ~1.0 rps over 299s window, got {rps}"
    );

    // 3. `BUG-22`: WASM section ordering allows DataCount(12) between Element(9) and Code(10).
    let mut valid_wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // Element(9) len 0, DataCount(12) len 0, Code(10) len 0, Data(11) len 0
    valid_wasm.extend_from_slice(&[9, 0, 12, 0, 10, 0, 11, 0]);
    let info = verify_wasm_binary_header(&valid_wasm).expect("valid DataCount before Code/Data");
    assert_eq!(info.section_ids, vec![9, 12, 10, 11]);

    // Code(10) before DataCount(12) MUST be rejected!
    let mut invalid_wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    invalid_wasm.extend_from_slice(&[10, 0, 12, 0]);
    assert!(verify_wasm_binary_header(&invalid_wasm).is_err());

    // 4. `BUG-P5-06`: `APP_JS` parses SSE JSON frames (`JSON.parse`) and skips `: keepalive`.
    assert!(APP_JS.contains("JSON.parse(raw)"));
    assert!(APP_JS.contains("trimmed.startsWith(\":\")"));
}

#[tokio::test]
async fn bug_p5_06_web_sse_query_params_and_bug_13_sbom_only_and_p1_13_node_topology() {
    // 1. Web Console SSE endpoint honors `?follow=false&container=app&tail=10&previous=false`.
    let mock = Arc::new(MockCoreBackend::new());
    let dyn_mock: Arc<dyn CoreBackend> = Arc::clone(&mock) as Arc<dyn CoreBackend>;
    let server = WebConsoleServer::new();
    let state = server
        .start(
            WebServerConfig {
                bind_address: "127.0.0.1:0".to_owned(),
                ..WebServerConfig::default()
            },
            dyn_mock,
        )
        .await
        .unwrap();
    let token = server.active_auth_token().unwrap();
    let addr = state.bind_address;
    let (_, watch_evs) = run_cmd(
        mock.as_ref(),
        CoreCommand::WatchResourceKind {
            cluster_ids: vec![ClusterId::from(DEV_CLUSTER_ID)],
            kind: ResourceKindRef::pod(),
            namespace: None,
            namespaces: Vec::new(),
        },
    )
    .await;
    let dev_pod = watch_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ResourceBatch { upserts, .. } => upserts.first().map(|r| r.key.clone()),
            _ => None,
        })
        .expect("seeded dev pod expected");
    let dev_ns = dev_pod.namespace.as_deref().unwrap_or("default");
    let dev_pod_name = &dev_pod.name;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let req = format!(
        "GET /api/v1/clusters/{DEV_CLUSTER_ID}/logs/{dev_ns}/{dev_pod_name}?follow=false&container=app&tail=5&previous=false HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();
    let resp = String::from_utf8_lossy(&resp_bytes);
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("Content-Type: text/event-stream"), "{resp}");
    assert!(resp.contains("data: {"), "{resp}");
    server.stop_async().await;

    // 2. `BUG-13`: `RunTrivyScan` with `skip_cve: true` returns `SecurityReportKind::SbomReport`
    // with zero CVE items.
    let (res, evs) = run_cmd(
        mock.as_ref(),
        CoreCommand::RunTrivyScan {
            cluster_id: ClusterId::from(DEV_CLUSTER_ID),
            target_image: Some("nginx:1.27".to_owned()),
            manifest_yaml: None,
            include_sbom: true,
            skip_cve: true,
        },
    )
    .await;
    assert!(res.is_ok());
    let reports = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::SecurityReportsReady { reports, .. } => Some(reports),
            _ => None,
        })
        .expect("SecurityReportsReady");
    assert_eq!(reports[0].kind, SecurityReportKind::SbomReport);
    assert!(reports[0].items.is_empty());
    assert!(reports[0].sbom_component_count.is_some());

    // 3. `BUG-P1-13`: `NodeTopologyCard` carries `zone`, `arch`, `is_spot`, `kubelet_version`,
    // and `kubelet_version_skew` through `BuildNodeTopology`.
    let (res, evs) = run_cmd(
        mock.as_ref(),
        CoreCommand::BuildNodeTopology {
            cluster_id: ClusterId::from(PROD_CLUSTER_ID),
        },
    )
    .await;
    assert!(res.is_ok());
    let topo = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::NodeTopologyReady(t) => Some(t),
            _ => None,
        })
        .expect("NodeTopologyReady");
    let first_node = &topo.regions[0].zones[0].nodes[0];
    assert!(!first_node.zone.is_empty());
    // Ensure new fields exist and serialize cleanly.
    let serialized = serde_json::to_string(first_node).unwrap();
    assert!(serialized.contains("\"is_spot\""));
    assert!(serialized.contains("\"kubelet_version_skew\""));
}

#[tokio::test]
async fn bug_08_part4_update_check_unavailable_not_persisted_to_sqlite() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let backend =
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new())).unwrap();

    // Point update check at an unreachable local proxy so it fails with UpdateCheckUnavailable
    // (or returns UpdateState::Unavailable) and assert ZERO UpdateCheckUnavailable rows are
    // persisted to SQLite `app_error_logs`.
    let mut cfg = backend.config();
    cfg.network_profiles.push(NetworkProfile {
        id: "closed-proxy".to_owned(),
        name: "Closed Proxy".to_owned(),
        transport: NetworkTransport::HttpProxy {
            url: "http://127.0.0.1:1".to_owned(),
            username: None,
        },
        no_proxy: Vec::new(),
        keychain_secret_ref: None,
    });
    let (res, _) = run_cmd(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await;
    assert!(res.is_ok());

    drop(run_cmd(&backend, CoreCommand::CheckForUpdates { force: true }).await);
    let (list_res, evs) = run_cmd(
        &backend,
        CoreCommand::ListAppErrorLogs {
            filter: AppErrorLogFilter::default(),
        },
    )
    .await;
    assert!(list_res.is_ok());
    let entries = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::AppErrorLogsLoaded { entries, .. } => Some(entries),
            _ => None,
        })
        .expect("AppErrorLogsLoaded");
    assert!(
        !entries
            .iter()
            .any(|e| e.error_kind == Some(ErrorKind::UpdateCheckUnavailable)),
        "UpdateCheckUnavailable must never be persisted to app_error_logs: {entries:?}"
    );
    backend.shutdown().await;
}

#[tokio::test]
async fn bug_p5_12_execute_gitops_pr_pushes_to_origin_before_forge() {
    use clustivo_core::execute_gitops_pr;
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let work = tmp.path().join("repo");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();

    let run_git = |dir: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&bare, &["init", "--bare"]);
    run_git(&work, &["init"]);
    run_git(&work, &["config", "user.email", "ci@clustivo.dev"]);
    run_git(&work, &["config", "user.name", "Clustivo CI"]);
    std::fs::write(work.join("README.md"), "# repo\n").unwrap();
    run_git(&work, &["add", "README.md"]);
    run_git(&work, &["commit", "-m", "init"]);
    run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()]);

    let plan = OptimizationPlan {
        cluster_id: ClusterId::from("prod"),
        proposals: vec![OptimizationProposal {
            id: "opt-push".to_owned(),
            category: OptimizationCategory::Rightsizing,
            target: ObjectKey {
                cluster_id: ClusterId::from("prod"),
                kind: ResourceKindRef::deployment(),
                namespace: Some("payments".to_owned()),
                name: "api".to_owned(),
                uid: ResourceUid::new("u-push"),
            },
            title: "Rightsize api".to_owned(),
            rationale: "Lower CPU".to_owned(),
            risk_level: "low".to_owned(),
            suggested_file_path: "apps/payments/api.yaml".to_owned(),
            before_yaml: "replicas: 2\n".to_owned(),
            after_yaml: "apiVersion: apps/v1\nkind: Deployment\n".to_owned(),
            unified_diff: String::new(),
            estimated_monthly_savings_usd: Some(5.0),
        }],
        total_estimated_monthly_savings_usd: 5.0,
        pr_title: "chore: opt".to_owned(),
        pr_body_markdown: "summary".to_owned(),
        generated_at_epoch_ms: 0,
    };

    // Execute with GitHubGh: even if `gh` isn't installed or fails auth against local bare repo,
    // `git push --set-upstream -- origin HEAD:clustivo/opt-push` MUST have already pushed the
    // branch to the bare `origin` remote!
    drop(
        execute_gitops_pr(
            &GitOpsPrRequest {
                cluster_id: ClusterId::from("prod"),
                repo_path: work.to_string_lossy().into_owned(),
                branch_name: "clustivo/opt-push".to_owned(),
                base_branch: "main".to_owned(),
                forge_cli: GitForgeCliKind::GitHubGh,
                dry_run: false,
                ..GitOpsPrRequest::default()
            },
            &plan,
            None,
            1_750_000_000_000,
        )
        .await,
    );

    let out = Command::new("git")
        .current_dir(&bare)
        .args(["branch", "--list", "clustivo/opt-push"])
        .output()
        .expect("git branch --list");
    let branches = String::from_utf8_lossy(&out.stdout);
    assert!(
        branches.contains("clustivo/opt-push"),
        "expected branch `clustivo/opt-push` pushed to bare origin before forge CLI, got: {branches}"
    );
}

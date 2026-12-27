//! Wave 3 security & contract tests for `UPG-3` (RO proxy audit sink + MCP Resources/Prompts)
//! and `P1-4` (`MutationAction::LocalDevPodAction` & `SafetyGuard` enforcement).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use clustivo_core::{
    BreakGlassStore, ImpersonationStore, K8sReadOnlyProxyConfig, K8sReadOnlyProxyHandle,
    K8sReadOnlyUpstream, MAX_RO_PROXY_AUDIT_PATH_CHARS, McpDataSource, MutationAction,
    REDACTED_MARKER, SafetyGuard, SharedRoProxyAuditSink, dispatch_jsonrpc_message,
    sanitize_ro_proxy_audit_path,
};
use clustivo_types::{
    AppConfig, BreakGlassDuration, ClusterEnvironment, ClusterId, ClusterSnapshot,
    ClusterUserSettings, CoreCommand, ErrorKind, HelmReleaseSummary, ImpersonationSpec,
    LocalClusterActionKind, LocalClusterActionSpec, LocalClusterProvider, McpConfig, ObjectKey,
    ResourceKindRef, ResourceRecord, ResourceUid, SessionImpersonationState,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct ScriptedUpstream;

#[async_trait]
impl K8sReadOnlyUpstream for ScriptedUpstream {
    async fn forward_readonly(
        &self,
        _method: &str,
        path_and_query: &str,
        _accept: Option<&str>,
        _max_response_bytes: usize,
    ) -> Result<(u16, String, Vec<u8>), clustivo_types::AppError> {
        if path_and_query.contains("bad-ct") {
            return Ok((
                200,
                "application/yaml".to_owned(),
                b"data:\n  release: H4sI-should-be-blocked\n".to_vec(),
            ));
        }
        let body = json!({
            "kind": "PodList",
            "items": [{
                "metadata": {
                    "name": "web-0",
                    "namespace": "payments",
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration":
                            "{\"kind\":\"Pod\",\"metadata\":{\"name\":\"web-0\"},\"spec\":{\"containers\":[{\"name\":\"app\",\"env\":[{\"name\":\"DB_PASSWORD\",\"value\":\"lac-secret-999\"}]}]}}"
                    }
                },
                "spec": {
                    "containers": [{
                        "name": "app",
                        "env": [
                            { "name": "API_TOKEN", "value": "env-secret-888" },
                            { "name": "LOG_LEVEL", "value": "info" }
                        ]
                    }]
                }
            }]
        });
        Ok((
            200,
            "application/json".to_owned(),
            serde_json::to_vec(&body).unwrap_or_default(),
        ))
    }
}

async fn send_http(port: u16, req: &str) -> Result<String, std::io::Error> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[test]
fn ro_proxy_audit_path_sanitizer_strips_query_fragment_redacts_and_caps() {
    let raw = "/api/v1/namespaces/payments/pods?token=query-secret#frag-secret";
    let clean = sanitize_ro_proxy_audit_path(raw);
    assert_eq!(clean, "/api/v1/namespaces/payments/pods");
    assert!(!clean.contains("query-secret"));
    assert!(!clean.contains("frag-secret"));

    let with_bearer = "/api/v1/pods/Authorization: Bearer super-secret-tok";
    let redacted = sanitize_ro_proxy_audit_path(with_bearer);
    assert!(!redacted.contains("super-secret-tok"));

    let long_path = format!("/api/v1/{}?x=1#y=2", "a".repeat(400));
    let capped = sanitize_ro_proxy_audit_path(&long_path);
    assert_eq!(capped.chars().count(), MAX_RO_PROXY_AUDIT_PATH_CHARS);
    assert!(!capped.contains('?'));
    assert!(!capped.contains('#'));
}

#[tokio::test]
async fn ro_proxy_audit_sink_counts_403_406_redactions_and_strips_query_fragment()
-> Result<(), Box<dyn std::error::Error>> {
    let sink = SharedRoProxyAuditSink::new();
    let proxy = K8sReadOnlyProxyHandle::start(
        K8sReadOnlyProxyConfig {
            cluster_id: ClusterId::from("audit-c"),
            default_namespace: Some("payments".to_owned()),
            allowed_namespaces: vec!["payments".to_owned()],
            io_timeout: None,
            audit_sink: Some(Arc::clone(&sink)),
        },
        Arc::new(ScriptedUpstream),
    )
    .await?;

    let port = proxy.port();
    let tok = proxy.bearer_token().to_owned();

    // 1. Allowed GET with query string and secret-bearing upstream JSON.
    let r_ok = send_http(
        port,
        &format!(
            "GET /api/v1/namespaces/payments/pods?token=q-tok-123 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert!(r_ok.starts_with("HTTP/1.1 200 OK"), "{r_ok}");
    assert!(!r_ok.contains("env-secret-888"));
    assert!(!r_ok.contains("lac-secret-999"));
    assert!(r_ok.contains(REDACTED_MARKER));

    // 1b. Blocked request target containing a `#` fragment (403, query/fragment stripped in audit).
    let r_403_frag = send_http(
        port,
        &format!(
            "GET /api/v1/namespaces/payments/pods?token=q-tok-123#frag-456 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert!(
        r_403_frag.starts_with("HTTP/1.1 403 Forbidden"),
        "{r_403_frag}"
    );

    // 2. Blocked /secrets (403).
    let r_403_sec = send_http(
        port,
        &format!(
            "GET /api/v1/namespaces/payments/secrets?key=s-tok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert!(r_403_sec.starts_with("HTTP/1.1 403 Forbidden"));

    // 3. Blocked DELETE (403).
    let r_403_del = send_http(
        port,
        &format!(
            "DELETE /api/v1/namespaces/payments/pods/web-0 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert!(r_403_del.starts_with("HTTP/1.1 403 Forbidden"));

    // 4. Blocked unsupported Content-Type (406).
    let r_406 = send_http(
        port,
        &format!(
            "GET /api/v1/namespaces/payments/pods/bad-ct HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await?;
    assert!(r_406.starts_with("HTTP/1.1 406 Not Acceptable"));

    let summary = sink.snapshot();
    assert_eq!(summary.total_requests, 5);
    assert_eq!(summary.allowed_count, 1);
    assert_eq!(summary.blocked_403_count, 3);
    assert_eq!(summary.blocked_406_count, 1);
    assert!(summary.total_redacted_fields >= 2, "{summary:?}");
    for entry in &summary.recent_entries {
        assert!(!entry.path.contains('?'), "query leaked: {}", entry.path);
        assert!(!entry.path.contains('#'), "fragment leaked: {}", entry.path);
        assert!(!entry.path.contains("q-tok-123"));
        assert!(!entry.path.contains("frag-456"));
        assert!(!entry.path.contains("s-tok"));
    }

    proxy.stop_async().await;
    Ok(())
}

struct SecurityMcpDs {
    snapshots: BTreeMap<ClusterId, ClusterSnapshot>,
    logs: BTreeMap<(ClusterId, String, String), Vec<String>>,
    helm: BTreeMap<ClusterId, Vec<HelmReleaseSummary>>,
}

impl McpDataSource for SecurityMcpDs {
    fn list_cluster_ids(&self) -> Vec<ClusterId> {
        self.snapshots.keys().cloned().collect()
    }
    fn get_snapshot(&self, cid: &ClusterId) -> Option<ClusterSnapshot> {
        self.snapshots.get(cid).cloned()
    }
    fn get_recent_logs(&self, cid: &ClusterId, ns: &str, pod: &str) -> Vec<String> {
        self.logs
            .get(&(cid.clone(), ns.to_owned(), pod.to_owned()))
            .cloned()
            .unwrap_or_default()
    }
    fn list_helm_releases(&self, cid: &ClusterId, ns: Option<&str>) -> Vec<HelmReleaseSummary> {
        self.helm
            .get(cid)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| ns.is_none_or(|n| r.namespace == n))
            .collect()
    }
}

fn build_security_mcp_fixture() -> (SecurityMcpDs, McpConfig) {
    let allowed = ClusterId::from("allowed-c");
    let denied = ClusterId::from("denied-c");
    let mut snap = ClusterSnapshot {
        cluster_id: allowed.clone(),
        cluster_name: "allowed-c".to_owned(),
        namespaces: vec!["payments".to_owned(), "kube-system".to_owned()],
        ..ClusterSnapshot::default()
    };

    let mut pod_annotations = BTreeMap::new();
    pod_annotations.insert(
        "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
        "{\"kind\":\"Pod\",\"spec\":{\"containers\":[{\"name\":\"api\",\"env\":[{\"name\":\"JWT_SECRET\",\"value\":\"lac-jwt-secret-777\"}]}]}}".to_owned(),
    );
    let pod_rec = ResourceRecord {
        key: ObjectKey {
            cluster_id: allowed.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("payments".to_owned()),
            name: "api-0".to_owned(),
            uid: ResourceUid::from("pod-uid-1"),
        },
        status_phase: "Running".to_owned(),
        annotations: pod_annotations,
        summary_json: Some(Arc::new(json!({
            "spec": {
                "containers": [{
                    "name": "api",
                    "env": [
                        { "name": "STRIPE_SECRET_KEY", "value": "sk-live-secret-555" },
                        { "name": "MODE", "value": "prod" }
                    ]
                }]
            }
        }))),
        ..ResourceRecord::default()
    };
    let secret_ns_pod = ResourceRecord {
        key: ObjectKey {
            cluster_id: allowed.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some("kube-system".to_owned()),
            name: "coredns-0".to_owned(),
            uid: ResourceUid::from("pod-uid-2"),
        },
        status_phase: "Running".to_owned(),
        ..ResourceRecord::default()
    };
    snap.resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        Arc::new(vec![pod_rec, secret_ns_pod]),
    );

    let event_rec = ResourceRecord {
        key: ObjectKey {
            cluster_id: allowed.clone(),
            kind: ResourceKindRef::event(),
            namespace: Some("payments".to_owned()),
            name: "api-ev-1".to_owned(),
            uid: ResourceUid::from("ev-uid-1"),
        },
        status_phase: "Warning".to_owned(),
        summary_json: Some(Arc::new(json!({
            "message": "auth failed with token=event-secret-444"
        }))),
        ..ResourceRecord::default()
    };
    snap.resources_by_kind.insert(
        ResourceKindRef::event().canonical_key(),
        Arc::new(vec![event_rec]),
    );

    let mut snapshots = BTreeMap::new();
    snapshots.insert(allowed.clone(), snap);
    snapshots.insert(
        denied,
        ClusterSnapshot {
            cluster_id: ClusterId::from("denied-c"),
            namespaces: vec!["payments".to_owned()],
            ..ClusterSnapshot::default()
        },
    );

    let mut logs = BTreeMap::new();
    logs.insert(
        (allowed.clone(), "payments".to_owned(), "api-0".to_owned()),
        vec!["Authorization: Bearer log-secret-333".to_owned()],
    );

    let mut helm = BTreeMap::new();
    helm.insert(
        allowed.clone(),
        vec![
            HelmReleaseSummary {
                name: "payments-api".to_owned(),
                namespace: "payments".to_owned(),
                ..HelmReleaseSummary::default()
            },
            HelmReleaseSummary {
                name: "system-agent".to_owned(),
                namespace: "kube-system".to_owned(),
                ..HelmReleaseSummary::default()
            },
        ],
    );

    let cfg = McpConfig {
        enabled: true,
        read_only: true,
        allowed_clusters: vec![allowed],
        allowed_namespaces: vec!["payments".to_owned()],
        allow_cluster_scoped: false,
        ..McpConfig::default()
    };

    (
        SecurityMcpDs {
            snapshots,
            logs,
            helm,
        },
        cfg,
    )
}

#[test]
fn mcp_initialize_and_lists_advertise_resources_and_prompts_with_allowlists() {
    let (ds, cfg) = build_security_mcp_fixture();

    let init = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert!(init["result"]["capabilities"]["resources"].is_object());
    assert!(init["result"]["capabilities"]["prompts"].is_object());

    let tools = dispatch_jsonrpc_message(
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }).to_string(),
        &ds,
        &cfg,
    );
    assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(28));

    let resources = dispatch_jsonrpc_message(
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {} }).to_string(),
        &ds,
        &cfg,
    );
    let res_text = resources.to_string();
    assert!(res_text.contains("allowed-c"));
    assert!(!res_text.contains("denied-c"));
    assert!(!res_text.contains("kube-system"));

    let prompts = dispatch_jsonrpc_message(
        &json!({ "jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {} }).to_string(),
        &ds,
        &cfg,
    );
    assert_eq!(
        prompts["result"]["prompts"].as_array().map(Vec::len),
        Some(4)
    );
}

#[test]
fn mcp_resources_read_blocks_encoded_secrets_traversal_and_redacts_payloads() {
    let (ds, cfg) = build_security_mcp_fixture();

    for blocked_uri in [
        "clustivo://cluster/allowed-c/namespaces/payments/secrets",
        "clustivo://cluster/allowed-c/namespaces/payments/%2573ecrets/db-pass",
        "clustivo://cluster/allowed-c/namespaces/payments/%25252573ecrets/db-pass",
        "clustivo://cluster/allowed-c/namespaces/payments/podcertificaterequests",
        "clustivo://cluster/allowed-c/namespaces/payments/serviceaccounts/default/token",
        "clustivo://cluster/allowed-c/tokenreviews",
        "clustivo://cluster/allowed-c/certificatesigningrequests",
        "clustivo://cluster/allowed-c/namespaces/payments/workloads/../../kube-system/pods",
        "clustivo://cluster/allowed-c/namespaces/payments/workloads%ZZ",
        "clustivo://cluster/allowed-c/namespaces/payments/workloads?token=abc",
        "clustivo://cluster/allowed-c/namespaces/payments/workloads#frag",
        "clustivo://cluster/denied-c/snapshot",
        "clustivo://cluster/allowed-c/namespaces/kube-system/workloads",
        "clustivo://cluster/allowed-c/namespaces/kube-system/events",
    ] {
        let resp = dispatch_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "resources/read",
                "params": { "uri": blocked_uri }
            })
            .to_string(),
            &ds,
            &cfg,
        );
        assert!(
            resp.get("error").is_some(),
            "expected URI `{blocked_uri}` to be rejected, got: {resp}"
        );
    }

    // Workloads read succeeds & redacts Pod env + last-applied-configuration.
    let workloads = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "resources/read",
            "params": { "uri": "clustivo://cluster/allowed-c/namespaces/payments/workloads" }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    let w_text = workloads["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(w_text.contains("api-0"), "{w_text}");
    assert!(!w_text.contains("sk-live-secret-555"), "{w_text}");
    assert!(!w_text.contains("lac-jwt-secret-777"), "{w_text}");
    assert!(w_text.contains(REDACTED_MARKER), "{w_text}");

    // Events read redacts inline event token.
    let events = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "resources/read",
            "params": { "uri": "clustivo://cluster/allowed-c/namespaces/payments/events" }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    let e_text = events["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(!e_text.contains("event-secret-444"), "{e_text}");

    // Helm read filters out disallowed namespaces.
    let helm = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "resources/read",
            "params": { "uri": "clustivo://cluster/allowed-c/helm" }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    let h_text = helm["result"]["contents"][0]["text"].as_str().unwrap_or("");
    assert!(h_text.contains("payments-api"), "{h_text}");
    assert!(!h_text.contains("system-agent"), "{h_text}");
}

#[test]
fn mcp_prompts_get_enforces_allowlists_and_redacts_context() {
    let (ds, mut cfg) = build_security_mcp_fixture();

    // Disallowed cluster rejected.
    let bad_cluster = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "prompts/get",
            "params": {
                "name": "triage-pod",
                "arguments": { "cluster_id": "denied-c", "namespace": "payments", "pod": "api-0" }
            }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    assert!(bad_cluster.get("error").is_some());

    // Disallowed namespace rejected.
    let bad_ns = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "prompts/get",
            "params": {
                "name": "audit-namespace",
                "arguments": { "cluster_id": "allowed-c", "namespace": "kube-system" }
            }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    assert!(bad_ns.get("error").is_some());

    // Omitting namespace blocked when allow_cluster_scoped == false.
    let no_ns_blocked = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "prompts/get",
            "params": {
                "name": "audit-namespace",
                "arguments": { "cluster_id": "allowed-c" }
            }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    assert!(no_ns_blocked.get("error").is_some());

    // Allowed triage-pod redacts secret in logs & Pod env.
    let ok_prompt = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "prompts/get",
            "params": {
                "name": "triage-pod",
                "arguments": { "cluster_id": "allowed-c", "namespace": "payments", "pod": "api-0" }
            }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    assert!(ok_prompt.get("error").is_none(), "{ok_prompt}");
    let p_text = ok_prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap_or("");
    assert!(!p_text.contains("log-secret-333"), "{p_text}");
    assert!(!p_text.contains("sk-live-secret-555"), "{p_text}");
    assert!(p_text.contains(REDACTED_MARKER), "{p_text}");

    // Enabling allow_cluster_scoped permits omitting namespace on review-network-policy.
    cfg.allow_cluster_scoped = true;
    let ok_cluster_scoped = dispatch_jsonrpc_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "prompts/get",
            "params": {
                "name": "review-network-policy",
                "arguments": { "cluster_id": "allowed-c" }
            }
        })
        .to_string(),
        &ds,
        &cfg,
    );
    assert!(
        ok_cluster_scoped.get("error").is_none(),
        "{ok_cluster_scoped}"
    );
}

#[test]
fn safety_devpod_action_is_distinct_allows_none_host_and_enforces_ro_and_impersonation() {
    let devpod_local_cmd = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
        provider: LocalClusterProvider::DevPod,
        action: LocalClusterActionKind::Start,
        cluster_name: "ws-local".to_owned(),
        host_cluster_id: None,
        ..LocalClusterActionSpec::default()
    });
    let devpod_import_cmd = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
        provider: LocalClusterProvider::DevPod,
        action: LocalClusterActionKind::ImportKubeconfig,
        cluster_name: "ws-local".to_owned(),
        host_cluster_id: None,
        ..LocalClusterActionSpec::default()
    });
    let vcluster_no_host_cmd = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
        provider: LocalClusterProvider::VCluster,
        action: LocalClusterActionKind::Sleep,
        cluster_name: "vc-dev".to_owned(),
        host_cluster_id: None,
        ..LocalClusterActionSpec::default()
    });

    assert_eq!(
        MutationAction::from_command(&devpod_local_cmd),
        Some(MutationAction::LocalDevPodAction)
    );
    assert_eq!(
        MutationAction::from_command(&vcluster_no_host_cmd),
        Some(MutationAction::LocalVClusterAction)
    );
    assert_ne!(
        MutationAction::LocalDevPodAction,
        MutationAction::LocalVClusterAction
    );
    assert_eq!(MutationAction::from_command(&devpod_import_cmd), None);

    let bg = BreakGlassStore::new();
    let imp = ImpersonationStore::new();
    let mut cfg = AppConfig::default();

    // Local Docker-backed DevPod works with host_cluster_id == None when writable.
    assert!(
        SafetyGuard::check_command_full(&devpod_local_cmd, &cfg, &bg, &imp, 1_000, &[]).is_ok()
    );

    // vCluster Sleep without host_cluster_id still fails closed.
    let vc_err =
        SafetyGuard::check_command_full(&vcluster_no_host_cmd, &cfg, &bg, &imp, 1_000, &[]);
    assert!(vc_err.is_err());

    // Global Read-Only blocks LocalDevPodAction even when host_cluster_id == None.
    cfg.global_read_only = true;
    let ro_err = SafetyGuard::check_command_full(&devpod_local_cmd, &cfg, &bg, &imp, 1_000, &[]);
    assert_eq!(
        ro_err.err().map(|e| e.kind),
        Some(ErrorKind::ReadOnlyBlocked)
    );

    // Impersonation forced RO blocks DevPod on a writable cluster even with Break-Glass unlocked.
    cfg.global_read_only = false;
    let dev_cid = ClusterId::from("dev-cluster");
    cfg.cluster_overrides.insert(
        dev_cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    assert!(
        bg.unlock(
            &dev_cid,
            "dev-cluster",
            "dev-cluster",
            BreakGlassDuration::Minutes15,
            Some("test".to_owned()),
            &cfg,
            1_000,
        )
        .is_ok()
    );
    imp.set(SessionImpersonationState {
        cluster_id: dev_cid.clone(),
        spec: Some(ImpersonationSpec {
            user: "viewer-ro".to_owned(),
            allow_mutations: false,
            ..ImpersonationSpec::default()
        }),
        forced_read_only: true,
        ..SessionImpersonationState::default()
    });
    let devpod_hosted_cmd = CoreCommand::RunLocalClusterAction(LocalClusterActionSpec {
        provider: LocalClusterProvider::DevPod,
        action: LocalClusterActionKind::Stop,
        cluster_name: "ws-hosted".to_owned(),
        host_cluster_id: Some(dev_cid),
        ..LocalClusterActionSpec::default()
    });
    let imp_err = SafetyGuard::check_command_full(&devpod_hosted_cmd, &cfg, &bg, &imp, 2_000, &[]);
    assert_eq!(
        imp_err.err().map(|e| e.kind),
        Some(ErrorKind::ReadOnlyBlocked)
    );
}

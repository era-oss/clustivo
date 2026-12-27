//! Phase 0 bugfix regression tests (`BUG-01`, `BUG-02`, `BUG-03`, `BUG-05`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use clustivo_analysis::generate_autofix_patch;
use clustivo_core::k8s_ro_proxy::{
    K8sReadOnlyProxyConfig, K8sReadOnlyProxyHandle, K8sReadOnlyUpstream,
    is_allowed_ro_proxy_response_content_type, sanitize_ro_proxy_accept, validate_ro_proxy_request,
};
use clustivo_core::safety::{MutationAction, REDACTED_MARKER, SafetyGuard};
use clustivo_core::{CoreBackend, MockCoreBackend, RealCoreBackend};
use clustivo_platform::{LocalStore, MockKeychainBackend, StandardPaths};
use clustivo_types::{
    AppConfig, ClusterEnvironment, ClusterId, ClusterUserSettings, CoreCommand, CoreEvent,
    ErrorKind, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const DEV_CLUSTER: &str = "dev-kind";
const PROD_CLUSTER: &str = "prod-us-east";

fn pod_key(cluster: &str, ns: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            plural: "pods".to_owned(),
            namespaced: true,
            category: ResourceCategory::Workloads,
            short_names: vec!["po".to_owned()],
        },
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{cluster}-{ns}-{name}")),
    }
}

fn deployment_key(cluster: &str, ns: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "Deployment".to_owned(),
            plural: "deployments".to_owned(),
            namespaced: true,
            category: ResourceCategory::Workloads,
            short_names: vec!["deploy".to_owned()],
        },
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{cluster}-{ns}-{name}")),
    }
}

fn bug01_commands(cluster: &str) -> Vec<CoreCommand> {
    let key = pod_key(cluster, "payments", "api-0");
    vec![
        CoreCommand::ListContainerFiles {
            key: key.clone(),
            container: "api".to_owned(),
            path: "/etc".to_owned(),
        },
        CoreCommand::ReadContainerFile {
            key: key.clone(),
            container: "api".to_owned(),
            path: "/etc/config.yaml".to_owned(),
            max_bytes: 1024,
        },
        CoreCommand::TailContainerFile {
            key: key.clone(),
            container: "api".to_owned(),
            path: "/var/log/app.log".to_owned(),
        },
        CoreCommand::DownloadContainerTarArchive {
            key,
            container: "api".to_owned(),
            paths: vec!["/etc/app".to_owned(), "/var/log/app.log".to_owned()],
            output_path: "/tmp/out.tar".to_owned(),
        },
    ]
}

async fn run_cmd(
    backend: &MockCoreBackend,
    cmd: CoreCommand,
) -> Result<(), clustivo_types::AppError> {
    let (tx, mut rx) = mpsc::channel::<CoreEvent>(32);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    while rx.try_recv().is_ok() {}
    res
}

#[tokio::test]
async fn bug01_all_four_container_file_commands_blocked_by_global_and_cluster_read_only_and_audited()
 {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("clustivo-home"));
    paths.ensure_private_dirs().expect("ensure_private_dirs");
    let store = LocalStore::open(&paths).expect("open store");

    // 1. Global Read-Only blocks all 4 on both dev and prod clusters.
    let global_ro = AppConfig {
        global_read_only: true,
        ..AppConfig::default()
    };
    for cmd in bug01_commands(DEV_CLUSTER)
        .into_iter()
        .chain(bug01_commands(PROD_CLUSTER))
    {
        assert!(cmd.is_cluster_mutation(), "must be mutation: {cmd:?}");
        assert_eq!(
            MutationAction::from_command(&cmd),
            Some(MutationAction::PodExec)
        );
        let err = SafetyGuard::check_command(&cmd, &global_ro).unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked, "cmd={cmd:?}");
        let row_id = SafetyGuard::record_mutation_audit(
            &store,
            &cmd,
            &format!("BLOCKED: {}", err.message),
            1_700_000_000_000,
        )
        .expect("audit insert");
        assert!(row_id.is_some(), "expected SQLite audit row for {cmd:?}");
    }

    // 2. Per-cluster Read-Only (including default Production auto-lock) blocks all 4.
    let mut cluster_ro = AppConfig::default();
    cluster_ro.cluster_overrides.insert(
        ClusterId::from(DEV_CLUSTER),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: true,
            ..ClusterUserSettings::default()
        },
    );
    for cmd in bug01_commands(DEV_CLUSTER)
        .into_iter()
        .chain(bug01_commands(PROD_CLUSTER))
    {
        let err = SafetyGuard::check_command(&cmd, &cluster_ro).unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked, "cmd={cmd:?}");
    }

    // Verify SQLite audit trail captured all 8 blocked decisions.
    let rows = store.list_audit_entries(None, 50).expect("list audit");
    assert_eq!(rows.len(), 8);
    assert!(rows.iter().all(|r| r.action == "pod_exec"));
    assert!(rows.iter().all(|r| r.diff_summary.starts_with("BLOCKED:")));

    // 3. MockCoreBackend also enforces read-only on all 4 commands for Production.
    let backend = MockCoreBackend::with_now(1_700_000_000_000);
    for cmd in bug01_commands(PROD_CLUSTER) {
        let err = run_cmd(&backend, cmd).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    }

    // 4. Writable non-prod cluster allows all 4 via SafetyGuard.
    let writable_cfg = AppConfig::default();
    for cmd in bug01_commands(DEV_CLUSTER) {
        assert!(
            SafetyGuard::check_command(&cmd, &writable_cfg).is_ok(),
            "expected writable dev cluster to allow {cmd:?}"
        );
    }
}

struct StaticResponseUpstream {
    hits: Arc<AtomicUsize>,
    payload: Value,
}

#[async_trait]
impl K8sReadOnlyUpstream for StaticResponseUpstream {
    async fn forward_readonly(
        &self,
        _method: &str,
        _path_and_query: &str,
        _accept: Option<&str>,
        _max_response_bytes: usize,
    ) -> Result<(u16, String, Vec<u8>), clustivo_types::AppError> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        let body = serde_json::to_vec(&self.payload)
            .map_err(|e| clustivo_types::AppError::internal(format!("serialize payload: {e}")))?;
        Ok((200, "application/json".to_owned(), body))
    }
}

async fn send_get_http(port: u16, token: &str, path: &str) -> std::io::Result<(String, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await?;
    let raw = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    Ok((head.to_owned(), body.to_owned()))
}

#[tokio::test]
async fn bug02_ro_proxy_blocks_podcertificaterequests_and_redacts_sensitive_responses() {
    // Path blocking: podcertificaterequests (including percent-encoded)
    for path in [
        "/apis/certificates.k8s.io/v1alpha1/podcertificaterequests",
        "/apis/certificates.k8s.io/v1alpha1/namespaces/default/podcertificaterequests/pcr-1",
        "/apis/certificates.k8s.io/v1alpha1/%70odcertificaterequests",
    ] {
        assert!(
            validate_ro_proxy_request("GET", path, &[]).is_err(),
            "expected `{path}` to be blocked"
        );
    }

    let last_applied = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "api-0" },
        "spec": {
            "containers": [{
                "name": "api",
                "env": [
                    { "name": "LAST_APPLIED_SECRET", "value": "lap-super-secret-value" }
                ]
            }]
        }
    })
    .to_string();

    let payload = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "api-0",
                    "namespace": "payments",
                    "annotations": {
                        "kubectl.kubernetes.io/last-applied-configuration": last_applied
                    }
                },
                "spec": {
                    "containers": [{
                        "name": "api",
                        "env": [
                            { "name": "APP_ENV", "value": "production" },
                            { "name": "DB_PASSWORD", "value": "db-pass-super-secret" },
                            { "name": "GITHUB_TOKEN", "value": "ghp_1234567890abcdef1234" },
                            { "name": "WEBHOOK_SECRET", "value": "whsec-very-secret" },
                            { "name": "STRIPE_API_KEY", "value": "sk_live_secret_987654" },
                            { "name": "TLS_PRIVATE_KEY", "value": "privkey-material-xyz" },
                            { "name": "GCP_CREDENTIAL", "value": "cred-blob-secret" },
                            { "name": "BASIC_AUTH", "value": "dXNlcjpwYXNzMTIz" },
                            {
                                "name": "FROM_SECRET",
                                "valueFrom": {
                                    "secretKeyRef": {
                                        "name": "prod-db-secret",
                                        "key": "password"
                                    }
                                }
                            }
                        ],
                        "envFrom": [{
                            "secretRef": { "name": "env-from-secret" }
                        }]
                    }]
                }
            },
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "sh.helm.release.v1.payments.v4",
                    "namespace": "payments",
                    "labels": { "owner": "helm", "status": "deployed" }
                },
                "data": {
                    "release": "H4sIAAAAAAAA/helm-release-secret-payload"
                }
            },
            {
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": { "name": "evt-1", "namespace": "payments" },
                "reason": "Failed",
                "message": "Auth rejected with token=evt-tok-secret-999 and credential=evt-cred-secret and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijklmnop"
            },
            {
                "apiVersion": "external-secrets.io/v1beta1",
                "kind": "ExternalSecret",
                "metadata": { "name": "payments-es", "namespace": "payments" },
                "spec": {
                    "secretStoreRef": { "name": "vault-backend", "kind": "ClusterSecretStore" },
                    "target": {
                        "name": "payments-target",
                        "template": {
                            "data": {
                                "DATABASE_URL": "postgres://admin:eso-super-secret@db/pay"
                            }
                        }
                    },
                    "data": [{
                        "secretKey": "api_key",
                        "remoteRef": {
                            "key": "prod/payments/api-secret-path",
                            "property": "key"
                        }
                    }]
                },
                "status": {
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            },
            {
                "apiVersion": "external-secrets.io/v1beta1",
                "kind": "ClusterExternalSecret",
                "metadata": { "name": "cluster-es" },
                "spec": {
                    "externalSecretSpec": {
                        "target": {
                            "template": {
                                "data": {
                                    "MASTER_KEY": "cluster-eso-secret-value"
                                }
                            }
                        }
                    }
                }
            }
        ]
    });

    let hits = Arc::new(AtomicUsize::new(0));
    let proxy = K8sReadOnlyProxyHandle::start(
        K8sReadOnlyProxyConfig {
            cluster_id: ClusterId::from(PROD_CLUSTER),
            default_namespace: Some("payments".to_owned()),
            allowed_namespaces: vec!["payments".to_owned()],
            io_timeout: None,
            audit_sink: None,
        },
        Arc::new(StaticResponseUpstream {
            hits: Arc::clone(&hits),
            payload,
        }),
    )
    .await
    .expect("start proxy");

    // 1. Direct GET on podcertificaterequests returns 403 and never hits upstream.
    let (pcr_head, _) = send_get_http(
        proxy.port(),
        proxy.bearer_token(),
        "/apis/certificates.k8s.io/v1alpha1/namespaces/payments/podcertificaterequests",
    )
    .await
    .expect("pcr request");
    assert!(pcr_head.starts_with("HTTP/1.1 403 Forbidden"), "{pcr_head}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. Response body is valid JSON with every sensitive secret redacted.
    let (head, body) = send_get_http(
        proxy.port(),
        proxy.bearer_token(),
        "/api/v1/namespaces/payments/pods",
    )
    .await
    .expect("pods request");
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let parsed: Value = serde_json::from_str(&body).expect("response must remain valid JSON");
    assert_eq!(parsed["kind"], "List");
    assert_eq!(parsed["items"][0]["metadata"]["name"], "api-0");
    assert_eq!(
        parsed["items"][0]["spec"]["containers"][0]["env"][0]["value"], "production",
        "non-sensitive env value must remain readable"
    );
    assert_eq!(
        parsed["items"][0]["spec"]["containers"][0]["env"][8]["valueFrom"]["secretKeyRef"]["name"],
        REDACTED_MARKER
    );
    assert_eq!(parsed["items"][1]["data"]["release"], REDACTED_MARKER);
    assert_eq!(
        parsed["items"][3]["spec"]["target"]["template"]["data"]["DATABASE_URL"],
        REDACTED_MARKER
    );
    assert_eq!(
        parsed["items"][3]["spec"]["data"][0]["remoteRef"]["key"],
        REDACTED_MARKER
    );
    assert_eq!(
        parsed["items"][3]["status"]["conditions"][0]["status"], "True",
        "ESO status must remain structurally usable"
    );
    assert_eq!(
        parsed["items"][4]["spec"]["externalSecretSpec"]["target"]["template"]["data"]["MASTER_KEY"],
        REDACTED_MARKER
    );

    // Ensure none of the sensitive raw values appear anywhere in the HTTP body.
    for leak in [
        "lap-super-secret-value",
        "db-pass-super-secret",
        "ghp_1234567890abcdef1234",
        "whsec-very-secret",
        "sk_live_secret_987654",
        "privkey-material-xyz",
        "cred-blob-secret",
        "dXNlcjpwYXNzMTIz",
        "prod-db-secret",
        "env-from-secret",
        "H4sIAAAAAAAA/helm-release-secret-payload",
        "evt-tok-secret-999",
        "evt-cred-secret",
        "eyJhbGciOiJIUzI1NiJ9",
        "eso-super-secret",
        "prod/payments/api-secret-path",
        "cluster-eso-secret-value",
    ] {
        assert!(
            !body.contains(leak),
            "secret leak `{leak}` found in RO proxy response:\n{body}"
        );
    }

    proxy.stop_async().await;
}

#[test]
fn bug03_autofix_raw_yaml_wrapper_generates_patch_and_handles_invalid_yaml() {
    let key = deployment_key(DEV_CLUSTER, "default", "web");
    let yaml = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  replicas: 1
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.25
"#;
    let wrapped = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "web",
            "namespace": "default",
        },
        "_rawYaml": yaml,
    });
    let rec = ResourceRecord {
        key: key.clone(),
        summary_json: None,
        ..ResourceRecord::default()
    };
    let proposal = generate_autofix_patch(&rec, &wrapped, "run-as-non-root")
        .expect("autofix should generate patch from _rawYaml wrapper");
    assert!(
        proposal.patch_yaml.contains("runAsNonRoot") || !proposal.patch_yaml.trim().is_empty(),
        "expected non-empty patch yaml: {proposal:?}"
    );

    // Malformed `_rawYaml` returns None gracefully without panicking.
    let bad = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "web", "namespace": "default" },
        "_rawYaml": "spec: [unclosed",
    });
    assert!(generate_autofix_patch(&rec, &bad, "run-as-non-root").is_none());
}

#[test]
fn bug05_upload_container_file_requires_high_risk_confirmation_on_production() {
    assert!(MutationAction::UploadContainerFile.is_high_risk_in(true));
    assert!(!MutationAction::UploadContainerFile.is_high_risk_in(false));

    let mut prod_writable = AppConfig::default();
    prod_writable.cluster_overrides.insert(
        ClusterId::from(PROD_CLUSTER),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    let upload_prod = CoreCommand::UploadContainerFile {
        key: pod_key(PROD_CLUSTER, "payments", "api-0"),
        container: "api".to_owned(),
        remote_path: "/tmp/override.conf".to_owned(),
        content_base64: "aGVsbG8=".to_owned(),
    };
    let err = SafetyGuard::check_command(&upload_prod, &prod_writable).unwrap_err();
    assert_eq!(err.kind, ErrorKind::ConfirmationRequired);

    // Non-production writable cluster remains a standard mutation.
    let upload_dev = CoreCommand::UploadContainerFile {
        key: pod_key(DEV_CLUSTER, "default", "api-0"),
        container: "api".to_owned(),
        remote_path: "/tmp/override.conf".to_owned(),
        content_base64: "aGVsbG8=".to_owned(),
    };
    assert!(SafetyGuard::check_command(&upload_dev, &AppConfig::default()).is_ok());
}

#[tokio::test]
async fn bug01_real_backend_execute_writes_blocked_audit_rows() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("clustivo-real-home"));
    paths.ensure_private_dirs().expect("ensure_private_dirs");
    let backend = RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::default()))
        .expect("real backend");

    // 1. Production auto-locked cluster: all 4 exec commands + upload blocked & audited by execute()
    let mut cmds = bug01_commands(PROD_CLUSTER);
    cmds.push(CoreCommand::UploadContainerFile {
        key: pod_key(PROD_CLUSTER, "payments", "api-0"),
        container: "api".to_owned(),
        remote_path: "/tmp/x.conf".to_owned(),
        content_base64: "aGVsbG8=".to_owned(),
    });
    for cmd in cmds {
        let (tx, mut rx) = mpsc::channel::<CoreEvent>(8);
        let err = backend
            .execute(cmd, tx, CancellationToken::new())
            .await
            .unwrap_err();
        while rx.try_recv().is_ok() {}
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    }

    let rows = backend
        .store()
        .list_audit_entries(Some(&ClusterId::from(PROD_CLUSTER)), 50)
        .expect("list audit");
    assert_eq!(rows.len(), 5, "expected 5 BLOCKED audit rows: {rows:?}");
    assert!(
        rows.iter().all(|r| r.diff_summary.starts_with("BLOCKED:")),
        "all rows must start with BLOCKED: {rows:?}"
    );
    assert_eq!(rows.iter().filter(|r| r.action == "pod_exec").count(), 4);
    assert_eq!(
        rows.iter()
            .filter(|r| r.action == "upload_container_file")
            .count(),
        1
    );
}

struct RecordingContentTypeUpstream {
    seen_accepts: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    response_ct: Arc<std::sync::Mutex<String>>,
    response_body: Arc<std::sync::Mutex<Vec<u8>>>,
}

#[async_trait]
impl K8sReadOnlyUpstream for RecordingContentTypeUpstream {
    async fn forward_readonly(
        &self,
        _method: &str,
        _path_and_query: &str,
        accept: Option<&str>,
        _max_response_bytes: usize,
    ) -> Result<(u16, String, Vec<u8>), clustivo_types::AppError> {
        if let Ok(mut g) = self.seen_accepts.lock() {
            g.push(accept.map(str::to_owned));
        }
        let ct = self
            .response_ct
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "application/json".to_owned());
        let body = self
            .response_body
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        Ok((200, ct, body))
    }
}

async fn send_get_with_accept(
    port: u16,
    token: &str,
    path: &str,
    accept: &str,
) -> std::io::Result<(String, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await?;
    let raw = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    Ok((head.to_owned(), body.to_owned()))
}

#[tokio::test]
async fn bug02a_ro_proxy_sanitizes_accept_and_rejects_yaml_protobuf_and_octet_stream() {
    assert_eq!(
        sanitize_ro_proxy_accept(Some("application/yaml"), "/api/v1/namespaces/payments/pods"),
        "application/json"
    );
    assert_eq!(
        sanitize_ro_proxy_accept(
            Some("application/vnd.kubernetes.protobuf,application/json;q=0.9,*/*;q=0.8"),
            "/api/v1/namespaces/payments/pods"
        ),
        "application/json;q=0.9"
    );
    assert_eq!(
        sanitize_ro_proxy_accept(
            Some("application/json;as=Table;g=meta.k8s.io;v=v1,application/yaml;q=0.5"),
            "/api/v1/namespaces/payments/pods"
        ),
        "application/json;as=Table;g=meta.k8s.io;v=v1"
    );
    assert_eq!(
        sanitize_ro_proxy_accept(
            Some("text/plain"),
            "/api/v1/namespaces/payments/pods/api-0/log?tailLines=10"
        ),
        "text/plain"
    );
    assert_eq!(
        sanitize_ro_proxy_accept(Some("text/plain"), "/api/v1/namespaces/payments/pods"),
        "application/json"
    );
    assert!(is_allowed_ro_proxy_response_content_type(
        "application/json; charset=utf-8",
        "/api/v1/namespaces/payments/pods"
    ));
    assert!(is_allowed_ro_proxy_response_content_type(
        "text/plain; charset=utf-8",
        "/api/v1/namespaces/payments/pods/api-0/log"
    ));
    assert!(!is_allowed_ro_proxy_response_content_type(
        "application/yaml",
        "/api/v1/namespaces/payments/pods"
    ));
    assert!(!is_allowed_ro_proxy_response_content_type(
        "application/vnd.kubernetes.protobuf",
        "/api/v1/namespaces/payments/pods"
    ));
    assert!(!is_allowed_ro_proxy_response_content_type(
        "application/octet-stream",
        "/api/v1/namespaces/payments/pods"
    ));
    assert!(!is_allowed_ro_proxy_response_content_type(
        "text/plain",
        "/api/v1/namespaces/payments/pods"
    ));

    let seen_accepts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let response_ct = Arc::new(std::sync::Mutex::new("application/yaml".to_owned()));
    let response_body = Arc::new(std::sync::Mutex::new(
        b"data:\n  release: H4sI-yaml-secret-leak\n".to_vec(),
    ));
    let proxy = K8sReadOnlyProxyHandle::start(
        K8sReadOnlyProxyConfig {
            cluster_id: ClusterId::from(PROD_CLUSTER),
            default_namespace: Some("payments".to_owned()),
            allowed_namespaces: vec!["payments".to_owned()],
            io_timeout: None,
            audit_sink: None,
        },
        Arc::new(RecordingContentTypeUpstream {
            seen_accepts: Arc::clone(&seen_accepts),
            response_ct: Arc::clone(&response_ct),
            response_body: Arc::clone(&response_body),
        }),
    )
    .await
    .expect("start proxy");

    // 1. Accept: application/yaml rewritten to application/json; upstream YAML rejected with 406.
    let (h1, b1) = send_get_with_accept(
        proxy.port(),
        proxy.bearer_token(),
        "/api/v1/namespaces/payments/configmaps",
        "application/yaml",
    )
    .await
    .expect("yaml req");
    assert!(h1.starts_with("HTTP/1.1 406 Not Acceptable"), "{h1}");
    assert!(!b1.contains("H4sI-yaml-secret-leak"), "{b1}");

    // 2. kubectl mixed protobuf,json Accept rewritten to application/json;q=0.9; upstream protobuf -> 406.
    if let Ok(mut g) = response_ct.lock() {
        *g = "application/vnd.kubernetes.protobuf".to_owned();
    }
    let (h2, _) = send_get_with_accept(
        proxy.port(),
        proxy.bearer_token(),
        "/api/v1/namespaces/payments/pods",
        "application/vnd.kubernetes.protobuf,application/json;q=0.9,*/*;q=0.8",
    )
    .await
    .expect("kubectl req");
    assert!(h2.starts_with("HTTP/1.1 406 Not Acceptable"), "{h2}");

    // 3. Upstream text/plain allowed on /log (and redacted!), blocked on /pods.
    if let Ok(mut g) = response_ct.lock() {
        *g = "text/plain; charset=utf-8".to_owned();
    }
    if let Ok(mut g) = response_body.lock() {
        *g = b"startup token=log-secret-xyz ok\n".to_vec();
    }
    let (h3, b3) = send_get_with_accept(
        proxy.port(),
        proxy.bearer_token(),
        "/api/v1/namespaces/payments/pods/api-0/log",
        "text/plain",
    )
    .await
    .expect("log req");
    assert!(h3.starts_with("HTTP/1.1 200 OK"), "{h3}");
    assert!(!b3.contains("log-secret-xyz"), "{b3}");
    assert!(b3.contains(REDACTED_MARKER), "{b3}");

    let (h4, _) = send_get_with_accept(
        proxy.port(),
        proxy.bearer_token(),
        "/api/v1/namespaces/payments/pods",
        "text/plain",
    )
    .await
    .expect("pods text/plain req");
    assert!(h4.starts_with("HTTP/1.1 406 Not Acceptable"), "{h4}");

    let recorded = seen_accepts.lock().expect("lock").clone();
    assert_eq!(recorded[0].as_deref(), Some("application/json"));
    assert_eq!(recorded[1].as_deref(), Some("application/json;q=0.9"));
    assert_eq!(recorded[2].as_deref(), Some("text/plain"));
    assert_eq!(recorded[3].as_deref(), Some("application/json"));

    proxy.stop_async().await;
}

#[test]
fn bug02b_ro_proxy_blocks_double_nested_and_malformed_percent_encoding() {
    for path in [
        "/api/v1/namespaces/default/%2573ecrets",
        "/api/v1/namespaces/default/%2573ecrets/db-pass",
        "/api/v1/namespaces/default/pods/p1/%2565xec",
        "/api/v1/namespaces/default/%252e%252e/kube-system/pods",
        "/apis/certificates.k8s.io/v1alpha1/%2570odcertificaterequests",
        "/api/v1/namespaces/default/%25252573ecrets",
        "/api/v1/namespaces/default/pods/%ZZ",
    ] {
        assert!(
            validate_ro_proxy_request("GET", path, &[]).is_err(),
            "expected `{path}` to be rejected"
        );
    }
}

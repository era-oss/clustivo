//! Deterministic offline mock handlers for Upgrades (`UPG-1`, `UPG-3`), P1 (`P1-3`, `P1-4`),
//! and Local Kubeconfig Permission Checks (`SEC-KC`).
//!
//! Zero real network requests, zero real secret values, and zero host filesystem reads or
//! mutations.

use std::collections::BTreeMap;

use clustivo_helm::compute_helm_live_drift;
use clustivo_k8s::{
    build_devpod_delete_argv, build_devpod_ssh_argv, build_devpod_stop_argv, build_devpod_up_argv,
    build_vcluster_sleep_argv, build_vcluster_wakeup_argv, redact_response_headers,
    resolve_verified_loopback_addr,
};
use clustivo_types::{
    AppError, ClusterId, CoreCommand, CoreEvent, DevPodWorkspaceSummary, HelmReleaseDetail,
    HelmReleaseSummary, HelmStorageDriver, HttpBenchmarkResult, HttpBenchmarkSpec,
    HttpDiagnosticBenchResult, KubeconfigPermissionFinding, KubeconfigPermissionStatus,
    LocalClusterActionKind, LocalClusterActionResult, LocalClusterActionSpec, LocalClusterProvider,
    LocalClusterProviderStatus, RoProxyAuditEntryDto, RoProxyAuditSummary, TlsDiagnosticSummary,
    VClusterSleepSummary, format_chmod_600_command,
};
use serde_json::json;
use tokio::sync::mpsc;

use crate::CoreBackend;
use crate::local_clusters::{managed_local_kubeconfig_path, validate_local_cluster_action};
use crate::mock::MockCoreBackend;
use crate::safety::SafetyGuard;

const DEMO_KUBECONFIG_PATH: &str = "/home/demo/.kube/demo-config.yaml";
const DEMO_KUBECONFIG_DISPLAY: &str = "~/.kube/demo-config.yaml";
const DEMO_TLS_CERT_EXPIRY: &str = "2027-12-31T23:59:59Z";
const MAX_MOCK_BENCH_REQUESTS: u32 = 5_000;

impl MockCoreBackend {
    /// Dispatches all Wave 3 Upgrade/P1/`SEC-KC` `CoreCommand` variants for [`MockCoreBackend`].
    #[inline(never)]
    pub(crate) fn execute_p1_command<'a>(
        &'a self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + 'a>>
    {
        Box::pin(async move {
            match cmd {
                CoreCommand::CheckHelmLiveDrift {
                    cluster_id,
                    namespace,
                    release_name,
                    revision,
                } => {
                    self.mock_check_helm_live_drift(
                        cluster_id,
                        namespace,
                        release_name,
                        revision,
                        &events,
                    )
                    .await
                }
                CoreCommand::GetAiRoProxyAudit => self.mock_get_ai_ro_proxy_audit(&events).await,
                CoreCommand::RunHttpDiagnosticBench(spec) => {
                    self.mock_run_http_diagnostic_bench(spec, &events).await
                }
                CoreCommand::CheckKubeconfigPermissions => {
                    self.mock_check_kubeconfig_permissions(&events).await
                }
                other => Err(AppError::internal(format!(
                    "unhandled mock P1 command: {other:?}"
                ))),
            }
        })
    }

    async fn mock_check_helm_live_drift(
        &self,
        cluster_id: ClusterId,
        namespace: String,
        release_name: String,
        revision: u32,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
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

        let now_ms = self.mock_now_ms();
        let ns = if namespace.trim().is_empty() {
            "default".to_owned()
        } else {
            namespace
        };
        let rel = if release_name.trim().is_empty() {
            "payments-api".to_owned()
        } else {
            release_name
        };
        let rev = revision.max(1);

        let manifest_yaml = format!(
            "\
apiVersion: v1
kind: ConfigMap
metadata:
  name: {rel}-config
  namespace: {ns}
data:
  LOG_LEVEL: info
  METRICS_ENABLED: \"true\"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {rel}
  namespace: {ns}
spec:
  replicas: 2
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/clustivo/{rel}:v2.4.0
---
apiVersion: v1
kind: Secret
metadata:
  name: {rel}-secret
  namespace: {ns}
type: Opaque
data:
  API_KEY: \"[REDACTED]\"
  WEBHOOK_SIGNING_KEY: \"[REDACTED]\"
"
        );

        let release = HelmReleaseDetail {
            summary: HelmReleaseSummary {
                cluster_id,
                namespace: ns.clone(),
                name: rel.clone(),
                revision: rev,
                status: "deployed".to_owned(),
                chart_name: rel.clone(),
                chart_version: "2.4.0".to_owned(),
                app_version: "2.4.0".to_owned(),
                updated_epoch_ms: now_ms,
                storage_driver: HelmStorageDriver::Secret,
            },
            manifest_yaml,
            ..HelmReleaseDetail::default()
        };

        let live_objects = vec![
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": format!("{rel}-config"),
                    "namespace": ns,
                    "resourceVersion": "42010"
                },
                "data": {
                    "LOG_LEVEL": "info",
                    "METRICS_ENABLED": "true"
                }
            }),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": rel,
                    "namespace": ns,
                    "resourceVersion": "42108",
                    "annotations": {
                        "deployment.kubernetes.io/revision": "7"
                    }
                },
                "spec": {
                    "replicas": 4,
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "app",
                                    "image": format!("ghcr.io/clustivo/{rel}:v2.4.1-hotfix")
                                }
                            ]
                        }
                    }
                },
                "status": {
                    "readyReplicas": 4
                }
            }),
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": format!("{rel}-secret"),
                    "namespace": ns,
                    "resourceVersion": "42055"
                },
                "type": "Opaque",
                "data": {
                    "API_KEY": "[REDACTED]",
                    "WEBHOOK_SIGNING_KEY": "[REDACTED]",
                    "API_KEY_V2": "[REDACTED]"
                }
            }),
        ];

        let mut report = compute_helm_live_drift(&release, &live_objects, now_ms);
        for entry in &mut report.entries {
            entry.local_yaml = SafetyGuard::redact_text_secrets(&entry.local_yaml);
            entry.live_yaml = entry
                .live_yaml
                .take()
                .map(|y| SafetyGuard::redact_text_secrets(&y));
            if entry.kind.eq_ignore_ascii_case("Deployment") {
                entry.summary = SafetyGuard::redact_text_secrets(
                    "Drift detected (manual kubectl edit): spec.replicas 2 -> 4, image v2.4.0 -> v2.4.1-hotfix",
                );
            } else if entry.kind.eq_ignore_ascii_case("Secret") {
                entry.summary = SafetyGuard::redact_text_secrets(
                    "Secret key drift detected (added key: API_KEY_V2); values redacted",
                );
            } else {
                entry.summary = SafetyGuard::redact_text_secrets(&entry.summary);
            }
        }
        report.warnings.push(
            "Secret values are replaced with [REDACTED] on both rendered and live manifests."
                .to_owned(),
        );

        drop(
            events
                .send(CoreEvent::HelmLiveDriftReady(Box::new(report)))
                .await,
        );
        Ok(())
    }

    async fn mock_get_ai_ro_proxy_audit(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let now_ms = self.mock_now_ms();
        let recent_entries = vec![
            RoProxyAuditEntryDto {
                timestamp_epoch_ms: now_ms.saturating_sub(4_000),
                method: "GET".to_owned(),
                path: "/api/v1/namespaces/payments/pods".to_owned(),
                allowed: true,
                status_code: Some(200),
                status_or_reason: "200 OK".to_owned(),
                redacted_count: 3,
            },
            RoProxyAuditEntryDto {
                timestamp_epoch_ms: now_ms.saturating_sub(3_000),
                method: "GET".to_owned(),
                path: "/apis/apps/v1/namespaces/payments/deployments/payments-api".to_owned(),
                allowed: true,
                status_code: Some(200),
                status_or_reason: "200 OK".to_owned(),
                redacted_count: 2,
            },
            RoProxyAuditEntryDto {
                timestamp_epoch_ms: now_ms.saturating_sub(2_000),
                method: "GET".to_owned(),
                path: "/api/v1/namespaces/payments/secrets".to_owned(),
                allowed: false,
                status_code: Some(403),
                status_or_reason: "403 Forbidden: /secrets blocked by RO proxy".to_owned(),
                redacted_count: 0,
            },
            RoProxyAuditEntryDto {
                timestamp_epoch_ms: now_ms.saturating_sub(1_200),
                method: "POST".to_owned(),
                path: "/api/v1/namespaces/payments/pods/payments-api-0/exec".to_owned(),
                allowed: false,
                status_code: Some(406),
                status_or_reason: "406 Not Acceptable: mutating method/subresource blocked"
                    .to_owned(),
                redacted_count: 0,
            },
            RoProxyAuditEntryDto {
                timestamp_epoch_ms: now_ms.saturating_sub(500),
                method: "GET".to_owned(),
                path: "/api/v1/namespaces/payments/events".to_owned(),
                allowed: true,
                status_code: Some(200),
                status_or_reason: "200 OK".to_owned(),
                redacted_count: 0,
            },
        ];

        let summary = RoProxyAuditSummary {
            total_requests: 5,
            allowed_count: 3,
            blocked_403_count: 1,
            blocked_406_count: 1,
            total_redacted_fields: 5,
            recent_entries,
        };
        drop(events.send(CoreEvent::AiRoProxyAuditUpdated(summary)).await);
        Ok(())
    }

    async fn mock_run_http_diagnostic_bench(
        &self,
        spec: HttpBenchmarkSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let pf = self.find_mock_port_forward(&spec.port_forward_id);
        let (local_host, local_port, cluster_id) = match &pf {
            Some(status) => (
                status.spec.local_host.clone(),
                status.bound_local_port,
                Some(status.spec.cluster_id.clone()),
            ),
            None => ("127.0.0.1".to_owned(), 18_080_u16, None),
        };

        // Fail-closed loopback-only SSRF validation even in mock mode.
        let verified_addr = resolve_verified_loopback_addr(&local_host, local_port).await?;

        let method = if spec.method.trim().is_empty() {
            "GET".to_owned()
        } else {
            spec.method.trim().to_ascii_uppercase()
        };
        if !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(AppError::validation(format!(
                "invalid HTTP method `{}`",
                spec.method
            )));
        }

        if let Some(cid) = cluster_id.as_ref() {
            let cfg = self.config();
            let now_ms = self.mock_now_ms();
            let ro = SafetyGuard::is_effective_read_only_with_break_glass(
                cid,
                &cfg,
                &self.break_glass,
                now_ms,
            ) || self.is_mock_impersonation_forcing_read_only(cid);
            if ro && !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
                return Err(AppError::read_only_blocked(format!(
                    "HTTP method `{method}` is blocked in Read-Only mode; only GET/HEAD/OPTIONS are allowed"
                )));
            }
        }

        let path = if spec.path.trim().is_empty() {
            "/".to_owned()
        } else if spec.path.starts_with('/') {
            spec.path.clone()
        } else {
            format!("/{}", spec.path)
        };
        if path.chars().any(char::is_control) {
            return Err(AppError::validation(
                "HTTP benchmark path must not contain control characters",
            ));
        }

        let total = spec.total_requests.clamp(1, MAX_MOCK_BENCH_REQUESTS);
        let mut status_counts = BTreeMap::new();
        status_counts.insert(200_u16, total);

        let scheme = if spec.use_tls { "https" } else { "http" };
        let url = format!("{scheme}://{verified_addr}{path}");
        let base = HttpBenchmarkResult {
            port_forward_id: spec.port_forward_id.clone(),
            url,
            total_requests: total,
            succeeded: total,
            failed: 0,
            duration_ms: 142,
            requests_per_sec: f64::from(total) / 0.142,
            p50_ms: 4.8,
            p95_ms: 11.4,
            p99_ms: 16.9,
            status_counts,
            histogram_buckets: vec![
                ("0-5ms".to_owned(), total / 2),
                (
                    "5-15ms".to_owned(),
                    total.saturating_sub(total / 2 + total / 10),
                ),
                ("15-25ms".to_owned(), total / 10),
            ],
        };

        let tls = if spec.use_tls {
            let sni = spec
                .tls_server_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("localhost");
            let mut sans = vec!["localhost".to_owned()];
            if sni != "localhost" {
                sans.push(sni.to_owned());
            }
            Some(TlsDiagnosticSummary {
                protocol_version: "TLSv1.3".to_owned(),
                cipher_suite: "TLS13_AES_256_GCM_SHA384".to_owned(),
                cert_subject: format!("CN={sni}"),
                cert_issuer: "CN=clustivo-demo-ca".to_owned(),
                cert_not_after: Some(DEMO_TLS_CERT_EXPIRY.to_owned()),
                san_dns_names: sans,
                chain_length: 2,
                verified: !spec.insecure_skip_tls_verify,
            })
        } else {
            None
        };

        let response_headers_preview = redact_response_headers(&[
            ("content-type".to_owned(), "application/json".to_owned()),
            ("server".to_owned(), "clustivo-demo-upstream".to_owned()),
            ("cache-control".to_owned(), "no-store".to_owned()),
            (
                "set-cookie".to_owned(),
                "session=demo-placeholder-not-real; HttpOnly; Secure".to_owned(),
            ),
            (
                "authorization".to_owned(),
                "Bearer demo-placeholder-not-real".to_owned(),
            ),
            ("x-request-id".to_owned(), "req-demo-8f3c21".to_owned()),
        ]);

        let result = HttpDiagnosticBenchResult {
            base,
            dns_ms: 0.3,
            tcp_connect_ms: 1.1,
            tls_handshake_ms: spec.use_tls.then_some(6.4),
            ttfb_p50_ms: 3.9,
            ttfb_p95_ms: 9.2,
            ttfb_p99_ms: 14.1,
            tls,
            response_headers_preview,
        };

        drop(
            events
                .send(CoreEvent::HttpDiagnosticBenchCompleted(Box::new(result)))
                .await,
        );
        Ok(())
    }

    async fn mock_check_kubeconfig_permissions(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let findings = vec![KubeconfigPermissionFinding {
            path: DEMO_KUBECONFIG_PATH.to_owned(),
            display_path: DEMO_KUBECONFIG_DISPLAY.to_owned(),
            status: KubeconfigPermissionStatus::OverlyPermissive,
            mode_octal: Some("0644".to_owned()),
            reasons: vec!["world-readable".to_owned(), "group-readable".to_owned()],
            remediation_command: Some(format_chmod_600_command(
                DEMO_KUBECONFIG_PATH,
                Some(DEMO_KUBECONFIG_DISPLAY),
            )),
        }];
        drop(
            events
                .send(CoreEvent::KubeconfigPermissionsChecked(findings))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_probe_local_cluster_providers_p1(
        &self,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        let providers = vec![
            LocalClusterProviderStatus {
                provider: LocalClusterProvider::K3d,
                available: true,
                binary_path: Some("/usr/local/bin/k3d".to_owned()),
                version: Some("v5.8.3".to_owned()),
                existing_clusters: vec!["local-k3d-dev".to_owned()],
                ..LocalClusterProviderStatus::default()
            },
            LocalClusterProviderStatus {
                provider: LocalClusterProvider::Kind,
                available: true,
                binary_path: Some("/usr/local/bin/kind".to_owned()),
                version: Some("v0.27.0".to_owned()),
                existing_clusters: vec!["kind-sandbox".to_owned()],
                ..LocalClusterProviderStatus::default()
            },
            LocalClusterProviderStatus {
                provider: LocalClusterProvider::Minikube,
                available: true,
                binary_path: Some("/usr/local/bin/minikube".to_owned()),
                version: Some("v1.35.0".to_owned()),
                existing_clusters: Vec::new(),
                ..LocalClusterProviderStatus::default()
            },
            LocalClusterProviderStatus {
                provider: LocalClusterProvider::VCluster,
                available: true,
                binary_path: Some("/usr/local/bin/vcluster".to_owned()),
                version: Some("v0.24.1".to_owned()),
                existing_clusters: vec![
                    "vc-staging-preview".to_owned(),
                    "vc-nightly-sleep".to_owned(),
                ],
                sleep_statuses: vec![
                    VClusterSleepSummary {
                        name: "vc-staging-preview".to_owned(),
                        namespace: "vcluster-staging".to_owned(),
                        status: "Running".to_owned(),
                        sleeping: false,
                    },
                    VClusterSleepSummary {
                        name: "vc-nightly-sleep".to_owned(),
                        namespace: "vcluster-nightly".to_owned(),
                        status: "Sleeping".to_owned(),
                        sleeping: true,
                    },
                ],
                devpod_workspaces: Vec::new(),
            },
            LocalClusterProviderStatus {
                provider: LocalClusterProvider::DevPod,
                available: true,
                binary_path: Some("/usr/local/bin/devpod".to_owned()),
                version: Some("v0.6.15".to_owned()),
                existing_clusters: vec!["api-dev".to_owned(), "payments-debug".to_owned()],
                sleep_statuses: Vec::new(),
                devpod_workspaces: vec![
                    DevPodWorkspaceSummary {
                        id: "api-dev".to_owned(),
                        provider: "docker".to_owned(),
                        status: "Running".to_owned(),
                        source: "github.com/clustivo/api-service".to_owned(),
                        ide: "vscode".to_owned(),
                    },
                    DevPodWorkspaceSummary {
                        id: "payments-debug".to_owned(),
                        provider: "kubernetes".to_owned(),
                        status: "Stopped".to_owned(),
                        source: "github.com/clustivo/payments-service".to_owned(),
                        ide: "openvscode".to_owned(),
                    },
                ],
            },
        ];
        drop(
            events
                .send(CoreEvent::LocalClusterProvidersReady(providers))
                .await,
        );
        Ok(())
    }

    pub(crate) async fn mock_run_local_cluster_action_p1(
        &self,
        cmd: &CoreCommand,
        spec: &LocalClusterActionSpec,
        events: &mpsc::Sender<CoreEvent>,
    ) -> Result<(), AppError> {
        validate_local_cluster_action(spec)?;

        let (summary, stdout, imported_kubeconfig_path) = match (spec.provider, spec.action) {
            (LocalClusterProvider::VCluster, LocalClusterActionKind::Sleep) => {
                let ns = spec.host_namespace.as_deref().unwrap_or("default");
                let (bin, args) = build_vcluster_sleep_argv(&spec.cluster_name, ns)?;
                let preview = format!("{bin} {}", args.join(" "));
                let msg = format!(
                    "Put mock vCluster `{}` (namespace `{ns}`) to sleep",
                    spec.cluster_name
                );
                (msg.clone(), format!("[mock] $ {preview}\n{msg}\n"), None)
            }
            (LocalClusterProvider::VCluster, LocalClusterActionKind::WakeUp) => {
                let ns = spec.host_namespace.as_deref().unwrap_or("default");
                let (bin, args) = build_vcluster_wakeup_argv(&spec.cluster_name, ns)?;
                let preview = format!("{bin} {}", args.join(" "));
                let msg = format!(
                    "Woke up mock vCluster `{}` (namespace `{ns}`)",
                    spec.cluster_name
                );
                (msg.clone(), format!("[mock] $ {preview}\n{msg}\n"), None)
            }
            (LocalClusterProvider::DevPod, LocalClusterActionKind::Start) => {
                let (bin, args) = build_devpod_up_argv(&spec.cluster_name)?;
                let preview = format!("{bin} {}", args.join(" "));
                let msg = format!("Started mock DevPod workspace `{}`", spec.cluster_name);
                (msg.clone(), format!("[mock] $ {preview}\n{msg}\n"), None)
            }
            (LocalClusterProvider::DevPod, LocalClusterActionKind::Stop) => {
                let (bin, args) = build_devpod_stop_argv(&spec.cluster_name)?;
                let preview = format!("{bin} {}", args.join(" "));
                let msg = format!("Stopped mock DevPod workspace `{}`", spec.cluster_name);
                (msg.clone(), format!("[mock] $ {preview}\n{msg}\n"), None)
            }
            (LocalClusterProvider::DevPod, LocalClusterActionKind::Delete) => {
                let (bin, args) = build_devpod_delete_argv(&spec.cluster_name)?;
                let preview = format!("{bin} {}", args.join(" "));
                let msg = format!("Deleted mock DevPod workspace `{}`", spec.cluster_name);
                (msg.clone(), format!("[mock] $ {preview}\n{msg}\n"), None)
            }
            (LocalClusterProvider::DevPod, LocalClusterActionKind::DevPodSsh) => {
                let (bin, args) = build_devpod_ssh_argv(&spec.cluster_name, None)?;
                let preview = format!("{bin} {}", args.join(" "));
                let msg = format!(
                    "Prepared interactive DevPod SSH session for `{}`: `{preview}`",
                    spec.cluster_name
                );
                (msg.clone(), format!("[mock-pty] {preview}\n"), None)
            }
            _ => {
                let kubeconfig_path =
                    managed_local_kubeconfig_path(&self.paths, spec.provider, &spec.cluster_name)?;
                let imported = matches!(
                    spec.action,
                    LocalClusterActionKind::Create | LocalClusterActionKind::ImportKubeconfig
                )
                .then(|| kubeconfig_path.to_string_lossy().into_owned());
                let msg = format!(
                    "Executed mock {:?} {:?} for `{}` (isolated kubeconfig: {})",
                    spec.provider,
                    spec.action,
                    spec.cluster_name,
                    kubeconfig_path.display()
                );
                (msg.clone(), format!("[mock] {msg}\n"), imported)
            }
        };

        if matches!(
            spec.provider,
            LocalClusterProvider::VCluster | LocalClusterProvider::DevPod
        ) && !matches!(spec.action, LocalClusterActionKind::ImportKubeconfig)
        {
            self.audit(cmd, &summary);
        }

        drop(
            events
                .send(CoreEvent::LocalClusterActionCompleted(
                    LocalClusterActionResult {
                        provider: spec.provider,
                        action: spec.action,
                        cluster_name: spec.cluster_name.clone(),
                        exit_code: 0,
                        summary,
                        imported_kubeconfig_path,
                        stdout,
                        stderr: String::new(),
                    },
                ))
                .await,
        );
        Ok(())
    }
}

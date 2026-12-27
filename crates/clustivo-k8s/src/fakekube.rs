//! Pure-Rust, deterministic in-process mock Kubernetes API HTTP/1.1 + WebSocket server
//! (`fakekube`) for offline integration testing of `clustivo-k8s` and `clustivo-core`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use bytes::BytesMut;
use clustivo_types::{AppError, ErrorKind};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::codec::{base64_encode, now_epoch_ms, sha1_digest};
use crate::error::ensure_rustls_provider;

/// RBAC policy simulated by [`FakeKubeServer`].
#[derive(Clone, Debug)]
pub enum FakeRbacMode {
    /// Allows `*/*` in SSAR (exercises Clustivo's 1-SSAR cluster-admin shortcut).
    ClusterAdmin,
    /// Denies `*/*` and returns specific namespace rules in SSRR + targeted SSAR checks.
    Restricted {
        can_list_namespaces: bool,
        can_read_secrets: bool,
        can_exec_pods: bool,
        can_port_forward: bool,
        can_mutate_workloads: bool,
    },
}

/// Broadcast watch event pushed to connected `?watch=true` NDJSON clients.
#[derive(Clone, Debug)]
struct WatchNotification {
    rv: u64,
    collection_key: String,
    namespace: Option<String>,
    event_type: String,
    object: Value,
}

#[derive(Default)]
struct FakeKubeState {
    /// Stored objects keyed by `(collection_key, namespace_or_empty, name)`.
    /// `collection_key` is e.g. `"/api/v1/pods"` or `"/apis/apps/v1/deployments"`.
    objects: BTreeMap<(String, String, String), Value>,
    /// Bounded watch event history so `?watch=true&resourceVersion=N` replays events with `rv > N`
    /// deterministically with zero race window between `list` and `watch`.
    watch_history: Vec<WatchNotification>,
    /// Configured pod log lines keyed by `(namespace, pod, container_or_empty, previous)`.
    logs: HashMap<(String, String, String, bool), Vec<String>>,
    /// Pods whose `/eviction` subresource should return `429 TooManyRequests` (PDB protection).
    pdb_protected_pods: HashSet<(String, String)>,
    /// Configured `metrics.k8s.io/v1beta1` NodeMetrics items.
    node_metrics: Vec<Value>,
    /// Configured `metrics.k8s.io/v1beta1` PodMetrics items.
    pod_metrics: Vec<Value>,
    /// Failing `/livez` and `/readyz` check names (empty = all healthy).
    failing_livez_checks: Vec<String>,
    failing_readyz_checks: Vec<String>,
    /// RBAC simulation mode.
    rbac_mode: Option<FakeRbacMode>,
    /// Recorded `X-Scope-OrgID` headers received via Prometheus proxy or external endpoints.
    recorded_prom_org_ids: Vec<Option<String>>,
    /// Recorded `Authorization` headers received via external Prometheus endpoints.
    recorded_prom_auth_headers: Vec<Option<String>>,
    /// Recorded PromQL `query` parameter strings received.
    recorded_prom_queries: Vec<String>,
    /// Recorded SSA apply order (`"Kind/name"`) for dependency-ordering assertions.
    recorded_apply_order: Vec<String>,
    /// Recorded TTY resize JSON payloads received over `/exec` WebSocket channel 4.
    recorded_exec_resizes: Vec<Value>,
    /// Recorded `(path, content_type)` pairs received for `PATCH .../status` subresource requests.
    recorded_status_patches: Vec<(String, Option<String>)>,
    /// Optional HTTP error code override for `ValidatingAdmissionPolicy` endpoints (e.g. 404/403).
    vap_status_override: Option<u16>,
    /// Optional HTTP error code override for `MutatingAdmissionPolicy` / `MutatingAdmissionPolicyBinding`.
    map_status_override: Option<u16>,
    /// Optional HTTP error code override for `wgpolicyk8s.io/*` policy report endpoints.
    policy_reports_status_override: Option<u16>,
    /// Optional HTTP error code + message override for `PATCH .../pods/{name}/resize`.
    pod_resize_status_override: Option<(u16, Option<String>)>,
    /// Optional per-path HTTP status code overrides (e.g. `"/api/v1/namespaces"` -> `403`).
    path_status_overrides: HashMap<String, u16>,
    /// Recorded `impersonate-*` HTTP header pairs across requests (preserves repeated headers).
    recorded_impersonation_headers: Vec<(String, String)>,
    /// Optional override specifically for `verb == "impersonate"` SSAR checks (`P0-1`).
    impersonate_ssar_allowed: Option<bool>,
    /// Optional `Impersonate-User` value that receives `403 Forbidden` on Secrets list/get (`P0-1`).
    denied_secrets_impersonated_user: Option<String>,
    /// Monotonic resourceVersion counter.
    next_rv: u64,
}

impl FakeKubeState {
    fn bump_rv(&mut self) -> (u64, String) {
        self.next_rv = self.next_rv.saturating_add(1);
        (self.next_rv, self.next_rv.to_string())
    }

    fn record_watch_event(&mut self, notif: WatchNotification) {
        self.watch_history.push(notif);
        if self.watch_history.len() > 256 {
            let drain = self.watch_history.len() - 256;
            self.watch_history.drain(0..drain);
        }
    }
}

/// Handle to a running loopback `fakekube` Kubernetes API server. Shuts down cleanly on drop.
pub struct FakeKubeServer {
    addr: SocketAddr,
    cancel: CancellationToken,
    state: Arc<RwLock<FakeKubeState>>,
    watch_tx: broadcast::Sender<WatchNotification>,
    force_unauthorized: Arc<AtomicBool>,
    disable_aggregated_discovery: Arc<AtomicBool>,
    disable_openapi_v3: Arc<AtomicBool>,
    ssar_calls: Arc<AtomicU64>,
    ssrr_calls: Arc<AtomicU64>,
}

impl std::fmt::Debug for FakeKubeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeKubeServer")
            .field("addr", &self.addr)
            .finish()
    }
}

impl Drop for FakeKubeServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl FakeKubeServer {
    /// Spawns a new `fakekube` server bound to `127.0.0.1:0` pre-seeded with realistic default
    /// cluster objects (namespaces, nodes, pods, deployments, services, endpointslices, secrets,
    /// CRDs, metrics, and a monitoring Prometheus service).
    pub async fn start() -> Result<Self, AppError> {
        ensure_rustls_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            AppError::new(
                ErrorKind::Network,
                format!("failed to bind fakekube listener: {err}"),
            )
        })?;
        let addr = listener.local_addr().map_err(AppError::from)?;

        let mut initial_state = FakeKubeState {
            rbac_mode: Some(FakeRbacMode::ClusterAdmin),
            next_rv: 100,
            ..FakeKubeState::default()
        };
        seed_default_objects(&mut initial_state);

        let state = Arc::new(RwLock::new(initial_state));
        let (watch_tx, _) = broadcast::channel::<WatchNotification>(256);
        let cancel = CancellationToken::new();
        let force_unauthorized = Arc::new(AtomicBool::new(false));
        let disable_aggregated_discovery = Arc::new(AtomicBool::new(false));
        let disable_openapi_v3 = Arc::new(AtomicBool::new(false));
        let ssar_calls = Arc::new(AtomicU64::new(0));
        let ssrr_calls = Arc::new(AtomicU64::new(0));

        let ctx = ServerContext {
            state: Arc::clone(&state),
            watch_tx: watch_tx.clone(),
            cancel: cancel.clone(),
            force_unauthorized: Arc::clone(&force_unauthorized),
            disable_aggregated_discovery: Arc::clone(&disable_aggregated_discovery),
            disable_openapi_v3: Arc::clone(&disable_openapi_v3),
            ssar_calls: Arc::clone(&ssar_calls),
            ssrr_calls: Arc::clone(&ssrr_calls),
        };

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _peer)) = accepted else {
                    break;
                };
                let conn_ctx = ctx.clone();
                tokio::spawn(async move {
                    handle_connection(stream, conn_ctx).await;
                });
            }
        });

        Ok(Self {
            addr,
            cancel,
            state,
            watch_tx,
            force_unauthorized,
            disable_aggregated_discovery,
            disable_openapi_v3,
            ssar_calls,
            ssrr_calls,
        })
    }

    /// Returns the base HTTP URL (e.g. `"http://127.0.0.1:41234"`).
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Builds a [`kube::Config`] pointed directly at this `fakekube` instance.
    pub fn kube_config(&self) -> Result<kube::Config, AppError> {
        let uri: http::Uri = self
            .url()
            .parse()
            .map_err(|err| AppError::config(format!("invalid fakekube URI: {err}")))?;
        let mut cfg = kube::Config::new(uri);
        cfg.default_namespace = "default".to_owned();
        // Disable automatic HTTP 429 retries so PDB eviction blocks return immediately.
        cfg.default_retry = false;
        Ok(cfg)
    }

    /// Builds a ready-to-use [`kube::Client`] pointed at this `fakekube` instance.
    pub fn kube_client(&self) -> Result<kube::Client, AppError> {
        ensure_rustls_provider();
        let cfg = self.kube_config()?;
        kube::Client::try_from(cfg).map_err(|err| AppError::internal(err.to_string()))
    }

    /// Writes a real kubeconfig YAML file pointing at this `fakekube` server into `path`.
    pub fn write_kubeconfig(
        &self,
        path: &std::path::Path,
        context_name: &str,
    ) -> Result<PathBuf, AppError> {
        let url = self.url();
        let yaml = [
            "apiVersion: v1",
            "kind: Config",
            &format!("current-context: {context_name}"),
            "clusters:",
            "- name: fakekube-cluster",
            "  cluster:",
            &format!("    server: {url}"),
            "contexts:",
            &format!("- name: {context_name}"),
            "  context:",
            "    cluster: fakekube-cluster",
            "    user: fakekube-user",
            "    namespace: default",
            "users:",
            "- name: fakekube-user",
            "  user:",
            "    token: fakekube-test-token",
            "",
        ]
        .join("\n");
        std::fs::write(path, yaml).map_err(AppError::from)?;
        Ok(path.to_path_buf())
    }

    /// Upserts a Kubernetes object into the mock store and emits a live watch event.
    pub fn upsert_object(&self, collection_key: &str, mut obj: Value) {
        let ns = obj
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let name = obj
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if let Ok(mut guard) = self.state.write() {
            let (rv_num, rv_str) = guard.bump_rv();
            if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
                if !meta.contains_key("uid") {
                    meta.insert(
                        "uid".to_owned(),
                        Value::String(format!("uid-{collection_key}-{ns}-{name}")),
                    );
                }
            }
            let existed = guard
                .objects
                .insert((collection_key.to_owned(), ns.clone(), name), obj.clone())
                .is_some();
            let event_type = if existed { "MODIFIED" } else { "ADDED" }.to_owned();
            let notif = WatchNotification {
                rv: rv_num,
                collection_key: collection_key.to_owned(),
                namespace: if ns.is_empty() { None } else { Some(ns) },
                event_type,
                object: obj,
            };
            guard.record_watch_event(notif.clone());
            drop(self.watch_tx.send(notif));
        }
    }

    /// Deletes an object from the mock store and emits a live `DELETED` watch event.
    pub fn delete_object(&self, collection_key: &str, namespace: &str, name: &str) {
        if let Ok(mut guard) = self.state.write()
            && let Some(mut removed) = guard.objects.remove(&(
                collection_key.to_owned(),
                namespace.to_owned(),
                name.to_owned(),
            ))
        {
            let (rv_num, rv_str) = guard.bump_rv();
            if let Some(meta) = removed.get_mut("metadata").and_then(Value::as_object_mut) {
                meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
            }
            let notif = WatchNotification {
                rv: rv_num,
                collection_key: collection_key.to_owned(),
                namespace: if namespace.is_empty() {
                    None
                } else {
                    Some(namespace.to_owned())
                },
                event_type: "DELETED".to_owned(),
                object: removed,
            };
            guard.record_watch_event(notif.clone());
            drop(self.watch_tx.send(notif));
        }
    }

    /// Reads a stored object directly from the in-memory store for test assertions.
    #[must_use]
    pub fn get_object(&self, collection_key: &str, namespace: &str, name: &str) -> Option<Value> {
        self.state.read().ok().and_then(|g| {
            g.objects
                .get(&(
                    collection_key.to_owned(),
                    namespace.to_owned(),
                    name.to_owned(),
                ))
                .cloned()
        })
    }

    /// Configures pod logs served by `/api/v1/namespaces/<ns>/pods/<pod>/log`.
    pub fn set_pod_logs(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
        previous: bool,
        lines: Vec<String>,
    ) {
        if let Ok(mut guard) = self.state.write() {
            guard.logs.insert(
                (
                    namespace.to_owned(),
                    pod.to_owned(),
                    container.to_owned(),
                    previous,
                ),
                lines,
            );
        }
    }

    /// Marks a pod as protected by a PodDisruptionBudget so `/eviction` returns HTTP 429.
    pub fn mark_pdb_protected(&self, namespace: &str, pod: &str) {
        if let Ok(mut guard) = self.state.write() {
            guard
                .pdb_protected_pods
                .insert((namespace.to_owned(), pod.to_owned()));
        }
    }

    /// Sets simulated RBAC mode (`ClusterAdmin` vs `Restricted`).
    pub fn set_rbac_mode(&self, mode: FakeRbacMode) {
        if let Ok(mut guard) = self.state.write() {
            guard.rbac_mode = Some(mode);
        }
    }

    /// Configures failing `/livez` and `/readyz` probe check names.
    pub fn set_health_failures(&self, livez_fails: Vec<String>, readyz_fails: Vec<String>) {
        if let Ok(mut guard) = self.state.write() {
            guard.failing_livez_checks = livez_fails;
            guard.failing_readyz_checks = readyz_fails;
        }
    }

    /// Toggles HTTP 401 Unauthorized responses on all requests (tests `SignInNeeded`).
    pub fn set_force_unauthorized(&self, enabled: bool) {
        self.force_unauthorized.store(enabled, Ordering::SeqCst);
    }

    /// Toggles disabling Aggregated Discovery v2 (tests legacy discovery fallback).
    pub fn set_disable_aggregated_discovery(&self, disabled: bool) {
        self.disable_aggregated_discovery
            .store(disabled, Ordering::SeqCst);
    }

    /// Toggles disabling `/openapi/v3` (tests `/openapi/v2` fallback).
    pub fn set_disable_openapi_v3(&self, disabled: bool) {
        self.disable_openapi_v3.store(disabled, Ordering::SeqCst);
    }

    /// Configures an optional HTTP status code (e.g. `Some(404)` or `Some(403)`) returned for
    /// `ValidatingAdmissionPolicy` requests to simulate older clusters or restricted RBAC.
    pub fn set_vap_status_code(&self, code: Option<u16>) {
        if let Ok(mut guard) = self.state.write() {
            guard.vap_status_override = code;
        }
    }

    /// Configures an optional HTTP status code (e.g. `Some(404)` or `Some(403)`) returned for
    /// `MutatingAdmissionPolicy` and `MutatingAdmissionPolicyBinding` requests.
    pub fn set_map_status_code(&self, code: Option<u16>) {
        if let Ok(mut guard) = self.state.write() {
            guard.map_status_override = code;
        }
    }

    /// Configures an optional HTTP status code (e.g. `Some(404)` or `Some(403)`) returned for
    /// `wgpolicyk8s.io/v1alpha2` `PolicyReport` and `ClusterPolicyReport` requests.
    pub fn set_policy_reports_status_code(&self, code: Option<u16>) {
        if let Ok(mut guard) = self.state.write() {
            guard.policy_reports_status_override = code;
        }
    }

    /// Configures an optional HTTP status code (e.g. `Some(404)`, `Some(405)`, or `Some(422)`)
    /// returned for `PATCH /api/v1/namespaces/{ns}/pods/{name}/resize` to simulate unsupported
    /// clusters (`F-20.5`).
    pub fn set_pod_resize_status_code(&self, code: Option<u16>) {
        self.set_pod_resize_status_code_with_message(code, None);
    }

    /// Same as [`Self::set_pod_resize_status_code`] with a custom error message payload.
    pub fn set_pod_resize_status_code_with_message(
        &self,
        code: Option<u16>,
        message: Option<String>,
    ) {
        if let Ok(mut guard) = self.state.write() {
            guard.pod_resize_status_override = code.map(|c| (c, message));
        }
    }

    /// Configures an optional HTTP status code override for an exact request path
    /// (e.g. `"/api/v1/namespaces"` -> `Some(403)` or `Some(503)`).
    pub fn set_path_status_override(&self, path: &str, code: Option<u16>) {
        if let Ok(mut guard) = self.state.write() {
            if let Some(c) = code {
                guard.path_status_overrides.insert(path.to_owned(), c);
            } else {
                guard.path_status_overrides.remove(path);
            }
        }
    }

    /// Seeds deterministic offline `F-23` expansion fixtures for Cluster API (CAPI), Tekton,
    /// Argo Workflows, Tetragon `TracingPolicy`/`TracingPolicyNamespaced`, Falco/Tetragon
    /// DaemonSet pods (with JSON pod logs), and Karmada/OCM/Rancher Fleet federation CRDs.
    pub fn seed_f23_expansion_fixtures(&self) {
        // CAPI (`cluster.x-k8s.io/v1beta1` & `controlplane.cluster.x-k8s.io/v1beta1`)
        self.upsert_object(
            "/apis/cluster.x-k8s.io/v1beta1/clusters",
            json!({
                "apiVersion": "cluster.x-k8s.io/v1beta1",
                "kind": "Cluster",
                "metadata": { "name": "workload-prod-eu", "namespace": "capi-system" },
                "spec": { "topology": { "class": "aws-eks-class", "version": "v1.34.1" } },
                "status": {
                    "phase": "Provisioned",
                    "controlPlaneReady": true,
                    "infrastructureReady": true
                }
            }),
        );
        self.upsert_object(
            "/apis/cluster.x-k8s.io/v1beta1/machinedeployments",
            json!({
                "apiVersion": "cluster.x-k8s.io/v1beta1",
                "kind": "MachineDeployment",
                "metadata": {
                    "name": "workload-prod-eu-md-0",
                    "namespace": "capi-system",
                    "labels": { "cluster.x-k8s.io/cluster-name": "workload-prod-eu" }
                },
                "spec": { "clusterName": "workload-prod-eu", "replicas": 3 },
                "status": { "replicas": 3, "readyReplicas": 3 }
            }),
        );
        self.upsert_object(
            "/apis/cluster.x-k8s.io/v1beta1/machines",
            json!({
                "apiVersion": "cluster.x-k8s.io/v1beta1",
                "kind": "Machine",
                "metadata": {
                    "name": "workload-prod-eu-md-0-abc12",
                    "namespace": "capi-system",
                    "labels": { "cluster.x-k8s.io/cluster-name": "workload-prod-eu" }
                },
                "spec": { "clusterName": "workload-prod-eu", "version": "v1.34.1" },
                "status": {
                    "phase": "Running",
                    "nodeRef": { "name": "ip-10-0-1-42.eu-west-1.compute.internal" }
                }
            }),
        );
        self.upsert_object(
            "/apis/controlplane.cluster.x-k8s.io/v1beta1/kubeadmcontrolplanes",
            json!({
                "apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
                "kind": "KubeadmControlPlane",
                "metadata": {
                    "name": "workload-prod-eu-cp",
                    "namespace": "capi-system",
                    "labels": { "cluster.x-k8s.io/cluster-name": "workload-prod-eu" }
                },
                "spec": { "version": "v1.34.1", "replicas": 3 },
                "status": { "ready": true, "readyReplicas": 3 }
            }),
        );

        // Tekton (`tekton.dev/v1`)
        self.upsert_object(
            "/apis/tekton.dev/v1/pipelines",
            json!({
                "apiVersion": "tekton.dev/v1",
                "kind": "Pipeline",
                "metadata": { "name": "build-and-deploy", "namespace": "ci" },
                "spec": { "tasks": [{ "name": "unit-tests" }, { "name": "docker-build" }] }
            }),
        );
        self.upsert_object(
            "/apis/tekton.dev/v1/pipelineruns",
            json!({
                "apiVersion": "tekton.dev/v1",
                "kind": "PipelineRun",
                "metadata": { "name": "build-and-deploy-run-42", "namespace": "ci" },
                "spec": { "pipelineRef": { "name": "build-and-deploy" } },
                "status": {
                    "startTime": "2026-03-01T10:00:00Z",
                    "completionTime": "2026-03-01T10:03:00Z",
                    "conditions": [{ "type": "Succeeded", "status": "True", "reason": "Succeeded" }]
                }
            }),
        );
        self.upsert_object(
            "/apis/tekton.dev/v1/taskruns",
            json!({
                "apiVersion": "tekton.dev/v1",
                "kind": "TaskRun",
                "metadata": {
                    "name": "build-and-deploy-run-42-unit-tests",
                    "namespace": "ci",
                    "labels": { "tekton.dev/pipelineRun": "build-and-deploy-run-42" }
                },
                "status": {
                    "podName": "build-and-deploy-run-42-unit-tests-pod",
                    "steps": [{
                        "name": "cargo-test",
                        "container": "step-cargo-test",
                        "terminated": { "exitCode": 0, "startedAt": "2026-03-01T10:00:05Z", "finishedAt": "2026-03-01T10:01:20Z" }
                    }]
                }
            }),
        );

        // Argo Workflows (`argoproj.io/v1alpha1`)
        self.upsert_object(
            "/apis/argoproj.io/v1alpha1/workflows",
            json!({
                "apiVersion": "argoproj.io/v1alpha1",
                "kind": "Workflow",
                "metadata": { "name": "nightly-etl-9x8a", "namespace": "ci" },
                "status": {
                    "phase": "Succeeded",
                    "startedAt": "2026-03-01T02:00:00Z",
                    "finishedAt": "2026-03-01T02:12:00Z",
                    "progress": "3/3"
                }
            }),
        );
        self.upsert_object(
            "/apis/argoproj.io/v1alpha1/cronworkflows",
            json!({
                "apiVersion": "argoproj.io/v1alpha1",
                "kind": "CronWorkflow",
                "metadata": { "name": "nightly-etl", "namespace": "ci" },
                "spec": { "schedule": "0 2 * * *" }
            }),
        );

        // Runtime Security: Tetragon TracingPolicies + Falco/Tetragon DaemonSet pods & Falco JSON logs
        self.upsert_object(
            "/apis/cilium.io/v1alpha1/tracingpolicies",
            json!({
                "apiVersion": "cilium.io/v1alpha1",
                "kind": "TracingPolicy",
                "metadata": { "name": "block-etc-shadow-reads" },
                "spec": {
                    "kprobes": [{
                        "call": "security_file_open",
                        "selectors": [{ "matchActions": [{ "action": "Sigkill" }] }]
                    }]
                }
            }),
        );
        self.upsert_object(
            "/apis/cilium.io/v1alpha1/tracingpoliciesnamespaced",
            json!({
                "apiVersion": "cilium.io/v1alpha1",
                "kind": "TracingPolicyNamespaced",
                "metadata": { "name": "audit-payments-exec", "namespace": "payments" },
                "spec": {
                    "kprobes": [{ "call": "sys_execve" }]
                }
            }),
        );
        self.upsert_object(
            "/api/v1/pods",
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "falco-ds-abc",
                    "namespace": "kube-system",
                    "labels": { "app.kubernetes.io/name": "falco" }
                },
                "spec": {
                    "containers": [{ "name": "falco", "image": "falcosecurity/falco:0.39.0" }]
                },
                "status": {
                    "phase": "Running",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }),
        );
        self.upsert_object(
            "/api/v1/pods",
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "tetragon-ds-xyz",
                    "namespace": "kube-system",
                    "labels": { "app.kubernetes.io/name": "tetragon" }
                },
                "spec": {
                    "containers": [
                        { "name": "tetragon", "image": "quay.io/cilium/tetragon:v1.3.0" },
                        { "name": "export-stdout", "image": "quay.io/cilium/hubble-export-stdout:v1.0.3" }
                    ]
                },
                "status": {
                    "phase": "Running",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }),
        );
        self.set_pod_logs(
            "kube-system",
            "falco-ds-abc",
            "falco",
            false,
            vec![
                r#"{"output":"10:15:00.123456789: Warning A shell was spawned in a container (user=root k8s.ns=payments k8s.pod=checkout-0 container=app proc.cmdline=/bin/sh)","priority":"Warning","rule":"Terminal shell in container","time":"2026-03-01T10:15:00.123456789Z","output_fields":{"k8s.ns.name":"payments","k8s.pod.name":"checkout-0","container.name":"app","proc.name":"sh"}}"#.to_owned(),
            ],
        );

        // Federation: Karmada + OCM + Rancher Fleet
        self.upsert_object(
            "/apis/cluster.karmada.io/v1alpha1/clusters",
            json!({
                "apiVersion": "cluster.karmada.io/v1alpha1",
                "kind": "Cluster",
                "metadata": { "name": "member-eu-west" },
                "spec": { "syncMode": "Push" },
                "status": {
                    "kubernetesVersion": "v1.34.1",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }),
        );
        self.upsert_object(
            "/apis/policy.karmada.io/v1alpha1/propagationpolicies",
            json!({
                "apiVersion": "policy.karmada.io/v1alpha1",
                "kind": "PropagationPolicy",
                "metadata": { "name": "web-propagation", "namespace": "default" },
                "spec": { "placement": { "clusterAffinity": { "clusterNames": ["member-eu-west"] } } }
            }),
        );
        self.upsert_object(
            "/apis/work.karmada.io/v1alpha2/resourcebindings",
            json!({
                "apiVersion": "work.karmada.io/v1alpha2",
                "kind": "ResourceBinding",
                "metadata": { "name": "web-deployment", "namespace": "default" },
                "spec": { "clusters": [{ "name": "member-eu-west", "replicas": 2 }] }
            }),
        );
        self.upsert_object(
            "/apis/cluster.open-cluster-management.io/v1/managedclusters",
            json!({
                "apiVersion": "cluster.open-cluster-management.io/v1",
                "kind": "ManagedCluster",
                "metadata": { "name": "ocm-us-east-1" },
                "spec": { "hubAcceptsClient": true },
                "status": {
                    "version": { "kubernetes": "v1.34.0" },
                    "conditions": [{ "type": "ManagedClusterConditionAvailable", "status": "True" }]
                }
            }),
        );
        self.upsert_object(
            "/apis/work.open-cluster-management.io/v1/manifestworks",
            json!({
                "apiVersion": "work.open-cluster-management.io/v1",
                "kind": "ManifestWork",
                "metadata": { "name": "platform-config", "namespace": "ocm-us-east-1" },
                "status": { "conditions": [{ "type": "Applied", "status": "True" }] }
            }),
        );
        self.upsert_object(
            "/apis/fleet.cattle.io/v1alpha1/gitrepos",
            json!({
                "apiVersion": "fleet.cattle.io/v1alpha1",
                "kind": "GitRepo",
                "metadata": { "name": "edge-apps", "namespace": "fleet-default" },
                "spec": { "repo": "https://github.com/example/edge-apps.git", "branch": "main" },
                "status": { "readyClusters": 2, "desiredReadyClusters": 2 }
            }),
        );
    }

    #[must_use]
    pub fn ssar_call_count(&self) -> u64 {
        self.ssar_calls.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn ssrr_call_count(&self) -> u64 {
        self.ssrr_calls.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn recorded_prom_org_ids(&self) -> Vec<Option<String>> {
        self.state
            .read()
            .map(|g| g.recorded_prom_org_ids.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn recorded_prom_auth_headers(&self) -> Vec<Option<String>> {
        self.state
            .read()
            .map(|g| g.recorded_prom_auth_headers.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn recorded_prom_queries(&self) -> Vec<String> {
        self.state
            .read()
            .map(|g| g.recorded_prom_queries.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn recorded_apply_order(&self) -> Vec<String> {
        self.state
            .read()
            .map(|g| g.recorded_apply_order.clone())
            .unwrap_or_default()
    }

    pub fn clear_recorded_apply_order(&self) {
        if let Ok(mut guard) = self.state.write() {
            guard.recorded_apply_order.clear();
        }
    }

    #[must_use]
    pub fn recorded_exec_resizes(&self) -> Vec<Value> {
        self.state
            .read()
            .map(|g| g.recorded_exec_resizes.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn recorded_status_patches(&self) -> Vec<(String, Option<String>)> {
        self.state
            .read()
            .map(|g| g.recorded_status_patches.clone())
            .unwrap_or_default()
    }

    /// Returns all recorded `impersonate-*` `(header_name, header_value)` pairs received on the wire (`P0-1`).
    #[must_use]
    pub fn recorded_impersonation_headers(&self) -> Vec<(String, String)> {
        self.state
            .read()
            .map(|g| g.recorded_impersonation_headers.clone())
            .unwrap_or_default()
    }

    /// Clears recorded `impersonate-*` headers so tests can assert subsequent requests are clean (`P0-1`).
    pub fn clear_recorded_impersonation_headers(&self) {
        if let Ok(mut guard) = self.state.write() {
            guard.recorded_impersonation_headers.clear();
        }
    }

    /// Overrides whether `verb == "impersonate"` SSAR checks return `allowed` (`P0-1`).
    pub fn set_impersonate_ssar_allowed(&self, allowed: Option<bool>) {
        if let Ok(mut guard) = self.state.write() {
            guard.impersonate_ssar_allowed = allowed;
        }
    }

    /// Configures an `Impersonate-User` identity that receives `403 Forbidden` when listing or
    /// reading Secrets (`P0-1`).
    pub fn set_denied_secrets_impersonated_user(&self, user: Option<String>) {
        if let Ok(mut guard) = self.state.write() {
            guard.denied_secrets_impersonated_user = user;
        }
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

#[derive(Clone)]
struct ServerContext {
    state: Arc<RwLock<FakeKubeState>>,
    watch_tx: broadcast::Sender<WatchNotification>,
    cancel: CancellationToken,
    force_unauthorized: Arc<AtomicBool>,
    disable_aggregated_discovery: Arc<AtomicBool>,
    disable_openapi_v3: Arc<AtomicBool>,
    ssar_calls: Arc<AtomicU64>,
    ssrr_calls: Arc<AtomicU64>,
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    raw_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedHttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn query_param(&self, key: &str) -> Option<String> {
        for (k, v) in url::form_urlencoded::parse(self.query.as_bytes()) {
            if k == key {
                return Some(v.into_owned());
            }
        }
        None
    }

    fn query_params(&self, key: &str) -> Vec<String> {
        url::form_urlencoded::parse(self.query.as_bytes())
            .filter_map(|(k, v)| (k == key).then(|| v.into_owned()))
            .collect()
    }
}

async fn handle_connection(mut stream: TcpStream, ctx: ServerContext) {
    let mut read_buf = BytesMut::with_capacity(8192);
    loop {
        let req = match read_http_request(&mut stream, &mut read_buf).await {
            Ok(Some(r)) => r,
            Ok(None) | Err(()) => break,
        };

        if ctx.force_unauthorized.load(Ordering::SeqCst) {
            let status = status_json(401, "Unauthorized", "token expired; sign-in required");
            let _ = write_json_response(&mut stream, 401, &status).await.ok();
            continue;
        }

        // Check for WebSocket upgrade (exec / attach / portforward).
        let is_ws = req
            .header("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        if is_ws {
            if let Some(override_code) = ctx
                .state
                .read()
                .ok()
                .and_then(|g| g.path_status_overrides.get(&req.path).copied())
            {
                let status = status_json(
                    override_code,
                    "Error",
                    &format!(
                        "configured status override {override_code} for {}",
                        req.path
                    ),
                );
                let _ = write_json_response(&mut stream, override_code, &status)
                    .await
                    .ok();
                continue;
            }
            if req.path.ends_with("/portforward") {
                let parts: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
                // /api/v1/namespaces/{ns}/pods/{name}/portforward
                if parts.len() == 7
                    && parts[0] == "api"
                    && parts[1] == "v1"
                    && parts[2] == "namespaces"
                    && parts[4] == "pods"
                    && parts[6] == "portforward"
                {
                    let pod_exists = ctx.state.read().ok().is_some_and(|g| {
                        g.objects.contains_key(&(
                            "/api/v1/pods".to_owned(),
                            parts[3].to_owned(),
                            parts[5].to_owned(),
                        ))
                    });
                    if !pod_exists {
                        let status = status_json(
                            404,
                            "NotFound",
                            &format!("pods \"{}\" not found", parts[5]),
                        );
                        let _ = write_json_response(&mut stream, 404, &status).await.ok();
                        continue;
                    }
                }
            }
            handle_websocket_upgrade(&mut stream, &req, &ctx).await;
            break;
        }

        // Check for ?watch=true streaming NDJSON watch.
        if req.method == "GET"
            && req
                .query_param("watch")
                .is_some_and(|w| w == "true" || w == "1")
        {
            handle_watch_stream(&mut stream, &req, &ctx).await;
            break;
        }

        let (code, content_type, body_bytes) = route_http_request(&req, &ctx);
        if write_http_response(&mut stream, code, content_type, &body_bytes)
            .await
            .is_err()
        {
            break;
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
) -> Result<Option<ParsedHttpRequest>, ()> {
    let header_end = loop {
        if let Some(pos) = find_double_crlf(buf) {
            break pos;
        }
        let n = stream.read_buf(buf).await.map_err(|_| ())?;
        if n == 0 {
            return Ok(None);
        }
    };

    let header_bytes = buf.split_to(header_end + 4);
    let header_text = String::from_utf8_lossy(&header_bytes[..header_end]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or(())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(())?.to_owned();
    let target = parts.next().ok_or(())?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.to_owned(), String::new()),
    };

    let mut headers = HashMap::new();
    let mut raw_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            raw_headers.push((key.clone(), val.clone()));
            headers.insert(key, val);
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let body = if is_chunked {
        read_chunked_body(stream, buf).await?
    } else if content_len > 0 {
        while buf.len() < content_len {
            let n = stream.read_buf(buf).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
        }
        buf.split_to(content_len).to_vec()
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        raw_headers,
        body,
    }))
}

async fn read_chunked_body(stream: &mut TcpStream, buf: &mut BytesMut) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let crlf = loop {
            if let Some(pos) = find_crlf(buf) {
                break pos;
            }
            let n = stream.read_buf(buf).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
        };
        let size_line = buf.split_to(crlf + 2);
        let size_str = String::from_utf8_lossy(&size_line[..crlf]);
        let hex = size_str.split(';').next().unwrap_or("0").trim();
        let chunk_size = usize::from_str_radix(hex, 16).map_err(|_| ())?;
        if chunk_size == 0 {
            // Drain trailing CRLF.
            while buf.len() < 2 {
                let n = stream.read_buf(buf).await.map_err(|_| ())?;
                if n == 0 {
                    break;
                }
            }
            if buf.len() >= 2 {
                drop(buf.split_to(2));
            }
            break;
        }
        while buf.len() < chunk_size + 2 {
            let n = stream.read_buf(buf).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
        }
        let chunk = buf.split_to(chunk_size);
        out.extend_from_slice(&chunk);
        drop(buf.split_to(2));
    }
    Ok(out)
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn route_http_request(
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
) -> (u16, &'static str, Vec<u8>) {
    let path = req.path.as_str();

    let imp_headers: Vec<(String, String)> = req
        .raw_headers
        .iter()
        .filter(|(k, _)| k.starts_with("impersonate-"))
        .cloned()
        .collect();
    if !imp_headers.is_empty()
        && let Ok(mut guard) = ctx.state.write()
    {
        guard.recorded_impersonation_headers.extend(imp_headers);
    }

    if let Some(imp_user) = req.header("impersonate-user")
        && (path == "/api/v1/secrets"
            || path.starts_with("/api/v1/secrets/")
            || (path.starts_with("/api/v1/namespaces/")
                && (path.ends_with("/secrets") || path.contains("/secrets/"))))
        && ctx
            .state
            .read()
            .ok()
            .is_some_and(|g| g.denied_secrets_impersonated_user.as_deref() == Some(imp_user))
    {
        return json_ok(
            403,
            &status_json(
                403,
                "Forbidden",
                &format!("secrets forbidden for impersonated user {imp_user}"),
            ),
        );
    }

    if let Some(code) = ctx
        .state
        .read()
        .ok()
        .and_then(|g| g.path_status_overrides.get(path).copied())
    {
        let reason = match code {
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "NotFound",
            503 => "ServiceUnavailable",
            _ => "Error",
        };
        return json_ok(
            code,
            &status_json(code, reason, &format!("simulated HTTP {code} for {path}")),
        );
    }

    // 1. /version, /livez, /readyz
    if req.method == "GET" && path == "/version" {
        let body = json!({
            "major": "1",
            "minor": "34",
            "gitVersion": "v1.34.2+fakekube",
            "gitCommit": "deadbeef",
            "gitTreeState": "clean",
            "buildDate": "2026-01-01T00:00:00Z",
            "goVersion": "go1.24.0",
            "compiler": "gc",
            "platform": "linux/amd64"
        });
        return json_ok(200, &body);
    }
    if req.method == "GET" && (path == "/livez" || path == "/readyz") {
        let fails = ctx
            .state
            .read()
            .map(|g| {
                if path == "/livez" {
                    g.failing_livez_checks.clone()
                } else {
                    g.failing_readyz_checks.clone()
                }
            })
            .unwrap_or_default();
        let mut text = String::from("[+]ping ok\n[+]etcd ok\n");
        for f in &fails {
            text.push_str(&format!("[-]{f} failed: simulated check failure\n"));
        }
        if fails.is_empty() {
            text.push_str("ok\n");
            return (200, "text/plain; charset=utf-8", text.into_bytes());
        }
        text.push_str("health check failed\n");
        return (500, "text/plain; charset=utf-8", text.into_bytes());
    }

    // 2. Aggregated & Legacy API Discovery
    let wants_aggregated = req
        .header("accept")
        .is_some_and(|a| a.contains("apidiscovery.k8s.io"));
    if req.method == "GET" && path == "/api" {
        if wants_aggregated {
            if ctx.disable_aggregated_discovery.load(Ordering::SeqCst) {
                return json_ok(
                    406,
                    &status_json(406, "NotAcceptable", "aggregated discovery disabled"),
                );
            }
            return json_ok(200, &aggregated_core_discovery());
        }
        return json_ok(200, &json!({ "kind": "APIVersions", "versions": ["v1"] }));
    }
    if req.method == "GET" && path == "/api/v1" {
        return json_ok(200, &legacy_core_v1_resources());
    }
    if req.method == "GET" && path == "/apis" {
        if wants_aggregated {
            if ctx.disable_aggregated_discovery.load(Ordering::SeqCst) {
                return json_ok(
                    406,
                    &status_json(406, "NotAcceptable", "aggregated discovery disabled"),
                );
            }
            return json_ok(200, &aggregated_apis_discovery());
        }
        return json_ok(200, &legacy_api_groups());
    }
    if req.method == "GET"
        && path.starts_with("/apis/")
        && path.matches('/').count() == 3
        && let Some(res_list) = legacy_group_version_resources(path)
    {
        return json_ok(200, &res_list);
    }

    // 3. RBAC SSAR / SSRR
    if req.method == "POST" && path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" {
        return handle_ssar(req, ctx);
    }
    if req.method == "POST" && path == "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" {
        return handle_ssrr(req, ctx);
    }

    // 4. Metrics Server (metrics.k8s.io/v1beta1)
    if req.method == "GET" && path == "/apis/metrics.k8s.io/v1beta1/nodes" {
        let items = ctx
            .state
            .read()
            .map(|g| g.node_metrics.clone())
            .unwrap_or_default();
        return json_ok(
            200,
            &json!({
                "kind": "NodeMetricsList",
                "apiVersion": "metrics.k8s.io/v1beta1",
                "metadata": {},
                "items": items
            }),
        );
    }
    if req.method == "GET"
        && (path == "/apis/metrics.k8s.io/v1beta1/pods"
            || (path.starts_with("/apis/metrics.k8s.io/v1beta1/namespaces/")
                && path.ends_with("/pods")))
    {
        let ns_filter = path
            .strip_prefix("/apis/metrics.k8s.io/v1beta1/namespaces/")
            .and_then(|s| s.strip_suffix("/pods"));
        let items: Vec<Value> = ctx
            .state
            .read()
            .map(|g| {
                g.pod_metrics
                    .iter()
                    .filter(|item| {
                        ns_filter.is_none_or(|ns| {
                            item.pointer("/metadata/namespace").and_then(Value::as_str) == Some(ns)
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        return json_ok(
            200,
            &json!({
                "kind": "PodMetricsList",
                "apiVersion": "metrics.k8s.io/v1beta1",
                "metadata": {},
                "items": items
            }),
        );
    }

    // 5. OpenAPI v3 & v2 Schema Endpoints
    if req.method == "GET" && (path == "/openapi/v3" || path.starts_with("/openapi/v3/")) {
        return handle_openapi_v3(path, ctx);
    }
    if req.method == "GET" && path == "/openapi/v2" {
        return json_ok(200, &mock_openapi_v2_doc());
    }

    // 5b. Kubelet Node Stats Summary (/api/v1/nodes/{name}/proxy/stats/summary)
    if req.method == "GET"
        && path.starts_with("/api/v1/nodes/")
        && path.ends_with("/proxy/stats/summary")
    {
        return handle_kubelet_stats_summary(path);
    }

    // 5c. Prometheus API Service Proxy & Direct External Prometheus Endpoints
    if req.method == "GET"
        && (path.contains("/proxy/api/v1/query")
            || path == "/api/v1/query"
            || path == "/api/v1/query_range"
            || path.ends_with("/api/v1/query")
            || path.ends_with("/api/v1/query_range"))
    {
        return handle_prometheus_proxy(req, ctx);
    }
    if req.method == "GET"
        && (path.contains("/proxy/api/v1/alerts")
            || path == "/api/v1/alerts"
            || path.ends_with("/api/v1/alerts"))
    {
        return handle_prometheus_alerts(req, ctx);
    }

    // 5d. ServiceAccount TokenRequest (/api/v1/namespaces/{ns}/serviceaccounts/{sa}/token)
    if req.method == "POST"
        && path.starts_with("/api/v1/namespaces/")
        && path.contains("/serviceaccounts/")
        && path.ends_with("/token")
    {
        return handle_sa_token_request(req, path);
    }

    // 6. Pod Logs (/api/v1/namespaces/{ns}/pods/{pod}/log)
    if req.method == "GET" && path.starts_with("/api/v1/namespaces/") && path.ends_with("/log") {
        return handle_pod_logs(req, ctx);
    }

    // 7. Generic CRUD & Subresources
    handle_resource_crud(req, ctx)
}

fn handle_ssar(req: &ParsedHttpRequest, ctx: &ServerContext) -> (u16, &'static str, Vec<u8>) {
    ctx.ssar_calls.fetch_add(1, Ordering::SeqCst);
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    let verb = body
        .pointer("/spec/resourceAttributes/verb")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let group = body
        .pointer("/spec/resourceAttributes/group")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let resource = body
        .pointer("/spec/resourceAttributes/resource")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let subresource = body
        .pointer("/spec/resourceAttributes/subresource")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let (mode, imp_override) = ctx
        .state
        .read()
        .ok()
        .map(|g| {
            (
                g.rbac_mode.clone().unwrap_or(FakeRbacMode::ClusterAdmin),
                g.impersonate_ssar_allowed,
            )
        })
        .unwrap_or((FakeRbacMode::ClusterAdmin, None));

    let allowed = if verb == "impersonate"
        && let Some(override_allowed) = imp_override
    {
        override_allowed
    } else {
        match mode {
            FakeRbacMode::ClusterAdmin => true,
            FakeRbacMode::Restricted {
                can_list_namespaces,
                can_read_secrets,
                can_exec_pods,
                can_port_forward,
                can_mutate_workloads,
            } => match (verb, group, resource, subresource) {
                ("*", "*", "*", _) => false,
                ("list", "", "namespaces", _) => can_list_namespaces,
                ("get", "", "secrets", _) => can_read_secrets,
                ("create", "", "pods", "exec") => can_exec_pods,
                ("create", "", "pods", "portforward") => can_port_forward,
                ("patch" | "update", "apps", "deployments", _) => can_mutate_workloads,
                ("get" | "list" | "watch", _, _, _) => true,
                _ => false,
            },
        }
    };

    json_ok(
        201,
        &json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectAccessReview",
            "metadata": {},
            "spec": body.get("spec").cloned().unwrap_or_else(|| json!({})),
            "status": { "allowed": allowed }
        }),
    )
}

fn handle_ssrr(req: &ParsedHttpRequest, ctx: &ServerContext) -> (u16, &'static str, Vec<u8>) {
    ctx.ssrr_calls.fetch_add(1, Ordering::SeqCst);
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    let mode = ctx
        .state
        .read()
        .ok()
        .and_then(|g| g.rbac_mode.clone())
        .unwrap_or(FakeRbacMode::ClusterAdmin);

    let rules = match mode {
        FakeRbacMode::ClusterAdmin => vec![json!({
            "verbs": ["*"],
            "apiGroups": ["*"],
            "resources": ["*"]
        })],
        FakeRbacMode::Restricted {
            can_read_secrets,
            can_exec_pods,
            can_port_forward,
            can_mutate_workloads,
            ..
        } => {
            let mut r = vec![json!({
                "verbs": ["get", "list", "watch"],
                "apiGroups": ["", "apps"],
                "resources": ["pods", "deployments", "services", "configmaps"]
            })];
            if can_read_secrets {
                r.push(json!({ "verbs": ["get", "list"], "apiGroups": [""], "resources": ["secrets"] }));
            }
            if can_exec_pods {
                r.push(
                    json!({ "verbs": ["create"], "apiGroups": [""], "resources": ["pods/exec"] }),
                );
            }
            if can_port_forward {
                r.push(json!({ "verbs": ["create"], "apiGroups": [""], "resources": ["pods/portforward"] }));
            }
            if can_mutate_workloads {
                r.push(json!({ "verbs": ["patch", "update"], "apiGroups": ["apps"], "resources": ["deployments"] }));
            }
            r
        }
    };

    json_ok(
        201,
        &json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectRulesReview",
            "metadata": {},
            "spec": body.get("spec").cloned().unwrap_or_else(|| json!({})),
            "status": {
                "resourceRules": rules,
                "nonResourceRules": [],
                "incomplete": false
            }
        }),
    )
}

fn handle_prometheus_proxy(
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
) -> (u16, &'static str, Vec<u8>) {
    let org_id = req.header("x-scope-orgid").map(str::to_owned);
    let auth = req.header("authorization").map(str::to_owned);
    let query = req.query_param("query").unwrap_or_default();
    if let Ok(mut guard) = ctx.state.write() {
        guard.recorded_prom_org_ids.push(org_id);
        guard.recorded_prom_auth_headers.push(auth);
        if !query.is_empty() {
            guard.recorded_prom_queries.push(query.clone());
        }
    }

    let now_secs = now_epoch_ms() / 1000;
    if req.path.ends_with("/query_range") {
        let start = req
            .query_param("start")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(now_secs - 120);
        let end = req
            .query_param("end")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(now_secs);
        let mid = (start + end) / 2;
        return json_ok(
            200,
            &json!({
                "status": "success",
                "data": {
                    "resultType": "matrix",
                    "result": [{
                        "metric": { "namespace": "default", "pod": "web-0" },
                        "values": [
                            [start, "120.5"],
                            [mid, "145.0"],
                            [end, "132.25"]
                        ]
                    }]
                }
            }),
        );
    }

    if let Some(special) = match_specialized_promql_vector(&query, now_secs) {
        return json_ok(200, &special);
    }

    json_ok(
        200,
        &json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": { "namespace": "default", "pod": "web-0" },
                    "value": [now_secs, "135.75"]
                }]
            }
        }),
    )
}

fn match_specialized_promql_vector(query: &str, now_secs: i64) -> Option<Value> {
    if query.contains("DCGM_FI_DEV_GPU_UTIL") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "node": "gpu-node-1",
                        "namespace": "ml",
                        "pod": "trainer-0",
                        "gpu": "0"
                    },
                    "value": [now_secs, "84.5"]
                }]
            }
        }));
    }
    if query.contains("DCGM_FI_DEV_FB_USED") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "node": "gpu-node-1",
                        "namespace": "ml",
                        "pod": "trainer-0",
                        "gpu": "0"
                    },
                    "value": [now_secs, "17179869184"]
                }]
            }
        }));
    }
    if query.contains("DCGM_FI_DEV_FB_FREE") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "node": "gpu-node-1",
                        "namespace": "ml",
                        "pod": "trainer-0",
                        "gpu": "0"
                    },
                    "value": [now_secs, "68719476736"]
                }]
            }
        }));
    }
    if query.contains("hubble_http_requests_total") {
        let is_err_ratio = query.contains(r#"status=~"5..""#);
        let val = if is_err_ratio { "0.025" } else { "145.0" };
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "default",
                        "source_workload": "frontend",
                        "destination_namespace": "default",
                        "destination_workload": "api"
                    },
                    "value": [now_secs, val]
                }]
            }
        }));
    }
    if query.contains("hubble_dns_queries_total") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "default",
                        "source_workload": "frontend"
                    },
                    "value": [now_secs, "42.0"]
                }]
            }
        }));
    }
    if query.contains("hubble_dns_responses_total") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "default",
                        "source_workload": "frontend",
                        "rcode": "Non-Existent Domain"
                    },
                    "value": [now_secs, "1.5"]
                }]
            }
        }));
    }
    if query.contains("hubble_drop_total") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "reason": "POLICY_DENIED",
                        "source_namespace": "default",
                        "source_workload": "frontend",
                        "destination_namespace": "payments",
                        "destination_workload": "db"
                    },
                    "value": [now_secs, "3.0"]
                }]
            }
        }));
    }
    if query.contains("tetragon_policy_events_total") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "namespace": "payments",
                        "policy": "block-etc-shadow-reads",
                        "hook": "security_file_open",
                        "action": "Sigkill"
                    },
                    "value": [now_secs, "0.5"]
                }]
            }
        }));
    }
    if query.contains("hubble_flows_processed_total") {
        let is_err = query.contains("DROPPED");
        let val = if is_err { "1.5" } else { "75.0" };
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "default",
                        "source_workload": "frontend",
                        "destination_namespace": "default",
                        "destination_workload": "api",
                        "protocol": "http"
                    },
                    "value": [now_secs, val]
                }]
            }
        }));
    }
    if query.contains("hubble_http_request_duration_seconds_bucket") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "source_namespace": "default",
                        "source_workload": "frontend",
                        "destination_namespace": "default",
                        "destination_workload": "api"
                    },
                    "value": [now_secs, "31.2"]
                }]
            }
        }));
    }
    if query.contains("istio_requests_total") {
        let is_err = query.contains("response_code");
        let val = if is_err { "4.0" } else { "80.0" };
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {
                        "metric": {
                            "source_workload_namespace": "default",
                            "source_workload": "frontend",
                            "destination_workload_namespace": "default",
                            "destination_workload": "api",
                            "request_protocol": "http"
                        },
                        "value": [now_secs, val]
                    },
                    {
                        "metric": {
                            "source_workload_namespace": "default",
                            "source_workload": "api",
                            "destination_workload_namespace": "default",
                            "destination_workload": "payments",
                            "request_protocol": "grpc"
                        },
                        "value": [now_secs, if is_err { "0.0" } else { "25.0" }]
                    }
                ]
            }
        }));
    }
    if query.contains("istio_request_duration_milliseconds_bucket") {
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {
                        "metric": {
                            "source_workload_namespace": "default",
                            "source_workload": "frontend",
                            "destination_workload_namespace": "default",
                            "destination_workload": "api"
                        },
                        "value": [now_secs, "64.5"]
                    },
                    {
                        "metric": {
                            "source_workload_namespace": "default",
                            "source_workload": "api",
                            "destination_workload_namespace": "default",
                            "destination_workload": "payments"
                        },
                        "value": [now_secs, "19.0"]
                    }
                ]
            }
        }));
    }
    if query.contains("kubelet_volume_stats_inodes_used") {
        let (ns, pvc) = if query.contains(r#"namespace="payments""#) {
            ("payments", "pg-data")
        } else {
            ("default", "data-expandable")
        };
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "namespace": ns,
                        "persistentvolumeclaim": pvc
                    },
                    "value": [now_secs, "12.5"]
                }]
            }
        }));
    }
    if query.contains("kubelet_volume_stats_capacity_bytes") {
        let (ns, pvc) = if query.contains(r#"namespace="payments""#) {
            ("payments", "pg-data")
        } else {
            ("default", "data-expandable")
        };
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "namespace": ns,
                        "persistentvolumeclaim": pvc
                    },
                    "value": [now_secs, "10737418240"]
                }]
            }
        }));
    }
    if query.contains("kubelet_volume_stats_used_bytes") {
        let (ns, pvc) = if query.contains(r#"namespace="payments""#) {
            ("payments", "pg-data")
        } else {
            ("default", "data-expandable")
        };
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "namespace": ns,
                        "persistentvolumeclaim": pvc
                    },
                    "value": [now_secs, "3221225472"]
                }]
            }
        }));
    }
    if query.contains("kubelet_volume_stats_available_bytes") {
        let (ns, pvc) = if query.contains(r#"namespace="payments""#) {
            ("payments", "pg-data")
        } else {
            ("default", "data-expandable")
        };
        return Some(json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [{
                    "metric": {
                        "namespace": ns,
                        "persistentvolumeclaim": pvc
                    },
                    "value": [now_secs, "7516192768"]
                }]
            }
        }));
    }
    None
}

fn handle_prometheus_alerts(
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
) -> (u16, &'static str, Vec<u8>) {
    let org_id = req.header("x-scope-orgid").map(str::to_owned);
    let auth = req.header("authorization").map(str::to_owned);
    if let Ok(mut guard) = ctx.state.write() {
        guard.recorded_prom_org_ids.push(org_id);
        guard.recorded_prom_auth_headers.push(auth);
    }

    json_ok(
        200,
        &json!({
            "status": "success",
            "data": {
                "alerts": [
                    {
                        "labels": {
                            "alertname": "KubePodCrashLooping",
                            "severity": "critical",
                            "namespace": "default",
                            "pod": "web-0"
                        },
                        "annotations": {
                            "summary": "Pod default/web-0 is restarting frequently"
                        },
                        "state": "firing",
                        "activeAt": "2026-01-01T00:10:00Z"
                    },
                    {
                        "labels": {
                            "alertname": "NodeFilesystemAlmostOutOfSpace",
                            "severity": "warning",
                            "node": "worker-1"
                        },
                        "annotations": {
                            "description": "Node worker-1 disk usage > 85%"
                        },
                        "state": "pending",
                        "activeAt": "2026-01-01T00:12:00Z"
                    }
                ]
            }
        }),
    )
}

fn handle_kubelet_stats_summary(path: &str) -> (u16, &'static str, Vec<u8>) {
    let node_name = path
        .strip_prefix("/api/v1/nodes/")
        .and_then(|s| s.strip_suffix("/proxy/stats/summary"))
        .unwrap_or("worker-1");
    json_ok(
        200,
        &json!({
            "node": {
                "nodeName": node_name,
                "fs": {
                    "usedBytes": 12_000_000_000_u64,
                    "capacityBytes": 50_000_000_000_u64,
                    "availableBytes": 38_000_000_000_u64
                },
                "runtime": {
                    "imageFs": {
                        "usedBytes": 4_500_000_000_u64
                    }
                },
                "cpu": { "psi": { "some": { "avg10": 1.25 } } },
                "memory": { "psi": { "some": { "avg10": 0.5 } } },
                "io": { "psi": { "some": { "avg10": 0.25 } } }
            },
            "pods": [{
                "podRef": { "name": "web-0", "namespace": "default" },
                "volume": [{
                    "name": "data-vol",
                    "pvcRef": { "name": "data-expandable", "namespace": "default" },
                    "usedBytes": 3_000_000_000_u64,
                    "capacityBytes": 10_737_418_240_u64,
                    "availableBytes": 7_737_418_240_u64,
                    "inodesUsed": 150_u64,
                    "inodes": 655_360_u64
                }]
            }]
        }),
    )
}

fn handle_sa_token_request(req: &ParsedHttpRequest, path: &str) -> (u16, &'static str, Vec<u8>) {
    // /api/v1/namespaces/{ns}/serviceaccounts/{sa}/token
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let ns = segs.get(3).copied().unwrap_or("default");
    let sa = segs.get(5).copied().unwrap_or("default");
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
    let exp = body
        .pointer("/spec/expirationSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(3600);
    json_ok(
        201,
        &json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "metadata": { "name": sa, "namespace": ns },
            "spec": { "expirationSeconds": exp },
            "status": {
                "token": format!("fakekube-sa-token-{ns}-{sa}-{exp}"),
                "expirationTimestamp": "2027-01-01T00:00:00Z"
            }
        }),
    )
}

fn handle_openapi_v3(path: &str, ctx: &ServerContext) -> (u16, &'static str, Vec<u8>) {
    if ctx.disable_openapi_v3.load(Ordering::SeqCst) {
        return json_ok(
            404,
            &status_json(404, "NotFound", "openapi v3 disabled in fakekube"),
        );
    }
    match path {
        "/openapi/v3" => json_ok(
            200,
            &json!({
                "paths": {
                    "api/v1": { "serverRelativeURL": "/openapi/v3/api/v1?hash=abc123" },
                    "apis/apps/v1": { "serverRelativeURL": "/openapi/v3/apis/apps/v1?hash=def456" }
                }
            }),
        ),
        "/openapi/v3/api/v1" => json_ok(
            200,
            &json!({
                "openapi": "3.0.0",
                "components": {
                    "schemas": {
                        "io.k8s.api.core.v1.PodSpec": {
                            "type": "object",
                            "required": ["containers"],
                            "properties": {
                                "restartPolicy": {
                                    "type": "string",
                                    "description": "Restart policy for all containers within the pod.",
                                    "enum": ["Always", "OnFailure", "Never"]
                                },
                                "containers": {
                                    "type": "array",
                                    "description": "List of containers belonging to the pod.",
                                    "items": { "type": "object" }
                                }
                            }
                        },
                        "io.k8s.api.core.v1.Pod": {
                            "type": "object",
                            "description": "Pod is a collection of containers that can run on a host.",
                            "x-kubernetes-group-version-kind": [
                                { "group": "", "version": "v1", "kind": "Pod" }
                            ],
                            "required": ["spec"],
                            "properties": {
                                "spec": {
                                    "description": "Specification of the desired behavior of the pod.",
                                    "allOf": [{ "$ref": "#/components/schemas/io.k8s.api.core.v1.PodSpec" }]
                                }
                            }
                        }
                    }
                }
            }),
        ),
        "/openapi/v3/apis/apps/v1" => json_ok(
            200,
            &json!({
                "openapi": "3.0.0",
                "components": {
                    "schemas": {
                        "io.k8s.api.apps.v1.DeploymentSpec": {
                            "type": "object",
                            "properties": {
                                "replicas": {
                                    "type": "integer",
                                    "format": "int32",
                                    "description": "Number of desired pods."
                                },
                                "paused": {
                                    "type": "boolean",
                                    "description": "Indicates that the deployment is paused."
                                }
                            }
                        },
                        "io.k8s.api.apps.v1.Deployment": {
                            "type": "object",
                            "description": "Deployment enables declarative updates for Pods and ReplicaSets.",
                            "x-kubernetes-group-version-kind": [
                                { "group": "apps", "version": "v1", "kind": "Deployment" }
                            ],
                            "properties": {
                                "spec": {
                                    "allOf": [{ "$ref": "#/components/schemas/io.k8s.api.apps.v1.DeploymentSpec" }]
                                }
                            }
                        }
                    }
                }
            }),
        ),
        _ => json_ok(
            404,
            &status_json(404, "NotFound", &format!("unknown openapi path {path}")),
        ),
    }
}

fn mock_openapi_v2_doc() -> Value {
    json!({
        "swagger": "2.0",
        "definitions": {
            "io.k8s.api.core.v1.Pod": {
                "type": "object",
                "description": "Pod (Swagger v2 fallback).",
                "x-kubernetes-group-version-kind": [
                    { "group": "", "version": "v1", "kind": "Pod" }
                ],
                "properties": {
                    "spec": {
                        "type": "object",
                        "description": "Pod specification."
                    }
                }
            },
            "io.k8s.api.apps.v1.Deployment": {
                "type": "object",
                "description": "Deployment (Swagger v2 fallback).",
                "x-kubernetes-group-version-kind": [
                    { "group": "apps", "version": "v1", "kind": "Deployment" }
                ],
                "properties": {
                    "spec": {
                        "type": "object",
                        "properties": {
                            "replicas": { "type": "integer", "format": "int32" }
                        }
                    }
                }
            }
        }
    })
}

fn handle_pod_logs(req: &ParsedHttpRequest, ctx: &ServerContext) -> (u16, &'static str, Vec<u8>) {
    // /api/v1/namespaces/{ns}/pods/{pod}/log
    let parts: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
    if parts.len() != 7 {
        return json_ok(404, &status_json(404, "NotFound", "invalid pod log path"));
    }
    let ns = parts[3];
    let pod = parts[5];
    let container = req.query_param("container").unwrap_or_default();
    let previous = req
        .query_param("previous")
        .is_some_and(|v| v == "true" || v == "1");
    let timestamps = req
        .query_param("timestamps")
        .is_some_and(|v| v == "true" || v == "1");
    let tail_lines = req
        .query_param("tailLines")
        .and_then(|v| v.parse::<usize>().ok());

    let lines = ctx
        .state
        .read()
        .ok()
        .and_then(|g| {
            g.logs
                .get(&(ns.to_owned(), pod.to_owned(), container.clone(), previous))
                .or_else(|| {
                    g.logs
                        .get(&(ns.to_owned(), pod.to_owned(), String::new(), previous))
                })
                .cloned()
        })
        .unwrap_or_else(|| {
            vec![
                format!("INFO starting pod {pod}"),
                format!(r#"{{"level":"warn","pod":"{pod}","msg":"slow query"}}"#),
            ]
        });

    let slice = match tail_lines {
        Some(n) if n < lines.len() => &lines[lines.len() - n..],
        _ => &lines[..],
    };

    let mut out = String::new();
    for (idx, line) in slice.iter().enumerate() {
        if timestamps {
            out.push_str(&format!("2026-01-01T00:00:{idx:02}.000000Z {line}\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    (200, "text/plain; charset=utf-8", out.into_bytes())
}

#[derive(Debug)]
struct ResourceRoute {
    collection_key: String,
    namespace: Option<String>,
    name: Option<String>,
    subresource: Option<String>,
}

fn parse_resource_route(path: &str) -> Option<ResourceRoute> {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segs.len() < 3 {
        return None;
    }

    let (prefix, rest) = if segs[0] == "api" && segs.len() >= 3 {
        (format!("/api/{}", segs[1]), &segs[2..])
    } else if segs[0] == "apis" && segs.len() >= 4 {
        (format!("/apis/{}/{}", segs[1], segs[2]), &segs[3..])
    } else {
        return None;
    };

    if rest.is_empty() {
        return None;
    }

    if rest[0] == "namespaces" && rest.len() >= 3 {
        let ns = rest[1].to_owned();
        let plural = rest[2];
        let name = rest.get(3).map(|s| (*s).to_owned());
        let subresource = rest.get(4).map(|s| (*s).to_owned());
        return Some(ResourceRoute {
            collection_key: format!("{prefix}/{plural}"),
            namespace: Some(ns),
            name,
            subresource,
        });
    }

    let plural = rest[0];
    let name = rest.get(1).map(|s| (*s).to_owned());
    let subresource = rest.get(2).map(|s| (*s).to_owned());
    Some(ResourceRoute {
        collection_key: format!("{prefix}/{plural}"),
        namespace: None,
        name,
        subresource,
    })
}

fn handle_resource_crud(
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
) -> (u16, &'static str, Vec<u8>) {
    let Some(route) = parse_resource_route(&req.path) else {
        return json_ok(
            404,
            &status_json(404, "NotFound", &format!("unknown path {}", req.path)),
        );
    };

    let dry_run = req
        .query_param("dryRun")
        .is_some_and(|v| v.eq_ignore_ascii_case("all"));
    let ns_key = route.namespace.clone().unwrap_or_default();

    // Subresources: /scale, /eviction, /ephemeralcontainers, /resize
    if let (Some(name), Some(sub)) = (&route.name, &route.subresource) {
        if sub == "scale" {
            return handle_scale_subresource(req, ctx, &route, &ns_key, name);
        }
        if sub == "eviction" && req.method == "POST" {
            let body_dry_run = serde_json::from_slice::<Value>(&req.body)
                .ok()
                .and_then(|v| {
                    v.pointer("/deleteOptions/dryRun")
                        .and_then(Value::as_array)
                        .map(|arr| !arr.is_empty())
                })
                .unwrap_or(false);
            return handle_eviction_subresource(
                ctx,
                &route,
                &ns_key,
                name,
                dry_run || body_dry_run,
            );
        }
        if sub == "ephemeralcontainers" && req.method == "PATCH" {
            return handle_patch_object(req, ctx, &route, &ns_key, name, dry_run);
        }
        if sub == "resize" && route.collection_key == "/api/v1/pods" && req.method == "PATCH" {
            return handle_pod_resize_subresource(req, ctx, &route, &ns_key, name, dry_run);
        }
        if sub == "status" && req.method == "PATCH" {
            if let Ok(mut guard) = ctx.state.write() {
                guard.recorded_status_patches.push((
                    req.path.clone(),
                    req.header("content-type").map(str::to_owned),
                ));
            }
            return handle_patch_object(req, ctx, &route, &ns_key, name, dry_run);
        }
    }

    match (req.method.as_str(), &route.name) {
        ("GET", None) => {
            if (route
                .collection_key
                .ends_with("/validatingadmissionpolicies")
                || route
                    .collection_key
                    .ends_with("/validatingadmissionpolicybindings"))
                && let Some(code) = ctx.state.read().ok().and_then(|g| g.vap_status_override)
            {
                let reason = match code {
                    403 => "Forbidden",
                    404 => "NotFound",
                    _ => "Failure",
                };
                return json_ok(
                    code,
                    &status_json(
                        code,
                        reason,
                        "validatingadmissionpolicies unavailable in fakekube",
                    ),
                );
            }
            if (route.collection_key.ends_with("/mutatingadmissionpolicies")
                || route
                    .collection_key
                    .ends_with("/mutatingadmissionpolicybindings"))
                && let Some(code) = ctx.state.read().ok().and_then(|g| g.map_status_override)
            {
                let reason = match code {
                    403 => "Forbidden",
                    404 => "NotFound",
                    _ => "Failure",
                };
                return json_ok(
                    code,
                    &status_json(
                        code,
                        reason,
                        "mutatingadmissionpolicies unavailable in fakekube",
                    ),
                );
            }
            if route.collection_key.starts_with("/apis/wgpolicyk8s.io/")
                && let Some(code) = ctx
                    .state
                    .read()
                    .ok()
                    .and_then(|g| g.policy_reports_status_override)
            {
                let reason = match code {
                    403 => "Forbidden",
                    404 => "NotFound",
                    _ => "Failure",
                };
                return json_ok(
                    code,
                    &status_json(
                        code,
                        reason,
                        "wgpolicyk8s.io policyreports unavailable in fakekube",
                    ),
                );
            }
            let label_sel = req.query_param("labelSelector");
            let field_sel = req.query_param("fieldSelector");
            let (items, rv, has_other_version) = ctx
                .state
                .read()
                .map(|g| {
                    let list: Vec<Value> = g
                        .objects
                        .iter()
                        .filter(|((coll, obj_ns, _), obj)| {
                            coll == &route.collection_key
                                && route.namespace.as_deref().is_none_or(|ns| obj_ns == ns)
                                && matches_label_selector(obj, label_sel.as_deref())
                                && matches_field_selector(obj, field_sel.as_deref())
                        })
                        .map(|(_, obj)| obj.clone())
                        .collect();
                    let other_ver = list.is_empty()
                        && has_objects_in_other_api_version(&g.objects, &route.collection_key);
                    (list, g.next_rv.to_string(), other_ver)
                })
                .unwrap_or_else(|_| (Vec::new(), "1".to_owned(), false));

            if has_other_version {
                return json_ok(
                    404,
                    &status_json(
                        404,
                        "NotFound",
                        &format!(
                            "API version `{}` not served in fakekube (seeded under another version)",
                            route.collection_key
                        ),
                    ),
                );
            }

            json_ok(
                200,
                &json!({
                    "apiVersion": "v1",
                    "kind": "List",
                    "metadata": { "resourceVersion": rv },
                    "items": items
                }),
            )
        }
        ("GET", Some(name)) => {
            let found = ctx.state.read().ok().and_then(|g| {
                g.objects
                    .get(&(route.collection_key.clone(), ns_key.clone(), name.clone()))
                    .cloned()
            });
            match found {
                Some(obj) => json_ok(200, &obj),
                None => json_ok(
                    404,
                    &status_json(404, "NotFound", &format!("{name} not found")),
                ),
            }
        }
        ("POST", None) => {
            let mut obj: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(err) => {
                    return json_ok(400, &status_json(400, "BadRequest", &err.to_string()));
                }
            };
            let name = obj
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("unnamed")
                .to_owned();
            if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                if let Some(ns) = &route.namespace {
                    meta.insert("namespace".to_owned(), Value::String(ns.clone()));
                }
                if !meta.contains_key("uid") {
                    meta.insert(
                        "uid".to_owned(),
                        Value::String(format!("uid-{}-{ns_key}-{name}", route.collection_key)),
                    );
                }
            }
            if dry_run {
                return json_ok(201, &obj);
            }
            if let Ok(mut guard) = ctx.state.write() {
                let (rv_num, rv_str) = guard.bump_rv();
                if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                    meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
                }
                guard
                    .objects
                    .insert((route.collection_key.clone(), ns_key, name), obj.clone());
                let notif = WatchNotification {
                    rv: rv_num,
                    collection_key: route.collection_key,
                    namespace: route.namespace,
                    event_type: "ADDED".to_owned(),
                    object: obj.clone(),
                };
                guard.record_watch_event(notif.clone());
                drop(ctx.watch_tx.send(notif));
            }
            json_ok(201, &obj)
        }
        ("PATCH", Some(name)) => handle_patch_object(req, ctx, &route, &ns_key, name, dry_run),
        ("DELETE", Some(name)) => {
            if dry_run {
                return json_ok(200, &status_json(200, "Success", "dry-run delete"));
            }
            let removed = ctx.state.write().ok().and_then(|mut g| {
                let mut obj =
                    g.objects
                        .remove(&(route.collection_key.clone(), ns_key, name.clone()))?;
                let (rv_num, rv_str) = g.bump_rv();
                if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                    meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
                }
                let notif = WatchNotification {
                    rv: rv_num,
                    collection_key: route.collection_key.clone(),
                    namespace: route.namespace.clone(),
                    event_type: "DELETED".to_owned(),
                    object: obj,
                };
                g.record_watch_event(notif.clone());
                Some(notif)
            });
            match removed {
                Some(notif) => {
                    drop(ctx.watch_tx.send(notif));
                    json_ok(200, &status_json(200, "Success", "deleted"))
                }
                None => json_ok(
                    404,
                    &status_json(404, "NotFound", &format!("{name} not found")),
                ),
            }
        }
        _ => json_ok(
            405,
            &status_json(405, "MethodNotAllowed", "unsupported method"),
        ),
    }
}

fn handle_patch_object(
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
    route: &ResourceRoute,
    ns_key: &str,
    name: &str,
    dry_run: bool,
) -> (u16, &'static str, Vec<u8>) {
    let is_ssa = req
        .header("content-type")
        .is_some_and(|ct| ct.contains("apply-patch"));
    let is_json_patch = req
        .header("content-type")
        .is_some_and(|ct| ct.contains("json-patch+json"));

    let patch_val: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => match serde_saphyr::from_slice(&req.body) {
            Ok(v) => v,
            Err(err) => {
                return json_ok(400, &status_json(400, "BadRequest", &err.to_string()));
            }
        },
    };

    let existing = ctx.state.read().ok().and_then(|g| {
        g.objects
            .get(&(
                route.collection_key.clone(),
                ns_key.to_owned(),
                name.to_owned(),
            ))
            .cloned()
    });

    let mut merged = match existing {
        Some(mut base) => {
            if is_json_patch {
                if let Err(msg) = apply_rfc6902_json_patch(&mut base, &patch_val) {
                    return json_ok(422, &status_json(422, "Invalid", &msg));
                }
            } else {
                json_merge_patch(&mut base, &patch_val);
            }
            base
        }
        None if is_ssa => patch_val,
        None => {
            return json_ok(
                404,
                &status_json(404, "NotFound", &format!("{name} not found")),
            );
        }
    };

    if let Some(meta) = merged.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.entry("name".to_owned())
            .or_insert_with(|| Value::String(name.to_owned()));
        if !ns_key.is_empty() {
            meta.entry("namespace".to_owned())
                .or_insert_with(|| Value::String(ns_key.to_owned()));
        }
        if !meta.contains_key("uid") {
            meta.insert(
                "uid".to_owned(),
                Value::String(format!("uid-{}-{ns_key}-{name}", route.collection_key)),
            );
        }
    }

    if dry_run {
        return json_ok(200, &merged);
    }

    if let Ok(mut guard) = ctx.state.write() {
        if is_ssa {
            let kind = merged
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("Unknown");
            guard.recorded_apply_order.push(format!("{kind}/{name}"));
        }
        let (rv_num, rv_str) = guard.bump_rv();
        if let Some(meta) = merged.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
        }
        let existed = guard
            .objects
            .insert(
                (
                    route.collection_key.clone(),
                    ns_key.to_owned(),
                    name.to_owned(),
                ),
                merged.clone(),
            )
            .is_some();
        let notif = WatchNotification {
            rv: rv_num,
            collection_key: route.collection_key.clone(),
            namespace: route.namespace.clone(),
            event_type: if existed { "MODIFIED" } else { "ADDED" }.to_owned(),
            object: merged.clone(),
        };
        guard.record_watch_event(notif.clone());
        drop(ctx.watch_tx.send(notif));
    }
    json_ok(200, &merged)
}

fn handle_scale_subresource(
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
    route: &ResourceRoute,
    ns_key: &str,
    name: &str,
) -> (u16, &'static str, Vec<u8>) {
    let key = (
        route.collection_key.clone(),
        ns_key.to_owned(),
        name.to_owned(),
    );
    if req.method == "PATCH" {
        let patch: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let new_replicas = patch
            .pointer("/spec/replicas")
            .and_then(Value::as_i64)
            .unwrap_or(1);
        if let Ok(mut guard) = ctx.state.write() {
            if guard.objects.contains_key(&key) {
                let (rv_num, rv_str) = guard.bump_rv();
                if let Some(obj) = guard.objects.get_mut(&key) {
                    if let Some(spec) = obj.get_mut("spec").and_then(Value::as_object_mut) {
                        spec.insert("replicas".to_owned(), json!(new_replicas));
                    }
                    if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                        meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
                    }
                    let updated = obj.clone();
                    let notif = WatchNotification {
                        rv: rv_num,
                        collection_key: route.collection_key.clone(),
                        namespace: route.namespace.clone(),
                        event_type: "MODIFIED".to_owned(),
                        object: updated,
                    };
                    guard.record_watch_event(notif.clone());
                    drop(ctx.watch_tx.send(notif));
                }
            } else {
                return json_ok(
                    404,
                    &status_json(404, "NotFound", &format!("{name} not found")),
                );
            }
        }
        return json_ok(
            200,
            &json!({
                "apiVersion": "autoscaling/v1",
                "kind": "Scale",
                "metadata": { "name": name, "namespace": ns_key },
                "spec": { "replicas": new_replicas },
                "status": { "replicas": new_replicas }
            }),
        );
    }

    let current = ctx
        .state
        .read()
        .ok()
        .and_then(|g| g.objects.get(&key).cloned())
        .and_then(|o| o.pointer("/spec/replicas").and_then(Value::as_i64))
        .unwrap_or(1);
    json_ok(
        200,
        &json!({
            "apiVersion": "autoscaling/v1",
            "kind": "Scale",
            "metadata": { "name": name, "namespace": ns_key },
            "spec": { "replicas": current },
            "status": { "replicas": current }
        }),
    )
}

fn apply_rfc6902_json_patch(target: &mut Value, patch: &Value) -> Result<(), String> {
    let ops = patch
        .as_array()
        .ok_or_else(|| "RFC 6902 patch must be a JSON array".to_owned())?;
    for op_val in ops {
        let op = op_val
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing `op` in JSON patch".to_owned())?;
        let path = op_val
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing `path` in JSON patch".to_owned())?;
        let segments: Vec<String> = path
            .strip_prefix('/')
            .unwrap_or(path)
            .split('/')
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect();
        let Some((leaf, parents)) = segments.split_last() else {
            return Err("empty JSON patch path".to_owned());
        };
        let mut cursor = target as &mut Value;
        for seg in parents {
            cursor = cursor
                .as_object_mut()
                .and_then(|m| m.get_mut(seg))
                .ok_or_else(|| format!("missing parent segment `{seg}` in `{path}`"))?;
        }
        let parent_map = cursor
            .as_object_mut()
            .ok_or_else(|| format!("parent of `{path}` is not an object"))?;
        match op {
            "add" => {
                let val = op_val.get("value").cloned().unwrap_or(Value::Null);
                parent_map.insert(leaf.clone(), val);
            }
            "replace" => {
                if !parent_map.contains_key(leaf) {
                    return Err(format!("cannot replace missing path `{path}`"));
                }
                let val = op_val.get("value").cloned().unwrap_or(Value::Null);
                parent_map.insert(leaf.clone(), val);
            }
            "remove" => {
                if parent_map.remove(leaf).is_none() {
                    return Err(format!("cannot remove missing path `{path}`"));
                }
            }
            other => return Err(format!("unsupported JSON patch op `{other}`")),
        }
    }
    Ok(())
}

fn handle_eviction_subresource(
    ctx: &ServerContext,
    route: &ResourceRoute,
    ns_key: &str,
    name: &str,
    dry_run: bool,
) -> (u16, &'static str, Vec<u8>) {
    let blocked = ctx.state.read().is_ok_and(|g| {
        g.pdb_protected_pods
            .contains(&(ns_key.to_owned(), name.to_owned()))
    });
    if blocked {
        return json_ok(
            429,
            &status_json(
                429,
                "TooManyRequests",
                "Cannot evict pod as it would violate the pod's disruption budget.",
            ),
        );
    }

    if dry_run {
        return json_ok(201, &status_json(201, "Success", "dry-run evicted"));
    }

    if let Ok(mut guard) = ctx.state.write()
        && let Some(mut removed) = guard.objects.remove(&(
            route.collection_key.clone(),
            ns_key.to_owned(),
            name.to_owned(),
        ))
    {
        let (rv_num, rv_str) = guard.bump_rv();
        if let Some(meta) = removed.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
        }
        let notif = WatchNotification {
            rv: rv_num,
            collection_key: route.collection_key.clone(),
            namespace: route.namespace.clone(),
            event_type: "DELETED".to_owned(),
            object: removed,
        };
        guard.record_watch_event(notif.clone());
        drop(ctx.watch_tx.send(notif));
    }
    json_ok(201, &status_json(201, "Success", "evicted"))
}

fn handle_pod_resize_subresource(
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
    route: &ResourceRoute,
    ns_key: &str,
    name: &str,
    dry_run: bool,
) -> (u16, &'static str, Vec<u8>) {
    if let Some((code, custom_msg)) = ctx
        .state
        .read()
        .ok()
        .and_then(|g| g.pod_resize_status_override.clone())
    {
        let reason = match code {
            403 => "Forbidden",
            404 => "NotFound",
            405 => "MethodNotAllowed",
            422 => "Invalid",
            _ => "Failure",
        };
        let msg = custom_msg.unwrap_or_else(|| {
            "the server could not find the requested resource (InPlacePodVerticalScaling feature disabled)"
                .to_owned()
        });
        return json_ok(code, &status_json(code, reason, &msg));
    }

    let patch_val: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(err) => {
            return json_ok(400, &status_json(400, "BadRequest", &err.to_string()));
        }
    };

    let existing = ctx.state.read().ok().and_then(|g| {
        g.objects
            .get(&(
                route.collection_key.clone(),
                ns_key.to_owned(),
                name.to_owned(),
            ))
            .cloned()
    });
    let Some(mut pod) = existing else {
        return json_ok(
            404,
            &status_json(404, "NotFound", &format!("pods \"{name}\" not found")),
        );
    };

    let mut allocated_map = Map::new();
    for (spec_field, status_field) in [
        ("containers", "containerStatuses"),
        ("initContainers", "initContainerStatuses"),
    ] {
        let Some(patch_containers) = patch_val
            .pointer(&format!("/spec/{spec_field}"))
            .and_then(Value::as_array)
        else {
            continue;
        };

        let mut updated_allocs: Vec<(String, Value)> = Vec::new();
        {
            let Some(pod_containers) = pod
                .pointer_mut(&format!("/spec/{spec_field}"))
                .and_then(Value::as_array_mut)
            else {
                return json_ok(
                    422,
                    &status_json(
                        422,
                        "Invalid",
                        &format!("pod `{name}` has no spec.{spec_field}"),
                    ),
                );
            };

            for patch_c in patch_containers {
                let Some(cname) = patch_c.get("name").and_then(Value::as_str) else {
                    return json_ok(
                        422,
                        &status_json(422, "Invalid", "resize patch container entry missing name"),
                    );
                };
                let Some(target_c) = pod_containers
                    .iter_mut()
                    .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
                else {
                    return json_ok(
                        422,
                        &status_json(
                            422,
                            "Invalid",
                            &format!("container `{cname}` not found in pod `{name}`"),
                        ),
                    );
                };

                if let Some(patch_res) = patch_c.get("resources")
                    && let Some(obj) = target_c.as_object_mut()
                {
                    let res_entry = obj
                        .entry("resources".to_owned())
                        .or_insert_with(|| json!({}));
                    json_merge_patch(res_entry, patch_res);
                }

                // Record allocated resources from the container's updated requests (or limits fallback).
                let effective_alloc = target_c
                    .pointer("/resources/requests")
                    .or_else(|| target_c.pointer("/resources/limits"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                allocated_map.insert(cname.to_owned(), effective_alloc.clone());
                updated_allocs.push((cname.to_owned(), effective_alloc));
            }
        }

        // Mirror into status.containerStatuses[*].allocatedResources when present.
        if let Some(statuses) = pod
            .pointer_mut(&format!("/status/{status_field}"))
            .and_then(Value::as_array_mut)
        {
            for (cname, effective_alloc) in updated_allocs {
                if let Some(st) = statuses
                    .iter_mut()
                    .find(|s| s.get("name").and_then(Value::as_str) == Some(cname.as_str()))
                    && let Some(st_obj) = st.as_object_mut()
                {
                    st_obj.insert("allocatedResources".to_owned(), effective_alloc);
                }
            }
        }
    }

    let resize_state = if dry_run { "Proposed" } else { "InProgress" };
    if let Some(pod_obj) = pod.as_object_mut() {
        let status_val = pod_obj
            .entry("status".to_owned())
            .or_insert_with(|| json!({}));
        if let Some(status_obj) = status_val.as_object_mut() {
            status_obj.insert("resize".to_owned(), Value::String(resize_state.to_owned()));
            status_obj.insert(
                "allocatedResources".to_owned(),
                Value::Object(allocated_map),
            );

            let cond = if dry_run {
                json!({
                    "type": "PodResizePending",
                    "status": "True",
                    "reason": "Proposed",
                    "message": "Dry-run in-place pod resize accepted"
                })
            } else {
                json!({
                    "type": "PodResizeInProgress",
                    "status": "True",
                    "reason": "ResizeApplied",
                    "message": "In-place pod resize applied"
                })
            };
            let conds = status_obj
                .entry("conditions".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = conds.as_array_mut() {
                arr.retain(|c| {
                    !c.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.starts_with("PodResize"))
                });
                arr.push(cond);
            }
        }
    }

    if dry_run {
        return json_ok(200, &pod);
    }

    if let Ok(mut guard) = ctx.state.write() {
        let (rv_num, rv_str) = guard.bump_rv();
        if let Some(meta) = pod.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.insert("resourceVersion".to_owned(), Value::String(rv_str));
        }
        guard.objects.insert(
            (
                route.collection_key.clone(),
                ns_key.to_owned(),
                name.to_owned(),
            ),
            pod.clone(),
        );
        let notif = WatchNotification {
            rv: rv_num,
            collection_key: route.collection_key.clone(),
            namespace: route.namespace.clone(),
            event_type: "MODIFIED".to_owned(),
            object: pod.clone(),
        };
        guard.record_watch_event(notif.clone());
        drop(ctx.watch_tx.send(notif));
    }
    json_ok(200, &pod)
}

async fn handle_watch_stream(stream: &mut TcpStream, req: &ParsedHttpRequest, ctx: &ServerContext) {
    if let Some(code) = ctx
        .state
        .read()
        .ok()
        .and_then(|g| g.path_status_overrides.get(&req.path).copied())
    {
        let reason = match code {
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "NotFound",
            503 => "ServiceUnavailable",
            _ => "Error",
        };
        let _ = write_json_response(
            stream,
            code,
            &status_json(
                code,
                reason,
                &format!("simulated HTTP {code} for {}", req.path),
            ),
        )
        .await
        .ok();
        return;
    }
    let Some(route) = parse_resource_route(&req.path) else {
        let _ = write_json_response(stream, 404, &status_json(404, "NotFound", "unknown"))
            .await
            .ok();
        return;
    };

    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    if stream.write_all(header.as_bytes()).await.is_err() {
        return;
    }

    // Subscribe BEFORE reading watch_history so zero events can be missed between list and watch.
    let mut rx = ctx.watch_tx.subscribe();
    let label_sel = req.query_param("labelSelector");
    let field_sel = req.query_param("fieldSelector");
    let since_rv: u64 = req
        .query_param("resourceVersion")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let backlog: Vec<WatchNotification> = ctx
        .state
        .read()
        .map(|g| {
            g.watch_history
                .iter()
                .filter(|n| n.rv > since_rv)
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let mut last_sent_rv = since_rv;
    for notif in backlog {
        if !matches_watch_route(&notif, &route, label_sel.as_deref(), field_sel.as_deref()) {
            continue;
        }
        last_sent_rv = last_sent_rv.max(notif.rv);
        if write_watch_chunk(stream, &notif).await.is_err() {
            return;
        }
    }

    loop {
        let notif = tokio::select! {
            () = ctx.cancel.cancelled() => break,
            res = rx.recv() => match res {
                Ok(n) => n,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        };

        if notif.rv <= last_sent_rv {
            continue;
        }
        if !matches_watch_route(&notif, &route, label_sel.as_deref(), field_sel.as_deref()) {
            continue;
        }
        last_sent_rv = notif.rv;
        if write_watch_chunk(stream, &notif).await.is_err() {
            break;
        }
    }
    drop(stream.write_all(b"0\r\n\r\n").await);
}

fn matches_watch_route(
    notif: &WatchNotification,
    route: &ResourceRoute,
    label_sel: Option<&str>,
    field_sel: Option<&str>,
) -> bool {
    if notif.collection_key != route.collection_key {
        return false;
    }
    if let Some(req_ns) = &route.namespace
        && notif.namespace.as_deref() != Some(req_ns.as_str())
    {
        return false;
    }
    matches_label_selector(&notif.object, label_sel)
        && matches_field_selector(&notif.object, field_sel)
}

async fn write_watch_chunk(stream: &mut TcpStream, notif: &WatchNotification) -> Result<(), ()> {
    let line = format!(
        "{}\n",
        json!({
            "type": notif.event_type,
            "object": notif.object
        })
    );
    let chunk_hdr = format!("{:x}\r\n", line.len());
    stream
        .write_all(chunk_hdr.as_bytes())
        .await
        .map_err(|_| ())?;
    stream.write_all(line.as_bytes()).await.map_err(|_| ())?;
    stream.write_all(b"\r\n").await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())
}

async fn handle_websocket_upgrade(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    ctx: &ServerContext,
) {
    let ws_key = req.header("sec-websocket-key").unwrap_or_default();
    let mut accept_input = Vec::with_capacity(ws_key.len() + 36);
    accept_input.extend_from_slice(ws_key.as_bytes());
    accept_input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64_encode(&sha1_digest(&accept_input));

    let chosen_proto = req
        .header("sec-websocket-protocol")
        .and_then(|hdr| {
            hdr.split(',')
                .map(str::trim)
                .find(|p| *p == "v5.channel.k8s.io" || *p == "v4.channel.k8s.io")
        })
        .unwrap_or("v4.channel.k8s.io");

    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Sec-WebSocket-Protocol: {chosen_proto}\r\n\r\n"
    );
    if stream.write_all(resp.as_bytes()).await.is_err() {
        return;
    }

    if req.path.ends_with("/portforward") {
        let ports: Vec<u16> = req
            .query_params("ports")
            .iter()
            .filter_map(|p| p.parse::<u16>().ok())
            .collect();
        let port = ports.first().copied().unwrap_or(80);
        let le = port.to_le_bytes();
        // Send Kubernetes portforward 3-byte initialization frames for data ch 0 and err ch 1.
        let _ = write_ws_frame(stream, 0x2, &[0, le[0], le[1]]).await.ok();
        let _ = write_ws_frame(stream, 0x2, &[1, le[0], le[1]]).await.ok();

        while let Ok(Some((opcode, payload))) = read_ws_frame(stream).await {
            match opcode {
                0x8 => {
                    let _ = write_ws_frame(stream, 0x8, &[]).await.ok();
                    break;
                }
                0x9 => {
                    let _ = write_ws_frame(stream, 0xA, &payload).await.ok();
                }
                0x2 if payload.len() > 1 && payload[0] == 0 => {
                    // Echo TCP bytes back over channel 0.
                    let mut reply = Vec::with_capacity(payload.len());
                    reply.push(0);
                    reply.extend_from_slice(&payload[1..]);
                    if write_ws_frame(stream, 0x2, &reply).await.is_err() {
                        break;
                    }
                }
                _ => {}
            }
        }
        return;
    }

    // Handle non-interactive container file browser commands (`ls` / `cat`) deterministically.
    let commands = req.query_params("command");
    if let Some(first_cmd) = commands.first().map(String::as_str) {
        if first_cmd == "ls" {
            let listing = "\
total 12\n\
drwxr-xr-x 2 root root 4096 Jan 10 12:00 .\n\
drwxr-xr-x 5 root root 4096 Jan 10 12:00 ..\n\
drwxr-xr-x 2 root root 4096 Jan 10 12:01 conf.d\n\
-rw-r--r-- 1 root root   24 Jan 10 12:02 nginx.conf\n";
            let mut out = Vec::with_capacity(1 + listing.len());
            out.push(1);
            out.extend_from_slice(listing.as_bytes());
            let _ = write_ws_frame(stream, 0x2, &out).await.ok();
            let status = json!({ "metadata": {}, "status": "Success" }).to_string();
            let mut st_frame = Vec::with_capacity(1 + status.len());
            st_frame.push(3);
            st_frame.extend_from_slice(status.as_bytes());
            let _ = write_ws_frame(stream, 0x2, &st_frame).await.ok();
            let _ = write_ws_frame(stream, 0x8, &[]).await.ok();
            return;
        }
        if first_cmd == "cat" {
            let file_body = "server { listen 8080; }\n# mock container file payload\n";
            let mut out = Vec::with_capacity(1 + file_body.len());
            out.push(1);
            out.extend_from_slice(file_body.as_bytes());
            let _ = write_ws_frame(stream, 0x2, &out).await.ok();
            let status = json!({ "metadata": {}, "status": "Success" }).to_string();
            let mut st_frame = Vec::with_capacity(1 + status.len());
            st_frame.push(3);
            st_frame.extend_from_slice(status.as_bytes());
            let _ = write_ws_frame(stream, 0x2, &st_frame).await.ok();
            let _ = write_ws_frame(stream, 0x8, &[]).await.ok();
            return;
        }
    }

    // Exec / Attach WebSocket protocol (channel 0=stdin, 1=stdout, 2=stderr, 3=status, 4=resize)
    while let Ok(Some((opcode, payload))) = read_ws_frame(stream).await {
        match opcode {
            0x8 => {
                let status = json!({ "metadata": {}, "status": "Success" }).to_string();
                let mut frame = Vec::with_capacity(1 + status.len());
                frame.push(3);
                frame.extend_from_slice(status.as_bytes());
                let _ = write_ws_frame(stream, 0x2, &frame).await.ok();
                let _ = write_ws_frame(stream, 0x8, &[]).await.ok();
                break;
            }
            0x9 => {
                let _ = write_ws_frame(stream, 0xA, &payload).await.ok();
            }
            0x2 if !payload.is_empty() => {
                let ch = payload[0];
                let data = &payload[1..];
                match ch {
                    0 => {
                        let mut out = Vec::with_capacity(6 + data.len());
                        out.push(1);
                        out.extend_from_slice(b"echo:");
                        out.extend_from_slice(data);
                        if write_ws_frame(stream, 0x2, &out).await.is_err() {
                            break;
                        }
                    }
                    4 => {
                        if let Ok(val) = serde_json::from_slice::<Value>(data)
                            && let Ok(mut guard) = ctx.state.write()
                        {
                            guard.recorded_exec_resizes.push(val);
                        }
                    }
                    255 => {
                        // v5 CLOSE signal for stdin: respond with channel 3 Success and close.
                        let status = json!({ "metadata": {}, "status": "Success" }).to_string();
                        let mut frame = Vec::with_capacity(1 + status.len());
                        frame.push(3);
                        frame.extend_from_slice(status.as_bytes());
                        let _ = write_ws_frame(stream, 0x2, &frame).await.ok();
                        let _ = write_ws_frame(stream, 0x8, &[]).await.ok();
                        break;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

async fn read_ws_frame(stream: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>, ()> {
    let mut hdr = [0u8; 2];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(()),
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = u64::from(hdr[1] & 0x7F);
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.map_err(|_| ())?;
        len = u64::from(u16::from_be_bytes(ext));
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.map_err(|_| ())?;
        len = u64::from_be_bytes(ext);
    }
    let mask_key = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await.map_err(|_| ())?;
        Some(m)
    } else {
        None
    };

    let payload_len = usize::try_from(len).map_err(|_| ())?;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload).await.map_err(|_| ())?;
    }
    if let Some(mask) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

async fn write_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<(), ()> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        frame.push(len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), ()> {
    let reason = match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await.map_err(|_| ())?;
    stream.write_all(body).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())
}

async fn write_json_response(stream: &mut TcpStream, code: u16, body: &Value) -> Result<(), ()> {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    write_http_response(stream, code, "application/json", &bytes).await
}

fn json_ok(code: u16, body: &Value) -> (u16, &'static str, Vec<u8>) {
    (
        code,
        "application/json",
        serde_json::to_vec(body).unwrap_or_default(),
    )
}

fn status_json(code: u16, reason: &str, message: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Status",
        "metadata": {},
        "status": if code < 400 { "Success" } else { "Failure" },
        "message": message,
        "reason": reason,
        "code": code
    })
}

fn json_merge_patch(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(t_map), Value::Object(p_map)) => {
            for (k, v) in p_map {
                if v.is_null() {
                    t_map.remove(k);
                } else if let Some(existing) = t_map.get_mut(k) {
                    json_merge_patch(existing, v);
                } else {
                    let mut inserted = Value::Null;
                    json_merge_patch(&mut inserted, v);
                    t_map.insert(k.clone(), inserted);
                }
            }
        }
        (t, p) => {
            *t = strip_nulls_for_merge(p);
        }
    }
}

fn strip_nulls_for_merge(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut clean = Map::new();
            for (k, val) in map {
                if !val.is_null() {
                    clean.insert(k.clone(), strip_nulls_for_merge(val));
                }
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

fn has_objects_in_other_api_version(
    objects: &BTreeMap<(String, String, String), Value>,
    collection_key: &str,
) -> bool {
    let Some(rest) = collection_key.strip_prefix("/apis/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(group), Some(version), Some(plural), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let prefix = format!("/apis/{group}/");
    let suffix = format!("/{plural}");
    objects.keys().any(|(coll, _, _)| {
        coll != collection_key
            && coll.starts_with(&prefix)
            && coll.ends_with(&suffix)
            && coll
                .strip_prefix(&prefix)
                .and_then(|s| s.strip_suffix(&suffix))
                .is_some_and(|other_ver| !other_ver.contains('/') && other_ver != version)
    })
}

fn split_label_selector_predicates(sel: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in sel.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let part = sel[start..idx].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = sel[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn matches_label_selector(obj: &Value, selector: Option<&str>) -> bool {
    let Some(sel) = selector.filter(|s| !s.trim().is_empty()) else {
        return true;
    };
    let labels = obj.pointer("/metadata/labels").and_then(Value::as_object);
    for pred in split_label_selector_predicates(sel) {
        if let Some((k, rest)) = pred.split_once(" notin ") {
            let values: Vec<&str> = rest
                .trim()
                .trim_start_matches('(')
                .trim_end_matches(')')
                .split(',')
                .map(str::trim)
                .collect();
            if let Some(actual) = labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str)
                && values.contains(&actual)
            {
                return false;
            }
        } else if let Some((k, rest)) = pred.split_once(" in ") {
            let values: Vec<&str> = rest
                .trim()
                .trim_start_matches('(')
                .trim_end_matches(')')
                .split(',')
                .map(str::trim)
                .collect();
            let actual = labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str);
            if !actual.is_some_and(|v| values.contains(&v)) {
                return false;
            }
        } else if let Some((k, v)) = pred.split_once("!=") {
            if labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str) == Some(v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = pred.split_once('=')
            && labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str) != Some(v.trim())
        {
            return false;
        }
    }
    true
}

fn matches_field_selector(obj: &Value, selector: Option<&str>) -> bool {
    let Some(sel) = selector.filter(|s| !s.trim().is_empty()) else {
        return true;
    };
    for pred in sel.split(',') {
        let pred = pred.trim();
        if let Some((field, expected)) = pred.split_once('=') {
            let ptr = format!("/{}", field.trim().replace('.', "/"));
            if obj.pointer(&ptr).and_then(Value::as_str) != Some(expected.trim()) {
                return false;
            }
        }
    }
    true
}

fn seed_default_objects(state: &mut FakeKubeState) {
    let mut insert = |coll: &str, ns: &str, name: &str, obj: Value| {
        state
            .objects
            .insert((coll.to_owned(), ns.to_owned(), name.to_owned()), obj);
    };

    for ns in ["default", "kube-system", "monitoring"] {
        insert(
            "/api/v1/namespaces",
            "",
            ns,
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": ns,
                    "uid": format!("uid-ns-{ns}"),
                    "resourceVersion": "10",
                    "creationTimestamp": "2026-01-01T00:00:00Z"
                },
                "status": { "phase": "Active" }
            }),
        );
    }

    insert(
        "/api/v1/nodes",
        "",
        "worker-1",
        json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "worker-1",
                "uid": "uid-node-1",
                "resourceVersion": "11",
                "creationTimestamp": "2026-01-01T00:00:00Z"
            },
            "spec": { "unschedulable": false },
            "status": {
                "allocatable": { "cpu": "4", "memory": "8Gi" },
                "conditions": [{ "type": "Ready", "status": "True" }],
                "nodeInfo": { "kubeletVersion": "v1.34.2" }
            }
        }),
    );

    insert(
        "/apis/apps/v1/deployments",
        "default",
        "web",
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "web",
                "namespace": "default",
                "uid": "uid-deploy-web",
                "resourceVersion": "12",
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "managedFields": [{ "manager": "kubectl" }]
            },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": { "labels": { "app": "web" } },
                    "spec": { "containers": [{ "name": "nginx", "image": "nginx:1.27" }] }
                }
            },
            "status": { "replicas": 2, "readyReplicas": 2 }
        }),
    );

    insert(
        "/api/v1/pods",
        "default",
        "web-0",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "web-0",
                "namespace": "default",
                "uid": "uid-pod-web-0",
                "resourceVersion": "13",
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "labels": { "app": "web" },
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "web-rs",
                    "uid": "uid-rs-web",
                    "controller": true
                }],
                "managedFields": [{ "manager": "kube-controller-manager" }]
            },
            "spec": {
                "nodeName": "worker-1",
                "containers": [{
                    "name": "nginx",
                    "image": "nginx:1.27",
                    "resources": {
                        "requests": { "cpu": "100m", "memory": "128Mi" },
                        "limits": { "cpu": "500m", "memory": "256Mi" }
                    }
                }]
            },
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.10",
                "conditions": [{ "type": "Ready", "status": "True" }],
                "containerStatuses": [{
                    "name": "nginx",
                    "ready": true,
                    "restartCount": 0,
                    "state": { "running": { "startedAt": "2026-01-01T00:00:05Z" } }
                }]
            }
        }),
    );

    insert(
        "/api/v1/pods",
        "kube-system",
        "coredns-7c9d-abc",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "coredns-7c9d-abc",
                "namespace": "kube-system",
                "uid": "uid-pod-coredns",
                "resourceVersion": "14",
                "labels": { "k8s-app": "coredns" },
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "coredns-7c9d",
                    "uid": "uid-rs-coredns",
                    "controller": true
                }]
            },
            "spec": { "nodeName": "worker-1", "containers": [{ "name": "coredns", "image": "coredns:1.11" }] },
            "status": {
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }),
    );

    insert(
        "/api/v1/services",
        "default",
        "web-svc",
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "web-svc",
                "namespace": "default",
                "uid": "uid-svc-web",
                "resourceVersion": "15"
            },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.0.10",
                "selector": { "app": "web" },
                "ports": [{ "name": "http", "port": 80, "targetPort": 8080 }]
            }
        }),
    );

    insert(
        "/apis/discovery.k8s.io/v1/endpointslices",
        "default",
        "web-svc-abc",
        json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "web-svc-abc",
                "namespace": "default",
                "uid": "uid-eps-web",
                "resourceVersion": "16",
                "labels": { "kubernetes.io/service-name": "web-svc" }
            },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": 8080 }],
            "endpoints": [{
                "addresses": ["10.244.0.10"],
                "conditions": { "ready": true },
                "targetRef": { "kind": "Pod", "namespace": "default", "name": "web-0" }
            }]
        }),
    );

    insert(
        "/api/v1/services",
        "monitoring",
        "kube-prometheus-stack-prometheus",
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "kube-prometheus-stack-prometheus",
                "namespace": "monitoring",
                "uid": "uid-svc-prom",
                "resourceVersion": "17",
                "labels": { "app.kubernetes.io/name": "prometheus" }
            },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.1.90",
                "ports": [{ "name": "http-web", "port": 9090, "targetPort": 9090 }]
            }
        }),
    );

    insert(
        "/api/v1/secrets",
        "default",
        "app-secret",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "app-secret",
                "namespace": "default",
                "uid": "uid-secret-app",
                "resourceVersion": "18"
            },
            "type": "Opaque",
            "data": {
                "api_key": base64_encode(b"initial-secret-value")
            }
        }),
    );

    insert(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        "",
        "widgets.widgets.example.io",
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {
                "name": "widgets.widgets.example.io",
                "uid": "uid-crd-widget",
                "resourceVersion": "19"
            },
            "spec": {
                "group": "widgets.example.io",
                "names": { "kind": "Widget", "plural": "widgets" },
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1alpha1",
                    "served": true,
                    "storage": true,
                    "additionalPrinterColumns": [
                        { "name": "Phase", "type": "string", "jsonPath": ".status.phase" },
                        { "name": "Tier", "type": "string", "jsonPath": ".spec.tier" }
                    ]
                }]
            }
        }),
    );

    insert(
        "/apis/widgets.example.io/v1alpha1/widgets",
        "default",
        "alpha-widget",
        json!({
            "apiVersion": "widgets.example.io/v1alpha1",
            "kind": "Widget",
            "metadata": {
                "name": "alpha-widget",
                "namespace": "default",
                "uid": "uid-widget-alpha",
                "resourceVersion": "20",
                "finalizers": ["widgets.example.io/cleanup"]
            },
            "spec": { "tier": "gold" },
            "status": { "phase": "Ready" }
        }),
    );

    insert(
        "/apis/apps/v1/replicasets",
        "default",
        "web-rev1",
        json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": "web-rev1",
                "namespace": "default",
                "uid": "uid-rs-web-1",
                "resourceVersion": "21",
                "annotations": { "deployment.kubernetes.io/revision": "1" },
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "name": "web",
                    "uid": "uid-deploy-web"
                }]
            },
            "spec": {
                "replicas": 0,
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": { "labels": { "app": "web", "pod-template-hash": "rev1hash" } },
                    "spec": { "containers": [{ "name": "nginx", "image": "nginx:1.25" }] }
                }
            }
        }),
    );

    insert(
        "/apis/apps/v1/replicasets",
        "default",
        "web-rev2",
        json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": "web-rev2",
                "namespace": "default",
                "uid": "uid-rs-web-2",
                "resourceVersion": "22",
                "annotations": { "deployment.kubernetes.io/revision": "2" },
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "name": "web",
                    "uid": "uid-deploy-web"
                }]
            },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": { "labels": { "app": "web", "pod-template-hash": "rev2hash" } },
                    "spec": { "containers": [{ "name": "nginx", "image": "nginx:1.27" }] }
                }
            }
        }),
    );

    insert(
        "/apis/batch/v1/cronjobs",
        "default",
        "nightly-backup",
        json!({
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {
                "name": "nightly-backup",
                "namespace": "default",
                "uid": "uid-cj-backup",
                "resourceVersion": "23"
            },
            "spec": {
                "schedule": "0 2 * * *",
                "suspend": false,
                "jobTemplate": {
                    "metadata": { "labels": { "job-group": "backup" } },
                    "spec": {
                        "template": {
                            "spec": {
                                "restartPolicy": "OnFailure",
                                "containers": [{ "name": "backup", "image": "busybox:1.36" }]
                            }
                        }
                    }
                }
            }
        }),
    );

    insert(
        "/apis/storage.k8s.io/v1/storageclasses",
        "",
        "fast-ssd",
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "fast-ssd",
                "uid": "uid-sc-fast",
                "resourceVersion": "24",
                "annotations": { "storageclass.kubernetes.io/is-default-class": "true" }
            },
            "provisioner": "ebs.csi.aws.com",
            "allowVolumeExpansion": true
        }),
    );

    insert(
        "/apis/storage.k8s.io/v1/storageclasses",
        "",
        "legacy-hdd",
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "legacy-hdd",
                "uid": "uid-sc-legacy",
                "resourceVersion": "25"
            },
            "provisioner": "kubernetes.io/no-provisioner",
            "allowVolumeExpansion": false
        }),
    );

    insert(
        "/api/v1/persistentvolumeclaims",
        "default",
        "data-expandable",
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": "data-expandable",
                "namespace": "default",
                "uid": "uid-pvc-exp",
                "resourceVersion": "26"
            },
            "spec": {
                "storageClassName": "fast-ssd",
                "resources": { "requests": { "storage": "10Gi" } }
            },
            "status": { "phase": "Bound" }
        }),
    );

    insert(
        "/api/v1/persistentvolumeclaims",
        "default",
        "data-fixed",
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": "data-fixed",
                "namespace": "default",
                "uid": "uid-pvc-fixed",
                "resourceVersion": "27"
            },
            "spec": {
                "storageClassName": "legacy-hdd",
                "resources": { "requests": { "storage": "10Gi" } }
            },
            "status": { "phase": "Bound" }
        }),
    );

    insert(
        "/apis/networking.k8s.io/v1/ingressclasses",
        "",
        "nginx",
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IngressClass",
            "metadata": {
                "name": "nginx",
                "uid": "uid-ic-nginx",
                "resourceVersion": "28",
                "annotations": { "ingressclass.kubernetes.io/is-default-class": "true" }
            },
            "spec": { "controller": "k8s.io/ingress-nginx" }
        }),
    );

    insert(
        "/apis/networking.k8s.io/v1/ingressclasses",
        "",
        "traefik",
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IngressClass",
            "metadata": {
                "name": "traefik",
                "uid": "uid-ic-traefik",
                "resourceVersion": "29"
            },
            "spec": { "controller": "traefik.io/ingress-controller" }
        }),
    );

    insert(
        "/api/v1/serviceaccounts",
        "default",
        "deployer",
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "name": "deployer",
                "namespace": "default",
                "uid": "uid-sa-deployer",
                "resourceVersion": "30"
            }
        }),
    );

    insert(
        "/apis/storage.k8s.io/v1/volumeattributesclasses",
        "",
        "fast-iops",
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "VolumeAttributesClass",
            "metadata": {
                "name": "fast-iops",
                "uid": "uid-vac-fast-iops",
                "resourceVersion": "31"
            },
            "driverName": "ebs.csi.aws.com",
            "parameters": {
                "iops": "6000",
                "throughput": "250"
            }
        }),
    );

    insert(
        "/apis/networking.k8s.io/v1/servicecidrs",
        "",
        "kubernetes",
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "ServiceCIDR",
            "metadata": {
                "name": "kubernetes",
                "uid": "uid-scidr-k8s",
                "resourceVersion": "32"
            },
            "spec": {
                "cidrs": ["10.96.0.0/16"]
            },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }),
    );

    insert(
        "/apis/networking.k8s.io/v1/ipaddresses",
        "",
        "10.96.0.10",
        json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IPAddress",
            "metadata": {
                "name": "10.96.0.10",
                "uid": "uid-ipaddr-10-96-0-10",
                "resourceVersion": "33"
            },
            "spec": {
                "parentRef": {
                    "group": "",
                    "resource": "services",
                    "namespace": "default",
                    "name": "web-svc"
                }
            }
        }),
    );

    state.node_metrics = vec![json!({
        "apiVersion": "metrics.k8s.io/v1beta1",
        "kind": "NodeMetrics",
        "metadata": { "name": "worker-1", "creationTimestamp": "2026-01-01T00:00:00Z" },
        "timestamp": "2026-01-01T00:00:00Z",
        "window": "30s",
        "usage": { "cpu": "750m", "memory": "2Gi" }
    })];
    state.pod_metrics = vec![json!({
        "apiVersion": "metrics.k8s.io/v1beta1",
        "kind": "PodMetrics",
        "metadata": {
            "name": "web-0",
            "namespace": "default",
            "creationTimestamp": "2026-01-01T00:00:00Z"
        },
        "timestamp": "2026-01-01T00:00:00Z",
        "window": "30s",
        "containers": [{
            "name": "nginx",
            "usage": { "cpu": "125m", "memory": "64Mi" }
        }]
    })];
}

fn agg_res(resource: &str, kind: &str, scope: &str) -> Value {
    json!({
        "resource": resource,
        "responseKind": { "kind": kind },
        "scope": scope,
        "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
    })
}

fn aggregated_core_discovery() -> Value {
    json!({
        "apiVersion": "apidiscovery.k8s.io/v2",
        "kind": "APIGroupDiscoveryList",
        "metadata": {},
        "items": [{
            "metadata": { "name": "" },
            "versions": [{
                "version": "v1",
                "freshness": "Current",
                "resources": [
                    agg_res("pods", "Pod", "Namespaced"),
                    agg_res("services", "Service", "Namespaced"),
                    agg_res("configmaps", "ConfigMap", "Namespaced"),
                    agg_res("secrets", "Secret", "Namespaced"),
                    agg_res("persistentvolumeclaims", "PersistentVolumeClaim", "Namespaced"),
                    agg_res("serviceaccounts", "ServiceAccount", "Namespaced"),
                    agg_res("events", "Event", "Namespaced"),
                    agg_res("nodes", "Node", "Cluster"),
                    agg_res("namespaces", "Namespace", "Cluster")
                ]
            }]
        }]
    })
}

fn aggregated_apis_discovery() -> Value {
    json!({
        "apiVersion": "apidiscovery.k8s.io/v2",
        "kind": "APIGroupDiscoveryList",
        "metadata": {},
        "items": [
            {
                "metadata": { "name": "apps" },
                "versions": [{
                    "version": "v1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("deployments", "Deployment", "Namespaced"),
                        agg_res("statefulsets", "StatefulSet", "Namespaced"),
                        agg_res("daemonsets", "DaemonSet", "Namespaced"),
                        agg_res("replicasets", "ReplicaSet", "Namespaced")
                    ]
                }]
            },
            {
                "metadata": { "name": "batch" },
                "versions": [{
                    "version": "v1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("jobs", "Job", "Namespaced"),
                        agg_res("cronjobs", "CronJob", "Namespaced")
                    ]
                }]
            },
            {
                "metadata": { "name": "networking.k8s.io" },
                "versions": [{
                    "version": "v1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("ingresses", "Ingress", "Namespaced"),
                        agg_res("ingressclasses", "IngressClass", "Cluster"),
                        agg_res("networkpolicies", "NetworkPolicy", "Namespaced"),
                        agg_res("servicecidrs", "ServiceCIDR", "Cluster"),
                        agg_res("ipaddresses", "IPAddress", "Cluster")
                    ]
                }]
            },
            {
                "metadata": { "name": "discovery.k8s.io" },
                "versions": [{
                    "version": "v1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("endpointslices", "EndpointSlice", "Namespaced")
                    ]
                }]
            },
            {
                "metadata": { "name": "storage.k8s.io" },
                "versions": [{
                    "version": "v1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("storageclasses", "StorageClass", "Cluster"),
                        agg_res("volumeattributesclasses", "VolumeAttributesClass", "Cluster")
                    ]
                }]
            },
            {
                "metadata": { "name": "admissionregistration.k8s.io" },
                "versions": [
                    {
                        "version": "v1",
                        "freshness": "Current",
                        "resources": [
                            agg_res("mutatingwebhookconfigurations", "MutatingWebhookConfiguration", "Cluster"),
                            agg_res("validatingwebhookconfigurations", "ValidatingWebhookConfiguration", "Cluster"),
                            agg_res("validatingadmissionpolicies", "ValidatingAdmissionPolicy", "Cluster"),
                            agg_res("validatingadmissionpolicybindings", "ValidatingAdmissionPolicyBinding", "Cluster")
                        ]
                    },
                    {
                        "version": "v1beta1",
                        "freshness": "Current",
                        "resources": [
                            agg_res("mutatingadmissionpolicies", "MutatingAdmissionPolicy", "Cluster"),
                            agg_res("mutatingadmissionpolicybindings", "MutatingAdmissionPolicyBinding", "Cluster")
                        ]
                    }
                ]
            },
            {
                "metadata": { "name": "wgpolicyk8s.io" },
                "versions": [{
                    "version": "v1alpha2",
                    "freshness": "Current",
                    "resources": [
                        agg_res("policyreports", "PolicyReport", "Namespaced"),
                        agg_res("clusterpolicyreports", "ClusterPolicyReport", "Cluster")
                    ]
                }]
            },
            {
                "metadata": { "name": "rbac.authorization.k8s.io" },
                "versions": [{
                    "version": "v1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("roles", "Role", "Namespaced"),
                        agg_res("clusterroles", "ClusterRole", "Cluster")
                    ]
                }]
            },
            {
                "metadata": { "name": "autoscaling" },
                "versions": [{
                    "version": "v2",
                    "freshness": "Current",
                    "resources": [
                        agg_res("horizontalpodautoscalers", "HorizontalPodAutoscaler", "Namespaced")
                    ]
                }]
            },
            {
                "metadata": { "name": "apiextensions.k8s.io" },
                "versions": [{
                    "version": "v1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("customresourcedefinitions", "CustomResourceDefinition", "Cluster")
                    ]
                }]
            },
            {
                "metadata": { "name": "widgets.example.io" },
                "versions": [{
                    "version": "v1alpha1",
                    "freshness": "Current",
                    "resources": [
                        agg_res("widgets", "Widget", "Namespaced")
                    ]
                }]
            }
        ]
    })
}

fn legacy_res(name: &str, kind: &str, namespaced: bool) -> Value {
    json!({
        "name": name,
        "singularName": "",
        "namespaced": namespaced,
        "kind": kind,
        "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
    })
}

fn legacy_core_v1_resources() -> Value {
    json!({
        "kind": "APIResourceList",
        "groupVersion": "v1",
        "resources": [
            legacy_res("pods", "Pod", true),
            legacy_res("services", "Service", true),
            legacy_res("configmaps", "ConfigMap", true),
            legacy_res("secrets", "Secret", true),
            legacy_res("nodes", "Node", false),
            legacy_res("namespaces", "Namespace", false)
        ]
    })
}

fn legacy_api_groups() -> Value {
    json!({
        "kind": "APIGroupList",
        "apiVersion": "v1",
        "groups": [
            {
                "name": "apps",
                "versions": [{ "groupVersion": "apps/v1", "version": "v1" }],
                "preferredVersion": { "groupVersion": "apps/v1", "version": "v1" }
            },
            {
                "name": "apiextensions.k8s.io",
                "versions": [{ "groupVersion": "apiextensions.k8s.io/v1", "version": "v1" }],
                "preferredVersion": { "groupVersion": "apiextensions.k8s.io/v1", "version": "v1" }
            }
        ]
    })
}

fn legacy_group_version_resources(path: &str) -> Option<Value> {
    match path {
        "/apis/apps/v1" => Some(json!({
            "kind": "APIResourceList",
            "groupVersion": "apps/v1",
            "resources": [
                legacy_res("deployments", "Deployment", true),
                legacy_res("statefulsets", "StatefulSet", true)
            ]
        })),
        "/apis/apiextensions.k8s.io/v1" => Some(json!({
            "kind": "APIResourceList",
            "groupVersion": "apiextensions.k8s.io/v1",
            "resources": [
                legacy_res("customresourcedefinitions", "CustomResourceDefinition", false)
            ]
        })),
        _ => None,
    }
}

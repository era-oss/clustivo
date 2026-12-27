//! End-to-end integration tests for `clustivo-k8s` against the in-process `fakekube` server
//! when consumed externally via the `test-support` feature.

#![cfg(feature = "test-support")]

use std::collections::BTreeMap;
use std::time::Duration;

use clustivo_k8s::fakekube::{FakeKubeServer, FakeRbacMode};
use clustivo_k8s::{
    ClusterPool, DrainOptions, KubeconfigCatalog, NodeDebugPodSpec, PodExecOptions,
};
use clustivo_types::{
    ClusterConnectionState, ClusterId, ControlPlaneComponentStatus, ErrorKind, LogSeverity,
    LogStreamId, LogStreamSpec, LogTarget, MetricUnit, MetricsSourceKind, ObjectKey, PortForwardId,
    PortForwardSpec, PortForwardState, PortForwardTarget, PrometheusConfig, ResourceKindRef,
    ResourceUid, TerminalSize,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn kubeconfig_load_connect_discovery_and_legacy_fallback() {
    let server = FakeKubeServer::start().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kc_path = dir.path().join("kubeconfig.yaml");
    server.write_kubeconfig(&kc_path, "fake-dev").unwrap();
    let original_kc = std::fs::read_to_string(&kc_path).unwrap();

    let catalog = KubeconfigCatalog::from_paths([&kc_path]);
    let pool = ClusterPool::new();
    let contexts = pool.reload_from_catalog(&catalog).unwrap();
    assert_eq!(contexts.len(), 1);
    let cid = contexts[0].entry.cluster_id.clone();

    // Connect via kubeconfig -> runs Aggregated Discovery v2 + CRD printer column extraction.
    pool.connect(&cid).await.unwrap();
    assert_eq!(
        pool.connection_state(&cid),
        ClusterConnectionState::Connected
    );

    let session = pool.session(&cid).unwrap();
    assert!(session.discovery.used_aggregated());

    let kinds = pool.list_discovered_kinds(&cid).await.unwrap();
    assert!(kinds.iter().any(|k| k.kind == "Pod"));
    assert!(kinds.iter().any(|k| k.kind == "Deployment"));
    assert!(kinds.iter().any(|k| k.kind == "Ingress"));
    assert!(kinds.iter().any(|k| k.kind == "StorageClass"));
    assert!(kinds.iter().any(|k| k.kind == "ClusterRole"));
    assert!(
        kinds
            .iter()
            .any(|k| k.kind == "Widget" && k.group == "widgets.example.io")
    );

    let widget_kind = kinds.iter().find(|k| k.kind == "Widget").unwrap().clone();
    let cols = session.discovery.printer_columns(&widget_kind);
    assert_eq!(cols.len(), 2);
    assert_eq!(cols[0].name, "Phase");
    assert_eq!(cols[1].name, "Tier");

    let namespaces = pool.list_namespaces(&cid).await.unwrap();
    assert_eq!(namespaces, vec!["default", "kube-system", "monitoring"]);

    // Verify legacy discovery fallback when aggregated discovery is disabled.
    server.set_disable_aggregated_discovery(true);
    let legacy_kinds = session
        .discovery
        .refresh(session.base_client())
        .await
        .unwrap();
    assert!(!session.discovery.used_aggregated());
    assert!(legacy_kinds.iter().any(|k| k.kind == "Pod"));
    assert!(legacy_kinds.iter().any(|k| k.kind == "Deployment"));

    // Verify kubeconfig file was never mutated.
    assert_eq!(std::fs::read_to_string(&kc_path).unwrap(), original_kc);

    pool.disconnect(&cid).await.unwrap();
    assert_eq!(
        pool.connection_state(&cid),
        ClusterConnectionState::Disconnected
    );
}

#[tokio::test]
async fn reflector_watch_streams_initial_snapshot_crd_columns_live_deltas_and_halts_on_401() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("watch-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let kinds = pool.list_discovered_kinds(&cid).await.unwrap();
    let widget_kind = kinds.iter().find(|k| k.kind == "Widget").unwrap().clone();

    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    pool.watch_resource_kind(
        &cid,
        widget_kind.clone(),
        Some("default".to_owned()),
        tx,
        cancel.clone(),
    )
    .unwrap();

    // 1. Initial reset snapshot with CRD additionalPrinterColumns projected.
    let initial = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(initial.is_reset);
    assert_eq!(initial.upserts.len(), 1);
    let w = &initial.upserts[0];
    assert_eq!(w.key.name, "alpha-widget");
    assert_eq!(
        w.extra_columns.get("Phase").map(String::as_str),
        Some("Ready")
    );
    assert_eq!(
        w.extra_columns.get("Tier").map(String::as_str),
        Some("gold")
    );

    // 2. Live ADDED event streamed from fakekube.
    server.upsert_object(
        "/apis/widgets.example.io/v1alpha1/widgets",
        serde_json::json!({
            "apiVersion": "widgets.example.io/v1alpha1",
            "kind": "Widget",
            "metadata": { "name": "beta-widget", "namespace": "default" },
            "spec": { "tier": "platinum" },
            "status": { "phase": "Synced" }
        }),
    );

    let added = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!added.is_reset);
    assert_eq!(added.upserts.len(), 1);
    assert_eq!(added.upserts[0].key.name, "beta-widget");
    assert_eq!(
        added.upserts[0]
            .extra_columns
            .get("Tier")
            .map(String::as_str),
        Some("platinum")
    );

    // 3. Live DELETED event streamed from fakekube.
    server.delete_object(
        "/apis/widgets.example.io/v1alpha1/widgets",
        "default",
        "beta-widget",
    );
    let deleted = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(deleted.deletes.len(), 1);

    // Verify reflector Store caches the live state accurately.
    let session = pool.session(&cid).unwrap();
    let cached = session
        .watches
        .cached_records(&widget_kind, Some("default"));
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].key.name, "alpha-widget");

    cancel.cancel();

    // 4. Verify 401 Unauthorized surfaces SignInNeeded and halts watch retries cleanly.
    server.set_force_unauthorized(true);
    let (err_tx, mut err_rx) = mpsc::channel(8);
    let err_cancel = CancellationToken::new();
    pool.watch_resource_kind(
        &cid,
        ResourceKindRef::pod(),
        Some("default".to_owned()),
        err_tx,
        err_cancel,
    )
    .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(5), err_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::SignInNeeded);
    // Stream must halt (sender dropped) instead of retry-looping.
    let next = tokio::time::timeout(Duration::from_secs(2), err_rx.recv())
        .await
        .unwrap();
    assert!(next.is_none());
}

#[tokio::test]
async fn mutations_yaml_ssa_dry_run_scale_restart_cordon_drain_finalize_and_secret_patch() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("mut-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // 1. Fetch YAML with & without managedFields stripping.
    let deploy_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::deployment(),
        namespace: Some("default".to_owned()),
        name: "web".to_owned(),
        uid: ResourceUid::from("uid-deploy-web"),
    };
    let (clean_yaml, _) = pool.fetch_resource_yaml(&deploy_key, true).await.unwrap();
    assert!(!clean_yaml.contains("managedFields"));
    let (raw_yaml, _) = pool.fetch_resource_yaml(&deploy_key, false).await.unwrap();
    assert!(raw_yaml.contains("managedFields"));

    // 2. Server-Side Apply dry-run does NOT mutate store; real apply DOES.
    let cm_yaml = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: feature-flags
  namespace: default
data:
  dark_mode: "true"
"#;
    let dry = pool.apply_yaml(&cid, cm_yaml, true, false).await.unwrap();
    assert!(dry.dry_run);
    assert!(
        server
            .get_object("/api/v1/configmaps", "default", "feature-flags")
            .is_none()
    );

    let applied = pool.apply_yaml(&cid, cm_yaml, false, false).await.unwrap();
    assert!(!applied.dry_run);
    assert_eq!(
        applied.applied_objects,
        vec!["ConfigMap default/feature-flags"]
    );
    let stored_cm = server
        .get_object("/api/v1/configmaps", "default", "feature-flags")
        .unwrap();
    assert_eq!(stored_cm["data"]["dark_mode"], "true");

    // 3. Scale workload.
    let new_replicas = pool.scale_workload(&deploy_key, 5).await.unwrap();
    assert_eq!(new_replicas, 5);
    assert_eq!(
        server
            .get_object("/apis/apps/v1/deployments", "default", "web")
            .unwrap()["spec"]["replicas"],
        5
    );

    // 4. Rollout restart stamps kubectl.kubernetes.io/restartedAt.
    let ts = pool.rollout_restart(&deploy_key).await.unwrap();
    assert!(ts.ends_with('Z'));
    let restarted = server
        .get_object("/apis/apps/v1/deployments", "default", "web")
        .unwrap();
    assert_eq!(
        restarted["spec"]["template"]["metadata"]["annotations"]["kubectl.kubernetes.io/restartedAt"],
        ts
    );

    // 5. Cordon & uncordon node.
    pool.cordon_node(&cid, "worker-1").await.unwrap();
    assert_eq!(
        server.get_object("/api/v1/nodes", "", "worker-1").unwrap()["spec"]["unschedulable"],
        true
    );
    pool.uncordon_node(&cid, "worker-1").await.unwrap();
    assert_eq!(
        server.get_object("/api/v1/nodes", "", "worker-1").unwrap()["spec"]["unschedulable"],
        false
    );

    // 6. PDB-aware drain: skips DaemonSet pods, reports PDB-blocked pods, evicts regular pods.
    server.upsert_object(
        "/api/v1/pods",
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "ds-agent",
                "namespace": "kube-system",
                "ownerReferences": [{ "kind": "DaemonSet", "name": "agent", "uid": "u-ds" }]
            },
            "spec": { "nodeName": "worker-1", "containers": [{ "name": "a", "image": "busybox" }] }
        }),
    );
    server.upsert_object(
        "/api/v1/pods",
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "db-0",
                "namespace": "default",
                "ownerReferences": [{ "apiVersion": "apps/v1", "kind": "StatefulSet", "name": "db", "uid": "uid-sts-db", "controller": true }]
            },
            "spec": { "nodeName": "worker-1", "containers": [{ "name": "db", "image": "postgres" }] }
        }),
    );
    server.mark_pdb_protected("default", "db-0");

    let drain_report = pool
        .drain_node(&cid, "worker-1", &DrainOptions::default())
        .await
        .unwrap();
    assert!(drain_report.cordoned);
    assert!(
        drain_report
            .skipped_pods
            .contains(&"kube-system/ds-agent".to_owned())
    );
    assert!(
        drain_report
            .pdb_blocked_pods
            .contains(&"default/db-0".to_owned())
    );
    assert!(
        drain_report
            .evicted_pods
            .contains(&"default/web-0".to_owned())
    );

    // 7. Force finalize clears stuck metadata.finalizers.
    let kinds = pool.list_discovered_kinds(&cid).await.unwrap();
    let widget_kind = kinds.iter().find(|k| k.kind == "Widget").unwrap().clone();
    let widget_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: widget_kind,
        namespace: Some("default".to_owned()),
        name: "alpha-widget".to_owned(),
        uid: ResourceUid::from("uid-widget-alpha"),
    };
    pool.force_finalize(&widget_key).await.unwrap();
    let finalized = server
        .get_object(
            "/apis/widgets.example.io/v1alpha1/widgets",
            "default",
            "alpha-widget",
        )
        .unwrap();
    assert_eq!(finalized["metadata"]["finalizers"], serde_json::json!([]));

    // 8. Delete resource.
    pool.delete_resource(&widget_key, true).await.unwrap();
    assert!(
        server
            .get_object(
                "/apis/widgets.example.io/v1alpha1/widgets",
                "default",
                "alpha-widget"
            )
            .is_none()
    );

    // 9. In-place Secret decode & Base64 patch (add/update + delete key).
    let secret_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        },
        namespace: Some("default".to_owned()),
        name: "app-secret".to_owned(),
        uid: ResourceUid::from("uid-secret-app"),
    };
    let revealed = pool.reveal_secret(&secret_key).await.unwrap();
    assert_eq!(
        revealed.get("api_key").map(String::as_str),
        Some("initial-secret-value")
    );

    let mut updates = BTreeMap::new();
    updates.insert("db_pass".to_owned(), "rotated-secret-42".to_owned());
    let patched = pool
        .patch_secret_data(&secret_key, &updates, &["api_key".to_owned()])
        .await
        .unwrap();
    assert!(!patched.contains_key("api_key"));
    assert_eq!(
        patched.get("db_pass").map(String::as_str),
        Some("rotated-secret-42")
    );
}

#[tokio::test]
async fn streaming_logs_single_and_workload_multi_pod_with_timestamps_and_previous() {
    let server = FakeKubeServer::start().await.unwrap();
    server.set_pod_logs(
        "default",
        "web-0",
        "nginx",
        false,
        vec![
            r#"{"level":"info","msg":"listening on :8080"}"#.to_owned(),
            r#"{"level":"error","msg":"upstream reset"}"#.to_owned(),
        ],
    );
    server.set_pod_logs(
        "default",
        "web-0",
        "nginx",
        true,
        vec!["FATAL panic before restart".to_owned()],
    );

    let pool = ClusterPool::new();
    let cid = ClusterId::from("logs-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // Stream logs by Workload target (resolves Deployment `web` selector -> pod `web-0`).
    let (tx, mut rx) = mpsc::channel(32);
    let spec = LogStreamSpec {
        stream_id: LogStreamId::new("stream-1"),
        cluster_id: cid.clone(),
        namespace: "default".to_owned(),
        target: LogTarget::Workload {
            kind: "Deployment".to_owned(),
            name: "web".to_owned(),
        },
        follow: false,
        previous: false,
        timestamps: true,
        tail_lines: Some(50),
        since_seconds: None,
        max_concurrent_streams: 20,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };
    pool.stream_logs(spec, tx, CancellationToken::new())
        .await
        .unwrap();

    let mut lines = Vec::new();
    while let Some(chunk) = rx.recv().await {
        lines.extend(chunk.lines);
    }
    assert_eq!(lines.len(), 2);
    assert!(lines[0].is_json);
    assert!(lines[0].timestamp_rfc3339.is_some());
    assert_eq!(lines[0].severity, LogSeverity::Info);
    assert_eq!(lines[1].severity, LogSeverity::Error);

    // Stream previous container logs.
    let (prev_tx, mut prev_rx) = mpsc::channel(8);
    let prev_spec = LogStreamSpec {
        stream_id: LogStreamId::new("stream-prev"),
        cluster_id: cid,
        namespace: "default".to_owned(),
        target: LogTarget::Pod {
            name: "web-0".to_owned(),
            container: Some("nginx".to_owned()),
        },
        follow: false,
        previous: true,
        timestamps: false,
        tail_lines: Some(10),
        since_seconds: None,
        max_concurrent_streams: 20,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };
    pool.stream_logs(prev_spec, prev_tx, CancellationToken::new())
        .await
        .unwrap();
    let mut prev_lines = Vec::new();
    while let Some(chunk) = prev_rx.recv().await {
        prev_lines.extend(chunk.lines);
    }
    assert_eq!(prev_lines.len(), 1);
    assert_eq!(prev_lines[0].severity, LogSeverity::Fatal);
}

#[tokio::test]
async fn exec_websocket_resize_debug_pod_and_portforward_echo() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("ws-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // 1. Pod exec WebSocket bidirectional stdin/stdout + TTY resize.
    let opts = PodExecOptions::interactive_shell(
        "default",
        "web-0",
        Some("nginx".to_owned()),
        vec!["sh".to_owned()],
    );
    let mut exec_session = pool.exec_pod(&cid, &opts).await.unwrap();
    let mut stdin = exec_session.take_stdin().unwrap();
    let mut stdout = exec_session.take_stdout().unwrap();

    exec_session
        .resize(TerminalSize {
            cols: 132,
            rows: 40,
        })
        .await
        .unwrap();
    stdin.write_all(b"whoami\n").await.unwrap();
    stdin.flush().await.unwrap();

    let mut reply = vec![0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), stdout.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"echo:whoami\n");

    stdin.shutdown().await.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(5), exec_session.join())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.as_deref(), Some("Success"));
    assert!(
        server
            .recorded_exec_resizes()
            .iter()
            .any(|v| v["Width"] == 132 && v["Height"] == 40)
    );

    // 2. Node Debug Pod & Ephemeral Container helpers.
    let debug_spec = NodeDebugPodSpec::for_node("worker-1", "busybox:1.36");
    let (dbg_ns, dbg_name) = pool.create_node_debug_pod(&cid, &debug_spec).await.unwrap();
    assert!(
        server
            .get_object("/api/v1/pods", &dbg_ns, &dbg_name)
            .is_some()
    );
    pool.delete_node_debug_pod(&cid, &dbg_ns, &dbg_name)
        .await
        .unwrap();
    assert!(
        server
            .get_object("/api/v1/pods", &dbg_ns, &dbg_name)
            .is_none()
    );

    let eph = pool
        .attach_ephemeral_container(
            &cid,
            "default",
            "web-0",
            "dbg-0",
            "busybox:1.36",
            Some("nginx"),
            &["sh".to_owned()],
        )
        .await
        .unwrap();
    assert_eq!(eph, "dbg-0");
    let pod_after_eph = server
        .get_object("/api/v1/pods", "default", "web-0")
        .unwrap();
    assert_eq!(
        pod_after_eph["spec"]["ephemeralContainers"][0]["name"],
        "dbg-0"
    );

    // 3. Service Port-Forward via EndpointSlice -> local TCP echo + byte stats + stop.
    let (pf_tx, mut pf_rx) = mpsc::channel(32);
    let pf_cancel = CancellationToken::new();
    let pf_id = PortForwardId::new("pf-web");
    let pf_spec = PortForwardSpec {
        id: pf_id.clone(),
        cluster_id: cid.clone(),
        namespace: "default".to_owned(),
        target: PortForwardTarget::Service {
            name: "web-svc".to_owned(),
            service_port: 80,
        },
        local_host: "127.0.0.1".to_owned(),
        local_port: 0,
        friendly_alias: Some("web".to_owned()),
        auto_reconnect: true,
        allow_non_loopback: false,
    };
    pool.start_port_forward(pf_spec, pf_tx, pf_cancel.clone())
        .await
        .unwrap();

    let active_status = tokio::time::timeout(Duration::from_secs(5), pf_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active_status.state, PortForwardState::Active);
    assert_eq!(active_status.resolved_pod_name.as_deref(), Some("web-0"));
    let local_port = active_status.bound_local_port;
    assert!(local_port > 0);

    let mut tcp = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
    tcp.write_all(b"ping-clustivo").await.unwrap();
    let mut echoed = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"ping-clustivo");
    drop(tcp);

    // Wait for byte counters update & clean stop.
    let mut saw_bytes = false;
    for _ in 0..10 {
        if let Ok(Some(st)) = tokio::time::timeout(Duration::from_secs(2), pf_rx.recv()).await
            && st.bytes_out >= 13
            && st.bytes_in >= 13
        {
            saw_bytes = true;
            break;
        }
    }
    assert!(saw_bytes);
    pool.stop_port_forward(&pf_id).await.unwrap();
    pf_cancel.cancel();
}

#[tokio::test]
async fn rbac_ssar_shortcut_ssrr_lru_cache_control_plane_and_metrics_prom_proxy() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("obs-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // 1. RBAC cluster-admin 1-SSAR fast-path + cache hit on repeat.
    let admin_rbac = pool.evaluate_rbac(&cid, Some("default")).await.unwrap();
    assert!(admin_rbac.is_cluster_admin);
    assert!(admin_rbac.can_read_secrets);
    assert_eq!(server.ssar_call_count(), 1);
    assert_eq!(server.ssrr_call_count(), 0);

    // Second call served entirely from LRU cache (zero extra API requests).
    let _ = pool.evaluate_rbac(&cid, Some("default")).await.unwrap();
    assert_eq!(server.ssar_call_count(), 1);

    // Restricted RBAC exercises SSRR + targeted SSAR and populates denied_resources.
    let session = pool.session(&cid).unwrap();
    session.rbac.invalidate_all();
    server.set_rbac_mode(FakeRbacMode::Restricted {
        can_list_namespaces: false,
        can_read_secrets: false,
        can_exec_pods: true,
        can_port_forward: true,
        can_mutate_workloads: false,
    });
    let restricted = pool.evaluate_rbac(&cid, Some("default")).await.unwrap();
    assert!(!restricted.is_cluster_admin);
    assert!(!restricted.can_list_namespaces);
    assert!(!restricted.can_read_secrets);
    assert!(restricted.can_exec_pods);
    assert!(restricted.can_port_forward);
    assert!(!restricted.can_mutate_workloads);
    assert_eq!(server.ssrr_call_count(), 1);
    assert!(
        restricted
            .denied_resources
            .contains(&"secrets:get".to_owned())
    );

    // 2. Control Plane Health Strip probe (healthy + failing checks + honest NotVisible).
    let cp_ok = pool.probe_control_plane(&cid).await.unwrap();
    assert_eq!(cp_ok.version, "v1.34.2+fakekube");
    assert!(cp_ok.livez_ok);
    assert!(cp_ok.readyz_ok);
    assert!(cp_ok.failing_checks.is_empty());
    let coredns = cp_ok
        .components
        .iter()
        .find(|c| c.name == "coredns")
        .unwrap();
    assert_eq!(coredns.status, ControlPlaneComponentStatus::Healthy);
    let etcd = cp_ok.components.iter().find(|c| c.name == "etcd").unwrap();
    assert_eq!(etcd.status, ControlPlaneComponentStatus::NotVisible);

    server.set_health_failures(vec![], vec!["informer-sync".to_owned()]);
    let cp_degraded = pool.probe_control_plane(&cid).await.unwrap();
    assert!(cp_degraded.livez_ok);
    assert!(!cp_degraded.readyz_ok);
    assert_eq!(cp_degraded.failing_checks, vec!["readyz:informer-sync"]);

    // 3. Metrics Server (`NodeMetrics` + `PodMetrics`).
    let metrics = pool.poll_metrics(&cid, Some("default")).await.unwrap();
    assert!(
        metrics
            .iter()
            .any(|m| m.id == "node:worker-1:cpu" && m.source == MetricsSourceKind::MetricsServer)
    );
    assert!(
        metrics
            .iter()
            .any(|m| m.id == "pod:default/web-0:memory" && m.unit == MetricUnit::Bytes)
    );

    // 4. Prometheus service auto-discovery + PromQL instant & range via API service proxy + Mimir X-Scope-OrgID.
    session.set_prometheus_config(Some(PrometheusConfig {
        service_namespace: None,
        service_name: None,
        service_port: None,
        external_url: None,
        tenant_org_id: Some("tenant-prod-eu".to_owned()),
        allow_insecure_http: false,
        ..PrometheusConfig::default()
    }));
    let prom_svc = pool.discover_prometheus(&cid).await.unwrap().unwrap();
    assert_eq!(prom_svc.namespace, "monitoring");
    assert_eq!(prom_svc.service_name, "kube-prometheus-stack-prometheus");
    assert_eq!(prom_svc.port, 9090);
    assert_eq!(prom_svc.tenant_org_id.as_deref(), Some("tenant-prod-eu"));

    let instant = pool
        .query_prometheus_instant(
            &cid,
            &prom_svc,
            r#"sum(rate(container_cpu_usage_seconds_total{namespace="default"}[5m]))"#,
            MetricUnit::Millicores,
        )
        .await
        .unwrap();
    assert_eq!(instant.len(), 1);
    assert_eq!(instant[0].source, MetricsSourceKind::PrometheusProxy);
    assert_eq!(instant[0].label, "default/web-0");

    let range = pool
        .query_prometheus_range(
            &cid,
            &prom_svc,
            "container_memory_working_set_bytes",
            1_700_000_000,
            1_700_000_600,
            60,
            MetricUnit::Bytes,
        )
        .await
        .unwrap();
    assert_eq!(range.len(), 1);
    assert_eq!(range[0].points.len(), 3);

    // Verify Mimir X-Scope-OrgID header was forwarded through kube::Client API service proxy.
    let org_ids = server.recorded_prom_org_ids();
    assert_eq!(org_ids.len(), 2);
    assert!(
        org_ids
            .iter()
            .all(|h| h.as_deref() == Some("tenant-prod-eu"))
    );
}

#[tokio::test]
async fn ssh_bastion_tunnel_lifecycle_and_rate_limiter_integration() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use clustivo_k8s::{SshTunnelEndpointHook, SshTunnelHandle, SshTunnelSpec};
    use clustivo_types::{AppError, NetworkProfile, NetworkTransport};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let server = FakeKubeServer::start().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kc_path = dir.path().join("bastion-kc.yaml");
    server.write_kubeconfig(&kc_path, "bastion-ctx").unwrap();

    // Stand up a tiny local RFC 1928 SOCKS5 proxy forwarding connections to `fakekube` so we prove
    // `kube::Client` actually routes through the SSH tunnel's `socks5h://127.0.0.1:<port>` endpoint!
    let target_addr = server.url().trim_start_matches("http://").to_owned();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_cancel = CancellationToken::new();
    {
        let hits = Arc::clone(&proxy_hits);
        let tok = proxy_cancel.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = tok.cancelled() => break,
                    res = proxy_listener.accept() => res,
                };
                let Ok((mut client_stream, _)) = accepted else {
                    break;
                };
                let target = target_addr.clone();
                let hits_clone = Arc::clone(&hits);
                tokio::spawn(async move {
                    // 1. SOCKS5 method negotiation: [VER=5, NMETHODS, METHODS...]
                    let mut hdr = [0u8; 2];
                    if client_stream.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 {
                        return;
                    }
                    let mut methods = vec![0u8; usize::from(hdr[1])];
                    if client_stream.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    // Reply: NO AUTHENTICATION REQUIRED (0x00).
                    if client_stream.write_all(&[5, 0]).await.is_err() {
                        return;
                    }

                    // 2. SOCKS5 CONNECT request: [VER=5, CMD=1, RSV=0, ATYP, DST.ADDR, DST.PORT]
                    let mut req_hdr = [0u8; 4];
                    if client_stream.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 1 {
                        return;
                    }
                    match req_hdr[3] {
                        1 => {
                            let mut ipv4 = [0u8; 4];
                            if client_stream.read_exact(&mut ipv4).await.is_err() {
                                return;
                            }
                        }
                        3 => {
                            let mut len = [0u8; 1];
                            if client_stream.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut domain = vec![0u8; usize::from(len[0])];
                            if client_stream.read_exact(&mut domain).await.is_err() {
                                return;
                            }
                        }
                        4 => {
                            let mut ipv6 = [0u8; 16];
                            if client_stream.read_exact(&mut ipv6).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                    let mut port_buf = [0u8; 2];
                    if client_stream.read_exact(&mut port_buf).await.is_err() {
                        return;
                    }

                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let Ok(mut upstream) = TcpStream::connect(&target).await else {
                        return;
                    };
                    // Reply: succeeded, bound 127.0.0.1:0.
                    let reply = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                    if client_stream.write_all(&reply).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream)
                        .await
                        .ok();
                });
            }
        });
    }

    struct ManagedTestHook {
        proxy_port: u16,
        stopped_flag: Arc<AtomicBool>,
    }
    impl SshTunnelEndpointHook for ManagedTestHook {
        fn resolve_endpoint(&self, _spec: &SshTunnelSpec) -> Result<http::Uri, AppError> {
            format!("socks5h://127.0.0.1:{}", self.proxy_port)
                .parse()
                .map_err(|e| AppError::config(format!("{e}")))
        }

        fn open_tunnel(
            &self,
            spec: &SshTunnelSpec,
        ) -> Result<(http::Uri, Option<SshTunnelHandle>), AppError> {
            let uri = self.resolve_endpoint(spec)?;
            let flag = Arc::clone(&self.stopped_flag);
            let handle = SshTunnelHandle::from_virtual(spec.clone(), move || {
                flag.store(true, Ordering::SeqCst);
            });
            Ok((uri, Some(handle)))
        }
    }

    let tunnel_stopped = Arc::new(AtomicBool::new(false));
    let pool = ClusterPool::with_rate_limit(100.0, 2);
    pool.set_ssh_tunnel_hook(Some(Arc::new(ManagedTestHook {
        proxy_port,
        stopped_flag: Arc::clone(&tunnel_stopped),
    })));

    let catalog = KubeconfigCatalog::from_paths([&kc_path]);
    let contexts = pool.reload_from_catalog(&catalog).unwrap();
    let cid = contexts[0].entry.cluster_id.clone();

    let profile = NetworkProfile {
        id: "ssh-bastion".to_owned(),
        name: "Prod Bastion".to_owned(),
        transport: NetworkTransport::SshBastion {
            host_alias: "prod-jump".to_owned(),
            ssh_config_path: None,
            dynamic_socks_port: proxy_port,
        },
        no_proxy: Vec::new(),
        keychain_secret_ref: None,
    };

    let session = pool
        .connect_with_profile(&cid, Some(&profile), None)
        .await
        .unwrap();
    assert!(session.has_active_ssh_tunnel());
    assert_eq!(pool.active_ssh_tunnel_count(), 1);
    assert_eq!(session.ssh_tunnel_spec().unwrap().host_alias, "prod-jump");
    assert!(!tunnel_stopped.load(Ordering::SeqCst));
    assert!(proxy_hits.load(Ordering::SeqCst) > 0);

    // Exercise isolated per-session client-side rate limiter deterministically (burst=1, 3 concurrent calls throttle cleanly).
    pool.set_rate_limit(25.0, 1);
    let (r1, r2, r3) = tokio::join!(
        pool.list_namespaces(&cid),
        pool.list_namespaces(&cid),
        pool.list_namespaces(&cid),
    );
    assert!(r1.is_ok() && r2.is_ok() && r3.is_ok());
    assert!(session.rate_limiter.total_acquired() >= 4);
    assert!(session.rate_limiter.total_throttled() >= 1);

    // Disconnecting cleanly terminates the owned SSH bastion tunnel.
    pool.disconnect(&cid).await.unwrap();
    assert_eq!(pool.active_ssh_tunnel_count(), 0);
    assert!(tunnel_stopped.load(Ordering::SeqCst));
    proxy_cancel.cancel();
}

#[tokio::test]
async fn exec_plugin_device_code_sso_parser_captures_live_stderr_on_timeout() {
    use clustivo_k8s::{DetectedAuthProvider, ResolvedKubeContext, probe_exec_plugin};
    use clustivo_types::ClusterCatalogEntry;
    use std::path::PathBuf;

    let ctx = ResolvedKubeContext {
        entry: ClusterCatalogEntry::default(),
        kubeconfig_path: PathBuf::from("/tmp/kc"),
        context_name: "aks-prod".to_owned(),
        cluster_name: "aks-prod".to_owned(),
        user_name: Some("aks-user".to_owned()),
        detected_auth: DetectedAuthProvider::AzureAks {
            binary: "kubelogin".to_owned(),
        },
        exec_command: Some("sh".to_owned()),
        exec_args: vec![
            "-c".to_owned(),
            "echo 'To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ZXCV12345 to authenticate.' >&2; sleep 30".to_owned(),
        ],
        exec_env: BTreeMap::new(),
        tls_server_name: None,
    };

    let err = probe_exec_plugin(&ctx, Duration::from_millis(350))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::SignInNeeded);
    assert!(err.message.contains("https://microsoft.com/devicelogin"));
    assert!(err.message.contains("ZXCV12345"));
    let detail = err.detail.unwrap_or_default();
    assert!(detail.contains("Verification URL: https://microsoft.com/devicelogin"));
    assert!(detail.contains("User Code: ZXCV12345"));
    assert!(detail.contains("Provider: Azure / Entra ID"));
    assert!(detail.contains("Plugin stderr: \""));
}

#[tokio::test]
async fn rollout_watching_multi_pod_logs_auto_attaches_and_detaches_pods() {
    let server = FakeKubeServer::start().await.unwrap();
    server.set_pod_logs(
        "default",
        "web-0",
        "nginx",
        false,
        vec!["INFO initial pod web-0 ready".to_owned()],
    );
    server.set_pod_logs(
        "default",
        "web-rollout-1",
        "nginx",
        false,
        vec!["INFO rollout pod web-rollout-1 started".to_owned()],
    );

    let pool = ClusterPool::new();
    let cid = ClusterId::from("rollout-logs-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let spec = LogStreamSpec {
        stream_id: LogStreamId::new("rollout-watch"),
        cluster_id: cid.clone(),
        namespace: "default".to_owned(),
        target: LogTarget::Workload {
            kind: "Deployment".to_owned(),
            name: "web".to_owned(),
        },
        follow: true,
        previous: false,
        timestamps: false,
        tail_lines: Some(50),
        since_seconds: None,
        max_concurrent_streams: 20,
        include_init_containers: false,
        watch_rollout: true,
        additional_namespaces: Vec::new(),
        additional_cluster_ids: Vec::new(),
    };

    let stream_task = tokio::spawn({
        let cancel = cancel.clone();
        async move { pool.stream_logs(spec, tx, cancel).await }
    });

    // Wait for initial pod `web-0` log line.
    let mut saw_initial_pod = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
            && chunk.lines.iter().any(|l| l.pod_name.as_ref() == "web-0")
        {
            saw_initial_pod = true;
            break;
        }
    }
    assert!(saw_initial_pod, "expected initial web-0 log line");

    // Simulate a rolling update spawning a new Pod matching `app=web`.
    server.upsert_object(
        "/api/v1/pods",
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "web-rollout-1",
                "namespace": "default",
                "labels": { "app": "web" }
            },
            "spec": {
                "containers": [{ "name": "nginx", "image": "nginx:1.28" }]
            },
            "status": { "phase": "Running" }
        }),
    );

    let mut saw_new_pod_attach = false;
    let mut saw_new_pod_line = false;
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline2 && !(saw_new_pod_attach && saw_new_pod_line) {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
            if chunk
                .notices
                .iter()
                .any(|n| n.contains("Attached pod `web-rollout-1/nginx`"))
            {
                saw_new_pod_attach = true;
            }
            if chunk.lines.iter().any(|l| {
                l.pod_name.as_ref() == "web-rollout-1" && l.plain_text.contains("rollout pod")
            }) {
                saw_new_pod_line = true;
            }
        }
    }
    assert!(
        saw_new_pod_attach,
        "expected attach notice for web-rollout-1"
    );
    assert!(saw_new_pod_line, "expected log line from web-rollout-1");

    // Delete the rolled-out pod and verify detach notice fires.
    server.delete_object("/api/v1/pods", "default", "web-rollout-1");
    let mut saw_detach = false;
    let deadline3 = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline3 {
        if let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
            && chunk
                .notices
                .iter()
                .any(|n| n.contains("web-rollout-1") && n.contains("detached"))
        {
            saw_detach = true;
            break;
        }
    }
    assert!(saw_detach, "expected detach notice when pod deleted");

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), stream_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn m2_m3_mutations_rollout_cronjob_evict_pvc_ingressclass_taints_multidoc_sa_and_files() {
    use clustivo_types::{NodeTaintLabelPatch, NodeTaintSpec};

    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("m2-m3-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // 1. Rollout pause, resume, and rollback (previous & explicit revision).
    let deploy_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::deployment(),
        namespace: Some("default".to_owned()),
        name: "web".to_owned(),
        uid: ResourceUid::from("uid-deploy-web"),
    };
    pool.rollout_pause(&deploy_key).await.unwrap();
    assert_eq!(
        server
            .get_object("/apis/apps/v1/deployments", "default", "web")
            .unwrap()["spec"]["paused"],
        true
    );
    pool.rollout_resume(&deploy_key).await.unwrap();
    assert_eq!(
        server
            .get_object("/apis/apps/v1/deployments", "default", "web")
            .unwrap()["spec"]["paused"],
        false
    );
    let rolled_prev = pool.rollout_rollback(&deploy_key, None).await.unwrap();
    assert_eq!(rolled_prev, 1);
    let deploy_after = server
        .get_object("/apis/apps/v1/deployments", "default", "web")
        .unwrap();
    assert_eq!(
        deploy_after["spec"]["template"]["spec"]["containers"][0]["image"],
        "nginx:1.25"
    );
    assert!(
        deploy_after["spec"]["template"]["metadata"]["labels"]
            .get("pod-template-hash")
            .is_none()
    );
    let rolled_explicit = pool.rollout_rollback(&deploy_key, Some(2)).await.unwrap();
    assert_eq!(rolled_explicit, 2);
    assert_eq!(
        server
            .get_object("/apis/apps/v1/deployments", "default", "web")
            .unwrap()["spec"]["template"]["spec"]["containers"][0]["image"],
        "nginx:1.27"
    );

    // 2. CronJob manual trigger & suspend.
    let cj_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: "batch".to_owned(),
            version: "v1".to_owned(),
            kind: "CronJob".to_owned(),
            plural: "cronjobs".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        },
        namespace: Some("default".to_owned()),
        name: "nightly-backup".to_owned(),
        uid: ResourceUid::from("uid-cj-backup"),
    };
    let job_name = pool.trigger_cronjob(&cj_key).await.unwrap();
    let created_job = server
        .get_object("/apis/batch/v1/jobs", "default", &job_name)
        .unwrap();
    assert_eq!(
        created_job["metadata"]["annotations"]["cronjob.kubernetes.io/instantiate"],
        "manual"
    );
    assert_eq!(
        created_job["metadata"]["ownerReferences"][0]["name"],
        "nightly-backup"
    );
    assert!(pool.suspend_job_or_cronjob(&cj_key, true).await.unwrap());
    assert_eq!(
        server
            .get_object("/apis/batch/v1/cronjobs", "default", "nightly-backup")
            .unwrap()["spec"]["suspend"],
        true
    );

    // 3. Single-pod Eviction respecting PDB 429 vs allowed eviction.
    server.mark_pdb_protected("default", "web-0");
    let pod_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef::pod(),
        namespace: Some("default".to_owned()),
        name: "web-0".to_owned(),
        uid: ResourceUid::from("uid-pod-web-0"),
    };
    let pdb_err = pool.evict_pod(&pod_key, Some(30)).await.unwrap_err();
    assert_eq!(pdb_err.kind, ErrorKind::Conflict);
    assert!(pdb_err.message.contains("PodDisruptionBudget"));

    // 4. PVC resize: allowed on expandable StorageClass, blocked on non-expandable & shrink.
    let pvc_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "PersistentVolumeClaim".to_owned(),
        plural: "persistentvolumeclaims".to_owned(),
        namespaced: true,
        ..ResourceKindRef::default()
    };
    let exp_pvc_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: pvc_kind.clone(),
        namespace: Some("default".to_owned()),
        name: "data-expandable".to_owned(),
        uid: ResourceUid::from("uid-pvc-exp"),
    };
    let resized = pool.resize_pvc(&exp_pvc_key, "25Gi").await.unwrap();
    assert_eq!(resized, "25Gi");
    assert_eq!(
        server
            .get_object(
                "/api/v1/persistentvolumeclaims",
                "default",
                "data-expandable"
            )
            .unwrap()["spec"]["resources"]["requests"]["storage"],
        "25Gi"
    );
    let shrink_err = pool.resize_pvc(&exp_pvc_key, "5Gi").await.unwrap_err();
    assert_eq!(shrink_err.kind, ErrorKind::Validation);

    let fixed_pvc_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: pvc_kind,
        namespace: Some("default".to_owned()),
        name: "data-fixed".to_owned(),
        uid: ResourceUid::from("uid-pvc-fixed"),
    };
    let blocked_err = pool.resize_pvc(&fixed_pvc_key, "20Gi").await.unwrap_err();
    assert_eq!(blocked_err.kind, ErrorKind::Validation);
    assert!(blocked_err.message.contains("allowVolumeExpansion"));
    assert_eq!(
        server
            .get_object("/api/v1/persistentvolumeclaims", "default", "data-fixed")
            .unwrap()["spec"]["resources"]["requests"]["storage"],
        "10Gi"
    );

    // 5. Set default IngressClass clears previous default & marks target default.
    let ic_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: "networking.k8s.io".to_owned(),
            version: "v1".to_owned(),
            kind: "IngressClass".to_owned(),
            plural: "ingressclasses".to_owned(),
            namespaced: false,
            ..ResourceKindRef::default()
        },
        namespace: None,
        name: "traefik".to_owned(),
        uid: ResourceUid::from("uid-ic-traefik"),
    };
    pool.set_default_ingress_class(&ic_key).await.unwrap();
    assert_eq!(
        server
            .get_object("/apis/networking.k8s.io/v1/ingressclasses", "", "nginx")
            .unwrap()["metadata"]["annotations"]["ingressclass.kubernetes.io/is-default-class"],
        "false"
    );
    assert_eq!(
        server
            .get_object("/apis/networking.k8s.io/v1/ingressclasses", "", "traefik")
            .unwrap()["metadata"]["annotations"]["ingressclass.kubernetes.io/is-default-class"],
        "true"
    );

    // 6. Patch Node taints & labels.
    let mut add_labels = BTreeMap::new();
    add_labels.insert("pool".to_owned(), "gpu".to_owned());
    pool.patch_node_taints_labels(
        &cid,
        "worker-1",
        &NodeTaintLabelPatch {
            add_labels,
            remove_labels: Vec::new(),
            add_taints: vec![NodeTaintSpec {
                key: "dedicated".to_owned(),
                value: Some("ml".to_owned()),
                effect: "NoSchedule".to_owned(),
            }],
            remove_taint_keys: Vec::new(),
        },
    )
    .await
    .unwrap();
    let node_after = server.get_object("/api/v1/nodes", "", "worker-1").unwrap();
    assert_eq!(node_after["metadata"]["labels"]["pool"], "gpu");
    assert_eq!(node_after["spec"]["taints"][0]["key"], "dedicated");

    // 7. Multi-document dependency-ordered Server-Side Apply.
    server.clear_recorded_apply_order();
    let unordered_yaml = r#"
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: api-hpa
  namespace: payments
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: payments
---
apiVersion: v1
kind: Service
metadata:
  name: api-svc
  namespace: payments
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: api-cfg
  namespace: payments
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: api-sa
  namespace: payments
---
apiVersion: v1
kind: Namespace
metadata:
  name: payments
"#;
    let outcome = pool
        .apply_yaml(&cid, unordered_yaml, false, false)
        .await
        .unwrap();
    assert_eq!(outcome.applied_objects.len(), 6);
    assert_eq!(
        server.recorded_apply_order(),
        vec![
            "Namespace/payments",
            "ServiceAccount/api-sa",
            "ConfigMap/api-cfg",
            "Service/api-svc",
            "Deployment/api",
            "HorizontalPodAutoscaler/api-hpa",
        ]
    );

    // 8. Export ServiceAccount kubeconfig via authentication.k8s.io/v1 TokenRequest.
    let sa_kc = pool
        .export_service_account_kubeconfig(&cid, "default", "deployer", 7200)
        .await
        .unwrap();
    assert!(sa_kc.contains("fakekube-sa-token-default-deployer-7200"));
    assert!(sa_kc.contains(&server.url()));
    assert!(sa_kc.contains("deployer"));

    // 9. Opt-in container file listing & bounded reading via exec_pod.
    let files = pool
        .list_container_files(&pod_key, "nginx", "/etc/nginx")
        .await
        .unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|f| f.name == "conf.d" && f.is_dir));
    assert!(files.iter().any(|f| f.name == "nginx.conf" && !f.is_dir));

    let content = pool
        .read_container_file(&pod_key, "nginx", "/etc/nginx/nginx.conf", 16)
        .await
        .unwrap();
    assert!(content.truncated);
    assert_eq!(content.total_bytes, 16);
    assert_eq!(content.utf8_preview.as_deref(), Some("server { listen "));

    // Path traversal must be rejected before invoking exec.
    let bad_path = pool
        .read_container_file(&pod_key, "nginx", "/etc/../etc/shadow", 64)
        .await
        .unwrap_err();
    assert_eq!(bad_path.kind, ErrorKind::Validation);
}

#[tokio::test]
async fn observability_kubelet_external_prom_alerts_openapi_v3_v2_sweep_all_and_benchmark() {
    use clustivo_types::{
        ExternalPrometheusConfig, HttpBenchmarkSpec, PromQlQueryKind, PromQlQuerySpec,
        PrometheusAlertState, PrometheusAuthKind, SweepAllFilter,
    };

    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("obs-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // 1. Kubelet nodes/<name>/proxy/stats/summary fetcher.
    let stats = pool
        .fetch_kubelet_node_stats(&cid, "worker-1")
        .await
        .unwrap();
    assert_eq!(stats.fs_used_bytes, 12_000_000_000);
    assert_eq!(stats.image_fs_used_bytes, Some(4_500_000_000));
    assert_eq!(stats.volumes.len(), 1);
    assert_eq!(stats.volumes[0].pvc_name, "data-expandable");
    assert_eq!(stats.volumes[0].inodes_used, Some(150));

    // 2. In-cluster Prometheus proxy alerts + CFS/OOM metrics helper.
    let proxy_alerts = pool.list_prometheus_alerts(&cid).await.unwrap();
    assert_eq!(proxy_alerts.len(), 2);
    assert_eq!(proxy_alerts[0].name, "KubePodCrashLooping");
    assert_eq!(proxy_alerts[0].state, PrometheusAlertState::Firing);

    let session = pool.session(&cid).unwrap();
    let prom_svc = pool.discover_prometheus(&cid).await.unwrap().unwrap();
    let cfs_oom = session
        .metrics
        .query_cfs_throttling_and_oom(
            session.base_client(),
            &prom_svc,
            Some("default"),
            Some("web-0"),
        )
        .await
        .unwrap();
    assert_eq!(cfs_oom.cfs_throttling.len(), 1);
    assert_eq!(cfs_oom.oom_kills.len(), 1);

    // 3. External Prometheus / Mimir HTTP client (Bearer auth, X-Scope-OrgID, cluster label injection).
    pool.configure_external_prometheus(
        &cid,
        ExternalPrometheusConfig {
            external_url: server.url(),
            path_prefix: None,
            tenant_org_id: Some("mimir-tenant-42".to_owned()),
            cluster_label: Some("prod-us-east".to_owned()),
            auth_kind: PrometheusAuthKind::BearerToken,
            username: None,
            keychain_secret_ref: None,
            ca_cert_path: None,
            insecure_skip_tls_verify: false,
            allow_insecure_http: false,
        },
        Some("super-secret-bearer"),
        None,
        None,
        None,
    )
    .unwrap();

    let prom_res = pool
        .run_promql_query(
            &PromQlQuerySpec {
                cluster_id: cid.clone(),
                query: r#"sum(rate(container_cpu_usage_seconds_total{namespace="default"}[5m]))"#
                    .to_owned(),
                kind: PromQlQueryKind::Instant,
                start_epoch_ms: None,
                end_epoch_ms: None,
                step_secs: None,
            },
            MetricUnit::Millicores,
        )
        .await
        .unwrap();
    assert!(!prom_res.empty_samples);
    assert_eq!(
        prom_res.series[0].source,
        MetricsSourceKind::PrometheusExternal
    );
    assert!(prom_res.query.contains(r#"cluster="prod-us-east""#));
    assert!(
        server
            .recorded_prom_auth_headers()
            .iter()
            .any(|h| h.as_deref() == Some("Bearer super-secret-bearer"))
    );
    assert!(
        server
            .recorded_prom_org_ids()
            .iter()
            .any(|h| h.as_deref() == Some("mimir-tenant-42"))
    );
    assert!(
        server
            .recorded_prom_queries()
            .iter()
            .any(|q| q.contains(r#"cluster="prod-us-east""#))
    );

    let ext_alerts = pool.list_prometheus_alerts(&cid).await.unwrap();
    assert_eq!(ext_alerts.len(), 2);

    // 4. OpenAPI v3 fetcher + LRU cache + OpenAPI v2 fallback.
    let pod_schema = pool.fetch_openapi_schema(&cid, "v1", "Pod").await.unwrap();
    assert_eq!(pod_schema.source_spec, "openapi/v3");
    assert_eq!(pod_schema.fields.len(), 1);
    let spec_field = &pod_schema.fields[0];
    assert_eq!(spec_field.name, "spec");
    assert!(spec_field.required);
    let rp = spec_field
        .children
        .iter()
        .find(|f| f.name == "restartPolicy")
        .unwrap();
    assert_eq!(rp.enum_values, vec!["Always", "OnFailure", "Never"]);
    assert_eq!(session.openapi.cached_count(), 1);

    // Disable /openapi/v3 and clear cache -> falls back seamlessly to /openapi/v2.
    server.set_disable_openapi_v3(true);
    session.openapi.clear();
    let deploy_schema = pool
        .fetch_openapi_schema(&cid, "apps/v1", "Deployment")
        .await
        .unwrap();
    assert_eq!(deploy_schema.source_spec, "openapi/v2");
    assert!(deploy_schema.description.contains("Swagger v2 fallback"));

    // 5. Exhaustive `:all` sweep with exclude filter.
    let sweep = pool
        .sweep_all_resources(&SweepAllFilter {
            cluster_ids: vec![cid.clone()],
            namespace: Some("default".to_owned()),
            exclude_kinds: vec!["Secret".to_owned(), "ReplicaSet".to_owned()],
            label_selector: None,
            since_seconds: None,
        })
        .await
        .unwrap();
    assert!(sweep.scanned_kinds >= 5);
    assert!(sweep.records.iter().any(|r| r.key.kind.kind == "Pod"));
    assert!(
        sweep
            .records
            .iter()
            .any(|r| r.key.kind.kind == "Deployment")
    );
    assert!(sweep.records.iter().any(|r| r.key.kind.kind == "Widget"));
    assert!(!sweep.records.iter().any(|r| r.key.kind.kind == "Secret"));
    assert!(
        !sweep
            .records
            .iter()
            .any(|r| r.key.kind.kind == "ReplicaSet")
    );

    // 6. Built-in `hey`-style HTTP benchmark against loopback endpoint.
    let bench_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bench_port = bench_listener.local_addr().unwrap().port();
    let bench_srv_cancel = CancellationToken::new();
    let srv_tok = bench_srv_cancel.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = srv_tok.cancelled() => break,
                res = bench_listener.accept() => res,
            };
            let Ok((mut s, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                drop(s.read(&mut buf).await);
                drop(
                    s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong",
                    )
                    .await,
                );
                drop(s.flush().await);
            });
        }
    });

    let bench_spec = HttpBenchmarkSpec {
        port_forward_id: PortForwardId::new("pf-bench-e2e"),
        path: "/ping".to_owned(),
        method: "GET".to_owned(),
        total_requests: 30,
        concurrency: 6,
        timeout_ms: 2_000,
        headers: BTreeMap::new(),
        ..HttpBenchmarkSpec::default()
    };
    let bench_res = clustivo_k8s::run_http_benchmark_for_endpoint(
        "127.0.0.1",
        bench_port,
        &bench_spec,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    bench_srv_cancel.cancel();

    assert_eq!(bench_res.total_requests, 30);
    assert_eq!(bench_res.succeeded, 30);
    assert_eq!(bench_res.failed, 0);
    assert_eq!(bench_res.status_counts.get(&200).copied(), Some(30));
    assert!(bench_res.requests_per_sec > 0.0);
    assert!(bench_res.p99_ms >= bench_res.p95_ms);
    assert!(bench_res.p95_ms >= bench_res.p50_ms);
    assert_eq!(bench_res.histogram_buckets.len(), 8);
}

#[tokio::test]
async fn multi_cluster_pool_isolates_401_and_unreachable_failures_from_healthy_cluster() {
    // COV-01 (F-01.3): One ClusterPool managing unreachable + 401 clusters alongside a live
    // healthy cluster must keep the healthy cluster's discovery, watches, and mutations unaffected.
    let failing_401_server = FakeKubeServer::start().await.unwrap();
    failing_401_server.set_force_unauthorized(true);

    let healthy_server = FakeKubeServer::start().await.unwrap();

    // Reserve and drop a loopback port to guarantee an immediate Connection Refused endpoint.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let mut dead_cfg = kube::Config::new(format!("http://{dead_addr}").parse().unwrap());
    dead_cfg.default_retry = false;

    let pool = ClusterPool::new();
    let cid_401 = ClusterId::from("cluster-a-401");
    let cid_dead = ClusterId::from("cluster-a-unreachable");
    let cid_live = ClusterId::from("cluster-b-healthy");

    let (res_401, res_dead, res_live) = tokio::join!(
        pool.connect_with_kube_config(cid_401.clone(), failing_401_server.kube_config().unwrap()),
        pool.connect_with_kube_config(cid_dead.clone(), dead_cfg),
        pool.connect_with_kube_config(cid_live.clone(), healthy_server.kube_config().unwrap()),
    );

    let err_401 = res_401.expect_err("401 cluster must fail connection");
    assert_eq!(err_401.kind, ErrorKind::SignInNeeded);
    assert!(matches!(
        pool.connection_state(&cid_401),
        ClusterConnectionState::SignInNeeded(_) | ClusterConnectionState::Error(_)
    ));
    assert!(pool.session(&cid_401).is_err());

    let err_dead = res_dead.expect_err("unreachable cluster must fail connection");
    assert_ne!(err_dead.kind, ErrorKind::Cancelled);
    assert!(matches!(
        pool.connection_state(&cid_dead),
        ClusterConnectionState::Error(_) | ClusterConnectionState::Disconnected
    ));
    assert!(pool.session(&cid_dead).is_err());

    // Healthy Cluster B must connect cleanly and operate without interference.
    res_live.expect("healthy Cluster B must succeed despite sibling failures");
    assert_eq!(
        pool.connection_state(&cid_live),
        ClusterConnectionState::Connected
    );

    let kinds = pool.list_discovered_kinds(&cid_live).await.unwrap();
    assert!(kinds.iter().any(|k| k.kind == "Pod"));
    assert!(kinds.iter().any(|k| k.kind == "Deployment"));

    // Watch live deltas on Cluster B while Cluster A remains broken.
    let (tx, mut rx) = mpsc::channel(32);
    let watch_cancel = CancellationToken::new();
    pool.watch_resource_kind(
        &cid_live,
        ResourceKindRef::pod(),
        Some("default".to_owned()),
        tx,
        watch_cancel.clone(),
    )
    .unwrap();

    let initial = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(initial.is_reset);

    healthy_server.upsert_object(
        "/api/v1/pods",
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "isolated-ok-pod", "namespace": "default" },
            "spec": { "containers": [{ "name": "app", "image": "nginx:1.28" }] },
            "status": { "phase": "Running" }
        }),
    );

    let delta = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!delta.is_reset);
    assert!(
        delta
            .upserts
            .iter()
            .any(|rec| rec.key.name == "isolated-ok-pod"),
        "expected live watch delta on healthy Cluster B"
    );

    // Execute a mutation on Cluster B and verify it succeeds cleanly.
    let deploy_key = ObjectKey {
        cluster_id: cid_live.clone(),
        kind: ResourceKindRef::deployment(),
        namespace: Some("default".to_owned()),
        name: "web".to_owned(),
        uid: ResourceUid::from("uid-deploy-web"),
    };
    let scaled = pool.scale_workload(&deploy_key, 4).await.unwrap();
    assert_eq!(scaled, 4);
    assert_eq!(
        healthy_server
            .get_object("/apis/apps/v1/deployments", "default", "web")
            .unwrap()["spec"]["replicas"],
        4
    );

    watch_cancel.cancel();
    pool.disconnect(&cid_live).await.unwrap();
}

#[tokio::test]
async fn service_port_forward_auto_rebinds_on_endpointslice_pod_replacement() {
    // COV-15 (F-09.2): Start a Service port-forward initially resolving `web-0`, replace `web-0`
    // with `web-1` in `EndpointSlice`, reconnect on the same local port, and verify
    // `PortForwardState::Rebinding` -> `Active` (`resolved_pod_name == Some("web-1")`) + echo.
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("pf-rebind-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let (pf_tx, mut pf_rx) = mpsc::channel(64);
    let pf_cancel = CancellationToken::new();
    let pf_id = PortForwardId::new("pf-web-rebind");
    let pf_spec = PortForwardSpec {
        id: pf_id.clone(),
        cluster_id: cid.clone(),
        namespace: "default".to_owned(),
        target: PortForwardTarget::Service {
            name: "web-svc".to_owned(),
            service_port: 80,
        },
        local_host: "127.0.0.1".to_owned(),
        local_port: 0,
        friendly_alias: Some("web-rebind".to_owned()),
        auto_reconnect: true,
        allow_non_loopback: false,
    };
    pool.start_port_forward(pf_spec, pf_tx, pf_cancel.clone())
        .await
        .unwrap();

    let initial = tokio::time::timeout(Duration::from_secs(5), pf_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(initial.state, PortForwardState::Active);
    assert_eq!(initial.resolved_pod_name.as_deref(), Some("web-0"));
    let local_port = initial.bound_local_port;
    assert!(local_port > 0);

    // 1. Initial connection echoes via `web-0`.
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
        tcp.write_all(b"before-rollout").await.unwrap();
        let mut buf = [0u8; 14];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"before-rollout");
    }

    // 2. Replace backing Pod `web-0` -> `web-1` and update EndpointSlice `web-svc-abc`.
    server.delete_object("/api/v1/pods", "default", "web-0");
    server.upsert_object(
        "/api/v1/pods",
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "web-1",
                "namespace": "default",
                "labels": { "app": "web" }
            },
            "spec": {
                "containers": [{ "name": "nginx", "image": "nginx:1.28" }]
            },
            "status": { "phase": "Running" }
        }),
    );
    server.upsert_object(
        "/apis/discovery.k8s.io/v1/endpointslices",
        serde_json::json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": "web-svc-abc",
                "namespace": "default",
                "labels": { "kubernetes.io/service-name": "web-svc" }
            },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": 8080 }],
            "endpoints": [{
                "addresses": ["10.244.0.11"],
                "conditions": { "ready": true },
                "targetRef": { "kind": "Pod", "namespace": "default", "name": "web-1" }
            }]
        }),
    );

    // 3. Open a new TCP connection on the SAME local port -> must trigger Rebinding -> Active on `web-1`.
    let mut tcp2 = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
    tcp2.write_all(b"after-rebind!").await.unwrap();
    let mut buf2 = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(5), tcp2.read_exact(&mut buf2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf2, b"after-rebind!");
    drop(tcp2);

    let mut saw_rebinding = false;
    let mut saw_active_web1 = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && !(saw_rebinding && saw_active_web1) {
        if let Ok(Some(st)) = tokio::time::timeout(Duration::from_millis(500), pf_rx.recv()).await {
            if matches!(st.state, PortForwardState::Rebinding(_)) {
                saw_rebinding = true;
            }
            if st.state == PortForwardState::Active
                && st.resolved_pod_name.as_deref() == Some("web-1")
                && st.bound_local_port == local_port
            {
                saw_active_web1 = true;
            }
        }
    }
    assert!(
        saw_rebinding,
        "expected PortForwardState::Rebinding after web-0 replacement"
    );
    assert!(
        saw_active_web1,
        "expected PortForwardState::Active rebound to web-1 on same local port"
    );

    pool.stop_port_forward(&pf_id).await.unwrap();
    pf_cancel.cancel();
}

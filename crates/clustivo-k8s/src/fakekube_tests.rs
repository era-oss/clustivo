//! End-to-end `fakekube` integration tests executed automatically under default `cargo test` /
//! `cargo nextest` runs (without requiring `--features test-support`).

use std::collections::BTreeMap;
use std::time::Duration;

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

use crate::fakekube::{FakeKubeServer, FakeRbacMode};
use crate::{ClusterPool, DrainOptions, KubeconfigCatalog, NodeDebugPodSpec, PodExecOptions};

#[tokio::test]
async fn fakekube_kubeconfig_load_connect_discovery_and_legacy_fallback() {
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

    server.set_disable_aggregated_discovery(true);
    let legacy_kinds = session
        .discovery
        .refresh(session.base_client())
        .await
        .unwrap();
    assert!(!session.discovery.used_aggregated());
    assert!(legacy_kinds.iter().any(|k| k.kind == "Pod"));
    assert!(legacy_kinds.iter().any(|k| k.kind == "Deployment"));

    assert_eq!(std::fs::read_to_string(&kc_path).unwrap(), original_kc);

    pool.disconnect(&cid).await.unwrap();
    assert_eq!(
        pool.connection_state(&cid),
        ClusterConnectionState::Disconnected
    );
}

#[tokio::test]
async fn fakekube_reflector_watch_streams_crd_columns_live_deltas_and_halts_on_401() {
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

    let session = pool.session(&cid).unwrap();
    let cached = session
        .watches
        .cached_records(&widget_kind, Some("default"));
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].key.name, "alpha-widget");

    cancel.cancel();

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
    let next = tokio::time::timeout(Duration::from_secs(2), err_rx.recv())
        .await
        .unwrap();
    assert!(next.is_none());
}

#[tokio::test]
async fn fakekube_mutations_yaml_ssa_scale_restart_cordon_drain_finalize_and_secret_patch() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("mut-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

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

    let new_replicas = pool.scale_workload(&deploy_key, 5).await.unwrap();
    assert_eq!(new_replicas, 5);
    assert_eq!(
        server
            .get_object("/apis/apps/v1/deployments", "default", "web")
            .unwrap()["spec"]["replicas"],
        5
    );

    let ts = pool.rollout_restart(&deploy_key).await.unwrap();
    assert!(ts.ends_with('Z'));
    let restarted = server
        .get_object("/apis/apps/v1/deployments", "default", "web")
        .unwrap();
    assert_eq!(
        restarted["spec"]["template"]["metadata"]["annotations"]["kubectl.kubernetes.io/restartedAt"],
        ts
    );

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
async fn fakekube_streaming_logs_single_and_workload_with_timestamps_and_previous() {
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
async fn fakekube_exec_websocket_resize_debug_pod_and_portforward_echo() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("ws-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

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
async fn fakekube_rbac_ssar_shortcut_ssrr_lru_cache_control_plane_and_metrics_prom_proxy() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("obs-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let admin_rbac = pool.evaluate_rbac(&cid, Some("default")).await.unwrap();
    assert!(admin_rbac.is_cluster_admin);
    assert!(admin_rbac.can_read_secrets);
    assert_eq!(server.ssar_call_count(), 1);
    assert_eq!(server.ssrr_call_count(), 0);

    let _ = pool.evaluate_rbac(&cid, Some("default")).await.unwrap();
    assert_eq!(server.ssar_call_count(), 1);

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

    let metrics = pool.poll_metrics(&cid, Some("default")).await.unwrap();
    assert!(
        metrics.iter().any(|m| {
            m.id == "node:worker-1:cpu" && m.source == MetricsSourceKind::MetricsServer
        })
    );
    assert!(
        metrics
            .iter()
            .any(|m| m.id == "pod:default/web-0:memory" && m.unit == MetricUnit::Bytes)
    );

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

    let org_ids = server.recorded_prom_org_ids();
    assert_eq!(org_ids.len(), 2);
    assert!(
        org_ids
            .iter()
            .all(|h| h.as_deref() == Some("tenant-prod-eu"))
    );
}

#[tokio::test]
async fn fakekube_dcgm_gpu_utilization_and_hubble_istio_traffic_edges() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("gpu-mesh-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let gpu = pool
        .query_dcgm_gpu_utilization(&cid, Some("gpu-node-1"), Some("ml"), Some("trainer-0"))
        .await
        .unwrap();
    assert_eq!(gpu.gpu_utilization.len(), 1);
    assert_eq!(gpu.gpu_utilization[0].label, "ml/trainer-0");
    assert_eq!(gpu.gpu_utilization[0].unit, MetricUnit::Percent);
    assert!((gpu.gpu_utilization[0].points[0].value - 84.5).abs() < 1e-6);
    assert_eq!(gpu.fb_used_bytes.len(), 1);
    assert_eq!(gpu.fb_free_bytes.len(), 1);

    let edges = pool
        .query_hubble_istio_edges(&cid, Some("default"))
        .await
        .unwrap();
    assert_eq!(edges.len(), 2);

    let fe_api = edges
        .iter()
        .find(|e| e.source_workload == "frontend" && e.target_workload == "api")
        .unwrap();
    assert_eq!(
        fe_api.source,
        clustivo_types::TrafficOverlaySource::Combined
    );
    assert!((fe_api.requests_per_sec - 80.0).abs() < 1e-6);
    assert!((fe_api.error_rate_percent - 5.0).abs() < 1e-6);
    assert_eq!(fe_api.p95_latency_ms, Some(64.5));

    let api_pay = edges
        .iter()
        .find(|e| e.source_workload == "api" && e.target_workload == "payments")
        .unwrap();
    assert_eq!(api_pay.source, clustivo_types::TrafficOverlaySource::Istio);
    assert!((api_pay.requests_per_sec - 25.0).abs() < 1e-6);
    assert_eq!(api_pay.protocol, "grpc");
    assert_eq!(api_pay.p95_latency_ms, Some(19.0));

    let recorded = server.recorded_prom_queries();
    assert!(recorded.iter().any(|q| q.contains("DCGM_FI_DEV_GPU_UTIL")));
    assert!(recorded.iter().any(|q| q.contains("DCGM_FI_DEV_FB_USED")));
    assert!(recorded.iter().any(|q| q.contains("DCGM_FI_DEV_FB_FREE")));
    assert!(
        recorded
            .iter()
            .any(|q| q.contains("hubble_flows_processed_total"))
    );
    assert!(recorded.iter().any(|q| q.contains("istio_requests_total")));
}

#[tokio::test]
async fn fakekube_fetch_admission_webhooks_and_graceful_vap_404_403_fallback() {
    let server = FakeKubeServer::start().await.unwrap();
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
        serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "sidecar-injector" },
            "webhooks": [{
                "name": "inject.istio.io",
                "failurePolicy": "Ignore",
                "clientConfig": {
                    "service": { "namespace": "istio-system", "name": "istiod", "port": 443 }
                }
            }]
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "kyverno-validate" },
            "webhooks": [{
                "name": "validate.kyverno.svc",
                "failurePolicy": "Fail",
                "clientConfig": {
                    "service": { "namespace": "kyverno", "name": "kyverno-svc", "port": 443 }
                }
            }]
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
        serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "deny-latest-tag" },
            "spec": { "failurePolicy": "Fail" }
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
        serde_json::json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": "deny-latest-tag-binding" },
            "spec": {
                "policyName": "deny-latest-tag",
                "matchResources": {
                    "namespaceSelector": {
                        "matchExpressions": [{
                            "key": "kubernetes.io/metadata.name",
                            "operator": "NotIn",
                            "values": ["kube-system"]
                        }]
                    }
                }
            }
        }),
    );

    let pool = ClusterPool::new();
    let cid = ClusterId::from("webhook-cluster");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // 1. All four admission resources present.
    let snap = pool.fetch_admission_webhooks(&cid).await.unwrap();
    assert_eq!(snap.mutating_webhooks.len(), 1);
    assert_eq!(snap.validating_webhooks.len(), 1);
    assert_eq!(snap.validating_admission_policies.len(), 1);
    assert_eq!(snap.validating_admission_policy_bindings.len(), 1);
    assert!(!snap.vap_unavailable);
    assert!(snap.warnings.is_empty());

    // 2. Older cluster returning 404 for ValidatingAdmissionPolicy (v1 + v1beta1).
    server.set_vap_status_code(Some(404));
    let snap_404 = pool.fetch_admission_webhooks(&cid).await.unwrap();
    assert_eq!(snap_404.mutating_webhooks.len(), 1);
    assert_eq!(snap_404.validating_webhooks.len(), 1);
    assert!(snap_404.validating_admission_policies.is_empty());
    assert!(snap_404.vap_unavailable);
    assert!(!snap_404.warnings.is_empty());

    // 3. RBAC-restricted cluster returning 403 for ValidatingAdmissionPolicy.
    server.set_vap_status_code(Some(403));
    let snap_403 = pool.fetch_admission_webhooks(&cid).await.unwrap();
    assert_eq!(snap_403.mutating_webhooks.len(), 1);
    assert_eq!(snap_403.validating_webhooks.len(), 1);
    assert!(snap_403.validating_admission_policies.is_empty());
    assert!(snap_403.vap_unavailable);

    // 4. 401 Unauthorized still propagates as SignInNeeded.
    server.set_vap_status_code(None);
    server.set_force_unauthorized(true);
    let err = pool.fetch_admission_webhooks(&cid).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::SignInNeeded);
}

#[tokio::test]
async fn fakekube_cluster_pool_ca_bundle_path_override_and_interactive_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    let kc_path = dir.path().join("sso-kc.yaml");
    let script = r#"
echo "Open https://device.sso.us-west-2.amazonaws.com/ and enter code QWER-5678" >&2
printf '{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"pool-sso-tok"}}'
"#;
    let kc_yaml = format!(
        "apiVersion: v1\nkind: Config\ncurrent-context: sso-ctx\nclusters:\n- name: sso-c\n  cluster:\n    server: https://127.0.0.1:6443\ncontexts:\n- name: sso-ctx\n  context:\n    cluster: sso-c\n    user: sso-u\nusers:\n- name: sso-u\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1beta1\n      command: sh\n      args:\n        - -c\n        - {script:?}\n"
    );
    std::fs::write(&kc_path, kc_yaml).unwrap();

    let catalog = KubeconfigCatalog::from_paths([&kc_path]);
    let pool = ClusterPool::new();
    let contexts = pool.reload_from_catalog(&catalog).unwrap();
    let cid = contexts[0].entry.cluster_id.clone();

    let ca_path = dir.path().join("corp-root.pem");
    pool.set_cluster_ca_bundle_path(&cid, Some(ca_path.clone()));
    assert_eq!(
        pool.cluster_tls_override(&cid)
            .and_then(|o| o.ca_bundle_path),
        Some(ca_path)
    );
    pool.set_cluster_ca_bundle_path(&cid, None);
    assert!(
        pool.cluster_tls_override(&cid)
            .and_then(|o| o.ca_bundle_path)
            .is_none()
    );

    let mut streamed_url = None;
    let outcome = pool
        .wait_for_interactive_sign_in(
            &cid,
            Duration::from_secs(10),
            CancellationToken::new(),
            |ev| {
                if let Some(hint) = ev.device_code {
                    streamed_url = Some(hint.verification_url);
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.token.as_deref(), Some("pool-sso-tok"));
    assert_eq!(
        streamed_url.as_deref(),
        Some("https://device.sso.us-west-2.amazonaws.com/")
    );
}

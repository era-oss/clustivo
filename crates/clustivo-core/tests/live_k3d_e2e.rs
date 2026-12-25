#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Full-stack live 2-node `k3d` End-to-End test suite for [`RealCoreBackend`].
//!
//! Marked `#[ignore]` so standard hermetic CI runs skip it. Run explicitly against a real
//! 2-node `k3d` cluster provisioned with `clustivo-e2e` fixtures:
//!
//! ```bash
//! CLUSTIVO_LIVE_K3D_KUBECONFIG=/tmp/.../kubeconfig.yaml \
//!   mise exec -- cargo test -p clustivo-core --test live_k3d_e2e -- --ignored --nocapture
//! ```

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clustivo_core::daemon::{
    DaemonClientKind, DaemonEndpoint, DaemonServer, DaemonServerConfig, connect_existing,
};
use clustivo_core::{CoreBackend, RealCoreBackend};
use clustivo_platform::{
    LATEST_SCHEMA_VERSION, LocalStore, MockKeychainBackend, StandardPaths, save_config_atomic,
};
use clustivo_types::{
    AppConfig, AppErrorLogFilter, BreakGlassDuration, ClusterConnectionState, ClusterEnvironment,
    ClusterId, ClusterUserSettings, ContainerResizePolicy, CoreCommand, CoreEvent, DrainOptions,
    ErrorKind, ExportFormat, GlobalSearchQuery, LocalClusterProvider, LocalDevClusterKind,
    LocalManifestSourceKind, LogStreamId, LogStreamSpec, LogTarget, ObjectKey,
    PodContainerResizeSpec, PortForwardId, PortForwardSpec, PortForwardState, PortForwardTarget,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, SecretPatchEntry,
    SweepAllFilter, TemplatePreviewRequest, TerminalSessionId, TerminalSize, TerminalTarget,
    TopologyLayoutKind, VtGridSnapshot,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

const TEST_NS: &str = "clustivo-e2e";

/// Serializes live-cluster integration tests when invoked with `-- --ignored` so cluster-level
/// mutations (drain, read-only locks, break-glass) never interleave.
static LIVE_CLUSTER_LOCK: Mutex<()> = Mutex::const_new(());

fn live_cluster_name() -> String {
    std::env::var("CLUSTIVO_LIVE_K3D_CLUSTER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "clustivo-e2e".to_owned())
}

fn live_server_node() -> String {
    format!("k3d-{}-server-0", live_cluster_name())
}

fn live_agent_node() -> String {
    format!("k3d-{}-agent-0", live_cluster_name())
}

fn live_busybox_image() -> String {
    std::env::var("CLUSTIVO_LIVE_K3D_IMAGE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "busybox:1.36".to_owned())
}

fn kind_ref(
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
    category: ResourceCategory,
) -> ResourceKindRef {
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced,
        short_names: Vec::new(),
        category,
    }
}

fn object_key(
    cluster_id: &ClusterId,
    kind: ResourceKindRef,
    namespace: Option<&str>,
    name: &str,
) -> ObjectKey {
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind,
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::default(),
    }
}

async fn exec_collect(
    backend: &RealCoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, clustivo_types::AppError> {
    let (tx, mut rx) = mpsc::channel(256);
    backend.execute(cmd, tx, CancellationToken::new()).await?;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    Ok(out)
}

async fn watch_initial_batch(
    backend: &Arc<RealCoreBackend>,
    cluster_id: &ClusterId,
    kind: ResourceKindRef,
    namespace: Option<String>,
) -> Vec<ResourceRecord> {
    let cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel(256);
    let b = Arc::clone(backend);
    let cid = cluster_id.clone();
    let k = kind.clone();
    let c = cancel.clone();
    let handle = tokio::spawn(async move {
        b.execute(
            CoreCommand::WatchResourceKind {
                cluster_ids: vec![cid],
                kind: k,
                namespace,
                namespaces: Vec::new(),
            },
            tx,
            c,
        )
        .await
    });

    let mut records = Vec::new();
    let mut saw_reset = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
            Ok(Some(CoreEvent::ResourceBatch {
                is_reset, upserts, ..
            })) => {
                if is_reset {
                    records = upserts;
                    saw_reset = true;
                    break;
                }
                records.extend(upserts);
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                if saw_reset {
                    break;
                }
            }
        }
    }
    cancel.cancel();
    drop(tokio::time::timeout(Duration::from_secs(5), handle).await);
    assert!(
        saw_reset,
        "timed out waiting for initial ResourceBatch(is_reset=true) for {}",
        kind.canonical_key()
    );
    records
}

fn render_vt_text(snapshot: &VtGridSnapshot) -> String {
    let mut out = String::new();
    for row in snapshot.rows() {
        let line: String = row.iter().map(|c| c.ch).collect();
        let trimmed = line.trim_end();
        if !trimmed.is_empty() {
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    out
}

async fn wait_for_deployment_replicas(
    backend: &RealCoreBackend,
    dep_key: &ObjectKey,
    expected_spec: i64,
    expected_ready: Option<i64>,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let events = exec_collect(
            backend,
            CoreCommand::FetchResourceFull {
                key: dep_key.clone(),
                strip_managed_fields: true,
            },
        )
        .await
        .expect("fetch deployment while polling scale");
        if let Some(CoreEvent::ResourceFullLoaded { raw_json, .. }) = events
            .into_iter()
            .find(|e| matches!(e, CoreEvent::ResourceFullLoaded { .. }))
        {
            let spec_rep = raw_json
                .pointer("/spec/replicas")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(-1);
            let ready_rep = raw_json
                .pointer("/status/readyReplicas")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0);
            let ready_ok = expected_ready.is_none_or(|r| ready_rep >= r);
            if spec_rep == expected_spec && ready_ok {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for deployment {} to reach spec.replicas={expected_spec}, ready={expected_ready:?}",
            dep_key.display_qualified()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[test]
#[ignore = "requires live 2-node k3d cluster; set CLUSTIVO_LIVE_K3D_KUBECONFIG and run with -- --ignored"]
fn live_k3d_full_stack_e2e() {
    let handle = std::thread::Builder::new()
        .name("live_k3d_full_stack_e2e".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 * 1024 * 1024)
                .build()
                .expect("build tokio runtime");
            rt.block_on(run_live_k3d_full_stack_e2e());
        })
        .expect("spawn live_k3d_full_stack_e2e thread");
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}

async fn run_live_k3d_full_stack_e2e() {
    let _guard = LIVE_CLUSTER_LOCK.lock().await;
    let server_node = live_server_node();
    let agent_node = live_agent_node();
    let busybox_image = live_busybox_image();

    let kubeconfig_path = std::env::var("CLUSTIVO_LIVE_K3D_KUBECONFIG")
        .expect("CLUSTIVO_LIVE_K3D_KUBECONFIG must point to the isolated k3d kubeconfig");
    let kubeconfig_pb = PathBuf::from(&kubeconfig_path);
    assert!(
        kubeconfig_pb.exists(),
        "kubeconfig file does not exist: {}",
        kubeconfig_pb.display()
    );

    let tmp_home = tempfile::tempdir().expect("create temp CLUSTIVO_HOME");
    let paths = StandardPaths::for_home(tmp_home.path().to_path_buf());
    let mut cfg = AppConfig {
        kubeconfig_paths: vec![kubeconfig_path.clone()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).expect("save initial hermetic config");

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::default()))
            .expect("construct RealCoreBackend"),
    );

    // -------------------------------------------------------------------------
    // 1. LoadKubeconfigs + ListLocalDevClusters + ConnectCluster + Discovery
    // -------------------------------------------------------------------------
    let reload_events = exec_collect(&backend, CoreCommand::ReloadKubeconfigs)
        .await
        .expect("ReloadKubeconfigs");
    let entries = reload_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::CatalogUpdated(entries) => Some(entries),
            _ => None,
        })
        .expect("expected CatalogUpdated");
    assert!(
        !entries.is_empty(),
        "catalog must contain the k3d cluster entry"
    );
    let k3d_entry = entries
        .iter()
        .find(|e| e.context_name.contains("k3d"))
        .unwrap_or(&entries[0])
        .clone();
    let cid = k3d_entry.cluster_id.clone();
    eprintln!(
        "[1] Loaded kubeconfig context={} cluster_id={}",
        k3d_entry.context_name, cid
    );

    // Local-dev distro detection (k3d)
    let local_dev_events = exec_collect(&backend, CoreCommand::ListLocalDevClusters)
        .await
        .expect("ListLocalDevClusters");
    let local_devs = local_dev_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::LocalDevClustersListed(v) => Some(v),
            _ => None,
        })
        .expect("expected LocalDevClustersListed");
    assert!(
        local_devs
            .iter()
            .any(|d| d.cluster_id == cid && d.kind == LocalDevClusterKind::K3d),
        "expected k3d local-dev cluster detection, got {local_devs:?}"
    );
    eprintln!("[1] Local-dev distro detected: {local_devs:?}");

    // Ensure cluster override is explicit Development / writable before connect
    cfg.cluster_overrides.insert(
        cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    exec_collect(&backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .expect("SaveConfig writable dev");

    let connect_events = exec_collect(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("ConnectCluster");

    let mut connected_version = None;
    let mut namespaces = Vec::new();
    let mut discovered_kinds = Vec::new();
    let mut control_plane_ok = false;
    for ev in connect_events {
        match ev {
            CoreEvent::ClusterStateChanged {
                state: ClusterConnectionState::Connected,
                version,
                ..
            } => {
                connected_version = version;
            }
            CoreEvent::NamespacesUpdated { namespaces: ns, .. } => {
                namespaces = ns;
            }
            CoreEvent::DiscoveredKindsUpdated { kinds, .. } => {
                discovered_kinds = kinds;
            }
            CoreEvent::ControlPlaneUpdated { health, .. } => {
                control_plane_ok = health.livez_ok && health.readyz_ok;
            }
            _ => {}
        }
    }
    let version_str = connected_version.expect("expected real k3s server version");
    assert!(
        version_str.contains("k3s"),
        "expected k3s version string, got `{version_str}`"
    );
    assert!(
        namespaces.iter().any(|n| n == TEST_NS),
        "expected namespace `{TEST_NS}` in {namespaces:?}"
    );
    assert!(
        control_plane_ok,
        "expected control plane livez/readyz ok on connect"
    );
    let widget_kind = discovered_kinds
        .iter()
        .find(|k| k.group == "e2e.clustivo.dev" && k.kind == "Widget")
        .cloned()
        .expect("expected dynamic CRD Widget (widgets.e2e.clustivo.dev) to be discovered");
    eprintln!(
        "[1] Connected to k3s `{version_str}`, discovered {} kinds including {}",
        discovered_kinds.len(),
        widget_kind.canonical_key()
    );

    // -------------------------------------------------------------------------
    // 2. Watch Nodes (2-node check), CRD with additionalPrinterColumns, + Core Kinds
    // -------------------------------------------------------------------------
    let nodes = watch_initial_batch(&backend, &cid, ResourceKindRef::node(), None).await;
    assert_eq!(nodes.len(), 2, "expected 2 k3d nodes, got {}", nodes.len());
    assert!(
        nodes.iter().any(|n| n.key.name == server_node)
            && nodes.iter().any(|n| n.key.name == agent_node),
        "expected both {server_node} and {agent_node}, got {:?}",
        nodes.iter().map(|n| &n.key.name).collect::<Vec<_>>()
    );
    eprintln!("[2] Verified 2 live k3d nodes ready");

    // Dynamic CRD watch & additionalPrinterColumns projection!
    let widgets = watch_initial_batch(
        &backend,
        &cid,
        widget_kind.clone(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    assert_eq!(
        widgets.len(),
        2,
        "expected 2 Widget CRs, got {}",
        widgets.len()
    );
    let alpha = widgets
        .iter()
        .find(|w| w.key.name == "widget-alpha")
        .expect("widget-alpha present");
    assert_eq!(
        alpha.extra_columns.get("Tier").map(String::as_str),
        Some("gold"),
        "expected CRD additionalPrinterColumn Tier=gold, got {:?}",
        alpha.extra_columns
    );
    assert_eq!(
        alpha.extra_columns.get("Replicas").map(String::as_str),
        Some("3"),
        "expected CRD additionalPrinterColumn Replicas=3, got {:?}",
        alpha.extra_columns
    );
    eprintln!(
        "[2] Verified dynamic CRD additionalPrinterColumns: {:?}",
        alpha.extra_columns
    );

    // Populate snapshot cache across core kinds for downstream analysis engines
    let cm_kind = kind_ref(
        "",
        "v1",
        "ConfigMap",
        "configmaps",
        true,
        ResourceCategory::Config,
    );
    let secret_kind = kind_ref(
        "",
        "v1",
        "Secret",
        "secrets",
        true,
        ResourceCategory::Config,
    );
    let netpol_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "NetworkPolicy",
        "networkpolicies",
        true,
        ResourceCategory::Networking,
    );
    let ingress_kind = kind_ref(
        "networking.k8s.io",
        "v1",
        "Ingress",
        "ingresses",
        true,
        ResourceCategory::Networking,
    );
    let pvc_kind = kind_ref(
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        true,
        ResourceCategory::Storage,
    );
    let event_kind = kind_ref("", "v1", "Event", "events", true, ResourceCategory::Cluster);
    let rs_kind = kind_ref(
        "apps",
        "v1",
        "ReplicaSet",
        "replicasets",
        true,
        ResourceCategory::Workloads,
    );
    let ns_kind = kind_ref(
        "",
        "v1",
        "Namespace",
        "namespaces",
        false,
        ResourceCategory::Cluster,
    );

    let pods = watch_initial_batch(
        &backend,
        &cid,
        ResourceKindRef::pod(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _deps = watch_initial_batch(
        &backend,
        &cid,
        ResourceKindRef::deployment(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _svcs = watch_initial_batch(
        &backend,
        &cid,
        ResourceKindRef::service(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _cms = watch_initial_batch(&backend, &cid, cm_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _secrets = watch_initial_batch(
        &backend,
        &cid,
        secret_kind.clone(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _netpols = watch_initial_batch(
        &backend,
        &cid,
        netpol_kind.clone(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _ingresses = watch_initial_batch(
        &backend,
        &cid,
        ingress_kind.clone(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _pvcs =
        watch_initial_batch(&backend, &cid, pvc_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _events =
        watch_initial_batch(&backend, &cid, event_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _rs = watch_initial_batch(&backend, &cid, rs_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _nss = watch_initial_batch(&backend, &cid, ns_kind.clone(), None).await;

    let http_pod = pods
        .iter()
        .find(|p| p.key.name.starts_with("e2e-http-") && p.status_phase == "Running")
        .expect("healthy running e2e-http pod must be present")
        .clone();
    let crash_pod = pods
        .iter()
        .find(|p| p.key.name == "e2e-crashloop")
        .expect("e2e-crashloop pod must exist")
        .clone();
    eprintln!(
        "[2] Live pods: http={} ({}), crashloop={} (phase={}, restarts={:?})",
        http_pod.key.name,
        http_pod.status_phase,
        crash_pod.key.name,
        crash_pod.status_phase,
        crash_pod.restarts
    );

    // -------------------------------------------------------------------------
    // 3. Real-time Watch Delta (ConfigMap create/update/delete) + FetchResourceFull +
    //    Neat YAML + Dry-Run + Server-Side Apply + DiffResources
    // -------------------------------------------------------------------------
    let cm_watch_cancel = CancellationToken::new();
    let (cm_tx, mut cm_rx) = mpsc::channel(256);
    let cm_watch_task = {
        let b = Arc::clone(&backend);
        let c = cid.clone();
        let k = cm_kind.clone();
        let tok = cm_watch_cancel.clone();
        tokio::spawn(async move {
            b.execute(
                CoreCommand::WatchResourceKind {
                    cluster_ids: vec![c],
                    kind: k,
                    namespace: Some(TEST_NS.to_owned()),
                    namespaces: Vec::new(),
                },
                cm_tx,
                tok,
            )
            .await
        })
    };

    // Wait for initial reset batch on the live ConfigMap watcher
    let mut got_cm_reset = false;
    let reset_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < reset_deadline {
        if let Ok(Some(CoreEvent::ResourceBatch { is_reset: true, .. })) =
            tokio::time::timeout(Duration::from_secs(3), cm_rx.recv()).await
        {
            got_cm_reset = true;
            break;
        }
    }
    assert!(got_cm_reset, "ConfigMap watcher should emit initial reset");

    // Dry-run apply (must succeed without creating the resource)
    let dry_run_yaml = format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: e2e-dryrun-cm\n  namespace: {TEST_NS}\ndata:\n  check: dry-run-only\n"
    );
    let dry_events = exec_collect(
        &backend,
        CoreCommand::DryRunApplyYaml {
            cluster_id: cid.clone(),
            yaml: dry_run_yaml,
        },
    )
    .await
    .expect("DryRunApplyYaml");
    let dry_ok = dry_events.iter().any(|e| {
        matches!(
            e,
            CoreEvent::DryRunResult {
                ok: true,
                error: None,
                ..
            }
        )
    });
    assert!(dry_ok, "expected DryRunResult ok=true, got {dry_events:?}");
    let dry_cm_key = object_key(&cid, cm_kind.clone(), Some(TEST_NS), "e2e-dryrun-cm");
    assert!(
        exec_collect(
            &backend,
            CoreCommand::FetchResourceFull {
                key: dry_cm_key,
                strip_managed_fields: true,
            },
        )
        .await
        .is_err(),
        "DryRunApplyYaml must not persist e2e-dryrun-cm"
    );

    // Server-Side Apply create -> watch upsert delta
    let delta_cm_v1 = format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: e2e-watch-delta-cm\n  namespace: {TEST_NS}\ndata:\n  step: v1\n"
    );
    exec_collect(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: delta_cm_v1,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml create e2e-watch-delta-cm");

    let mut delta_uid = None;
    let create_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < create_deadline {
        if let Ok(Some(CoreEvent::ResourceBatch {
            is_reset: false,
            upserts,
            ..
        })) = tokio::time::timeout(Duration::from_secs(3), cm_rx.recv()).await
            && let Some(rec) = upserts.iter().find(|r| r.key.name == "e2e-watch-delta-cm")
        {
            delta_uid = Some(rec.key.uid.clone());
            break;
        }
    }
    let delta_uid = delta_uid.expect("ConfigMap watcher must receive live create delta");

    // Server-Side Apply update -> watch update delta
    let delta_cm_v2 = format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: e2e-watch-delta-cm\n  namespace: {TEST_NS}\ndata:\n  step: v2\n"
    );
    exec_collect(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: delta_cm_v2,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml update e2e-watch-delta-cm");

    let mut saw_update = false;
    let upd_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < upd_deadline {
        if let Ok(Some(CoreEvent::ResourceBatch {
            is_reset: false,
            upserts,
            ..
        })) = tokio::time::timeout(Duration::from_secs(3), cm_rx.recv()).await
            && upserts.iter().any(|r| r.key.name == "e2e-watch-delta-cm")
        {
            saw_update = true;
            break;
        }
    }
    assert!(
        saw_update,
        "ConfigMap watcher must receive live update delta"
    );

    // FetchResourceFull { strip_managed_fields: true } + Neat YAML export + DiffResources
    let dep_key = object_key(
        &cid,
        ResourceKindRef::deployment(),
        Some(TEST_NS),
        "e2e-http",
    );
    let full_events = exec_collect(
        &backend,
        CoreCommand::FetchResourceFull {
            key: dep_key.clone(),
            strip_managed_fields: true,
        },
    )
    .await
    .expect("FetchResourceFull e2e-http");
    let dep_yaml = full_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::ResourceFullLoaded { yaml, .. } => Some(yaml),
            _ => None,
        })
        .expect("expected ResourceFullLoaded");
    assert!(
        !dep_yaml.contains("managedFields:"),
        "strip_managed_fields=true must strip managedFields"
    );

    let svc_key = object_key(&cid, ResourceKindRef::service(), Some(TEST_NS), "e2e-http");
    let neat_yaml = backend
        .export_resource(&svc_key, ExportFormat::NeatYaml)
        .await
        .expect("NeatYaml export on e2e-http Service");
    assert!(
        !neat_yaml.contains("managedFields:"),
        "Neat YAML strips managedFields"
    );
    assert!(
        !neat_yaml.contains("resourceVersion:"),
        "Neat YAML strips resourceVersion"
    );
    assert!(
        !neat_yaml.contains("clusterIP:"),
        "Neat YAML strips ephemeral clusterIP"
    );
    assert!(!neat_yaml.contains("\nstatus:"), "Neat YAML strips status");

    let left_cm = object_key(&cid, cm_kind.clone(), Some(TEST_NS), "e2e-config");
    let right_cm = object_key(&cid, cm_kind.clone(), Some(TEST_NS), "e2e-watch-delta-cm");
    let diff_events = exec_collect(
        &backend,
        CoreCommand::DiffResources {
            left: Box::new(left_cm.clone()),
            right: Box::new(right_cm.clone()),
            strip_volatile: true,
        },
    )
    .await
    .expect("DiffResources");
    let (left_y, right_y) = diff_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::YamlDiffReady {
                left_yaml,
                right_yaml,
                ..
            } => Some((left_yaml, right_yaml)),
            _ => None,
        })
        .expect("expected YamlDiffReady");
    assert!(left_y.contains("hello-clustivo") && right_y.contains("v2"));
    assert!(!left_y.contains("resourceVersion:") && !right_y.contains("resourceVersion:"));

    // Delete ConfigMap -> watch delete delta
    exec_collect(
        &backend,
        CoreCommand::DeleteResource {
            key: right_cm,
            force: false,
            confirmation_name: None,
        },
    )
    .await
    .expect("DeleteResource e2e-watch-delta-cm");

    let mut saw_delete = false;
    let del_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < del_deadline {
        if let Ok(Some(CoreEvent::ResourceBatch {
            is_reset: false,
            deletes,
            ..
        })) = tokio::time::timeout(Duration::from_secs(3), cm_rx.recv()).await
            && deletes.contains(&delta_uid)
        {
            saw_delete = true;
            break;
        }
    }
    assert!(
        saw_delete,
        "ConfigMap watcher must receive live delete delta"
    );
    cm_watch_cancel.cancel();
    drop(tokio::time::timeout(Duration::from_secs(5), cm_watch_task).await);
    eprintln!(
        "[3] Verified live watch deltas, FetchResourceFull, Neat YAML, DryRun, SSA, DiffResources"
    );

    // -------------------------------------------------------------------------
    // 4. SafetyGuard Live Read-Only Lock Verification
    // -------------------------------------------------------------------------
    cfg.cluster_overrides.get_mut(&cid).unwrap().read_only = true;
    exec_collect(&backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .expect("SaveConfig read_only=true");

    let ro_scale = exec_collect(
        &backend,
        CoreCommand::ScaleWorkload {
            key: dep_key.clone(),
            replicas: 5,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(ro_scale.kind, ErrorKind::ReadOnlyBlocked);

    let ro_apply = exec_collect(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: format!(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ro-blocked-cm\n  namespace: {TEST_NS}\ndata:\n  x: y\n"
            ),
            force_conflicts: false,
            confirmation_name: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(ro_apply.kind, ErrorKind::ReadOnlyBlocked);

    let ro_delete = exec_collect(
        &backend,
        CoreCommand::DeleteResource {
            key: left_cm.clone(),
            force: false,
            confirmation_name: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(ro_delete.kind, ErrorKind::ReadOnlyBlocked);

    let ro_exec = exec_collect(
        &backend,
        CoreCommand::OpenTerminal {
            session_id: TerminalSessionId::new("ro-blocked-exec"),
            target: TerminalTarget::PodExec {
                cluster_id: cid.clone(),
                namespace: TEST_NS.to_owned(),
                pod: http_pod.key.name.clone(),
                container: "httpd".to_owned(),
                command: vec!["/bin/sh".to_owned()],
            },
            size: TerminalSize::default(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(ro_exec.kind, ErrorKind::ReadOnlyBlocked);

    // Unlock read-only
    cfg.cluster_overrides.get_mut(&cid).unwrap().read_only = false;
    exec_collect(&backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .expect("SaveConfig read_only=false");
    eprintln!("[4] Verified SafetyGuard per-cluster read-only lock blocks all 4 live mutations");

    // -------------------------------------------------------------------------
    // 5. DecodeSecret + PatchSecret on Live Opaque Secret
    // -------------------------------------------------------------------------
    let secret_key = object_key(&cid, secret_kind.clone(), Some(TEST_NS), "e2e-secret");
    let full_sec = exec_collect(
        &backend,
        CoreCommand::FetchResourceFull {
            key: secret_key.clone(),
            strip_managed_fields: true,
        },
    )
    .await
    .expect("FetchResourceFull e2e-secret");
    let full_sec_yaml = full_sec
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::ResourceFullLoaded { yaml, .. } => Some(yaml),
            _ => None,
        })
        .expect("expected ResourceFullLoaded for secret");
    assert!(full_sec_yaml.contains("[REDACTED]"));
    assert!(!full_sec_yaml.contains("clustivo-initial-secret-value"));

    let revealed = exec_collect(
        &backend,
        CoreCommand::RevealSecret {
            key: secret_key.clone(),
        },
    )
    .await
    .expect("RevealSecret");
    let decoded = revealed
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::SecretRevealed { decoded_keys, .. } => Some(decoded_keys),
            _ => None,
        })
        .expect("expected SecretRevealed");
    assert_eq!(
        decoded.get("API_KEY").map(String::as_str),
        Some("clustivo-initial-secret-value")
    );

    exec_collect(
        &backend,
        CoreCommand::PatchSecretData {
            key: secret_key.clone(),
            entries: vec![SecretPatchEntry {
                key: "PATCHED_KEY".to_owned(),
                value_utf8: Some("clustivo-patched-ok".to_owned()),
                value_base64: None,
                delete: false,
            }],
        },
    )
    .await
    .expect("PatchSecretData");

    let revealed_after = exec_collect(
        &backend,
        CoreCommand::RevealSecret {
            key: secret_key.clone(),
        },
    )
    .await
    .expect("RevealSecret after patch");
    let decoded_after = revealed_after
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::SecretRevealed { decoded_keys, .. } => Some(decoded_keys),
            _ => None,
        })
        .expect("expected SecretRevealed after patch");
    assert_eq!(
        decoded_after.get("PATCHED_KEY").map(String::as_str),
        Some("clustivo-patched-ok")
    );
    let audits = backend.list_audit_entries(Some(&cid), 20).unwrap();
    assert!(
        audits
            .iter()
            .all(|a| !a.diff_summary.contains("clustivo-patched-ok")),
        "audit log must never store plaintext secret values"
    );
    eprintln!("[5] Verified DecodeSecret, PatchSecret, and audit redaction");

    // -------------------------------------------------------------------------
    // 6. StartLogStream (Live Pod Logs + CrashLoop Previous Check)
    // -------------------------------------------------------------------------
    let http_log_id = LogStreamId::new("k3d-http-logs");
    let http_log_events = exec_collect(
        &backend,
        CoreCommand::StartLogStream(Box::new(LogStreamSpec {
            stream_id: http_log_id.clone(),
            cluster_id: cid.clone(),
            namespace: TEST_NS.to_owned(),
            target: LogTarget::Pod {
                name: http_pod.key.name.clone(),
                container: Some("httpd".to_owned()),
            },
            follow: false,
            previous: false,
            timestamps: true,
            tail_lines: None,
            since_seconds: None,
            max_concurrent_streams: 4,
            include_init_containers: false,
            watch_rollout: true,
            additional_namespaces: Vec::new(),
            additional_cluster_ids: Vec::new(),
        })),
    )
    .await
    .expect("StartLogStream e2e-http");
    let http_log_text: String = http_log_events
        .iter()
        .filter_map(|e| match e {
            CoreEvent::LogChunkReceived(chunk) => Some(
                chunk
                    .lines
                    .iter()
                    .map(|l| l.raw_or_plain())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        http_log_text.contains("CLUSTIVO_K3D_LOG_BOOT_OK"),
        "expected boot log marker in e2e-http logs, got `{http_log_text}`"
    );

    // Logs from CrashLoopBackOff pod (latest terminated container + previous container request)
    let crash_log_id = LogStreamId::new("k3d-crash-logs");
    let crash_log_events = exec_collect(
        &backend,
        CoreCommand::StartLogStream(Box::new(LogStreamSpec {
            stream_id: crash_log_id,
            cluster_id: cid.clone(),
            namespace: TEST_NS.to_owned(),
            target: LogTarget::Pod {
                name: crash_pod.key.name.clone(),
                container: Some("crasher".to_owned()),
            },
            follow: false,
            previous: false,
            timestamps: true,
            tail_lines: Some(20),
            since_seconds: None,
            max_concurrent_streams: 4,
            include_init_containers: false,
            watch_rollout: true,
            additional_namespaces: Vec::new(),
            additional_cluster_ids: Vec::new(),
        })),
    )
    .await
    .expect("StartLogStream e2e-crashloop");
    let crash_log_text: String = crash_log_events
        .iter()
        .filter_map(|e| match e {
            CoreEvent::LogChunkReceived(chunk) => Some(
                chunk
                    .lines
                    .iter()
                    .map(|l| l.raw_or_plain())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        crash_log_text.contains("CLUSTIVO_K3D_CRASH_LOG"),
        "expected crash log marker, got `{crash_log_text}`"
    );

    // Also exercise previous=true log stream path cleanly
    let prev_log_res = exec_collect(
        &backend,
        CoreCommand::StartLogStream(Box::new(LogStreamSpec {
            stream_id: LogStreamId::new("k3d-crash-prev-logs"),
            cluster_id: cid.clone(),
            namespace: TEST_NS.to_owned(),
            target: LogTarget::Pod {
                name: crash_pod.key.name.clone(),
                container: Some("crasher".to_owned()),
            },
            follow: false,
            previous: true,
            timestamps: true,
            tail_lines: Some(20),
            since_seconds: None,
            max_concurrent_streams: 4,
            include_init_containers: false,
            watch_rollout: true,
            additional_namespaces: Vec::new(),
            additional_cluster_ids: Vec::new(),
        })),
    )
    .await;
    assert!(
        prev_log_res.is_ok(),
        "StartLogStream previous=true should complete cleanly: {prev_log_res:?}"
    );
    eprintln!(
        "[6] Verified StartLogStream on live pod and CrashLoopBackOff logs (+previous check)"
    );

    // -------------------------------------------------------------------------
    // 7. Interactive OpenTerminal(PodExec) into live healthy Pod
    // -------------------------------------------------------------------------
    let term_id = TerminalSessionId::new("k3d-pod-exec-e2e");
    let term_cancel = CancellationToken::new();
    let (term_tx, mut term_rx) = mpsc::channel(256);
    let term_task = {
        let b = Arc::clone(&backend);
        let c = cid.clone();
        let pod_name = http_pod.key.name.clone();
        let sid = term_id.clone();
        let tok = term_cancel.clone();
        tokio::spawn(async move {
            b.execute(
                CoreCommand::OpenTerminal {
                    session_id: sid,
                    target: TerminalTarget::PodExec {
                        cluster_id: c,
                        namespace: TEST_NS.to_owned(),
                        pod: pod_name,
                        container: "httpd".to_owned(),
                        command: vec!["/bin/sh".to_owned()],
                    },
                    size: TerminalSize {
                        cols: 120,
                        rows: 32,
                    },
                },
                term_tx,
                tok,
            )
            .await
        })
    };

    // Wait for initial frame before sending input
    let first_frame = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match term_rx.recv().await {
                Some(CoreEvent::TerminalFrameUpdated { snapshot, .. }) => break Some(snapshot),
                Some(_) => {}
                None => break None,
            }
        }
    })
    .await
    .expect("timeout waiting for initial PodExec TerminalFrameUpdated")
    .expect("PodExec stream closed before initial frame");
    let _ = render_vt_text(&first_frame);

    exec_collect(
        &backend,
        CoreCommand::TerminalInput {
            session_id: term_id.clone(),
            data: b"echo CLUSTIVO_K3D_EXEC_OK\n".to_vec(),
        },
    )
    .await
    .expect("TerminalInput echo marker");

    let mut saw_exec_marker = false;
    let exec_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < exec_deadline {
        if let Ok(Some(CoreEvent::TerminalFrameUpdated { snapshot, .. })) =
            tokio::time::timeout(Duration::from_secs(3), term_rx.recv()).await
        {
            let screen = render_vt_text(&snapshot);
            if screen.contains("CLUSTIVO_K3D_EXEC_OK") {
                saw_exec_marker = true;
                break;
            }
        }
    }
    assert!(
        saw_exec_marker,
        "expected CLUSTIVO_K3D_EXEC_OK in PodExec TerminalFrameUpdated frames"
    );

    exec_collect(
        &backend,
        CoreCommand::CloseTerminal {
            session_id: term_id.clone(),
        },
    )
    .await
    .expect("CloseTerminal");
    term_cancel.cancel();
    drop(tokio::time::timeout(Duration::from_secs(5), term_task).await);
    eprintln!("[7] Verified interactive PodExec WebSocket terminal roundtrip");

    // -------------------------------------------------------------------------
    // 8. StartPortForward to live Service + Real TCP/HTTP GET -> 200 OK
    // -------------------------------------------------------------------------
    let pf_id = PortForwardId::new("k3d-svc-pf-e2e");
    let (pf_tx, mut pf_rx) = mpsc::channel(64);
    backend
        .execute(
            CoreCommand::StartPortForward(PortForwardSpec {
                id: pf_id.clone(),
                cluster_id: cid.clone(),
                namespace: TEST_NS.to_owned(),
                target: PortForwardTarget::Service {
                    name: "e2e-http".to_owned(),
                    service_port: 80,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 0,
                friendly_alias: Some("e2e-http-svc".to_owned()),
                auto_reconnect: false,
                allow_non_loopback: false,
            }),
            pf_tx,
            CancellationToken::new(),
        )
        .await
        .expect("StartPortForward");

    let bound_port = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match pf_rx.recv().await {
                Some(CoreEvent::PortForwardUpdated(st))
                    if st.state == PortForwardState::Active && st.bound_local_port > 0 =>
                {
                    break Some(st.bound_local_port);
                }
                Some(CoreEvent::PortForwardUpdated(st)) => {
                    if let PortForwardState::Error(msg) = st.state {
                        panic!("port-forward entered error state: {msg}");
                    }
                }
                Some(_) => {}
                None => break None,
            }
        }
    })
    .await
    .expect("timeout waiting for active port-forward")
    .expect("port-forward channel closed before becoming active");

    let mut stream = TcpStream::connect(("127.0.0.1", bound_port))
        .await
        .expect("connect to forwarded localhost port");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write HTTP GET over port-forward");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .expect("read HTTP response over port-forward");
    assert!(
        response.starts_with("HTTP/1.") && response.contains("200"),
        "expected HTTP 200 OK over port-forward, got `{response}`"
    );
    assert!(
        response.contains("CLUSTIVO_K3D_HTTP_OK"),
        "expected CLUSTIVO_K3D_HTTP_OK marker in HTTP body, got `{response}`"
    );

    let stop_pf_events = exec_collect(&backend, CoreCommand::StopPortForward { id: pf_id.clone() })
        .await
        .expect("StopPortForward");
    assert!(stop_pf_events.iter().any(|e| matches!(
        e,
        CoreEvent::PortForwardUpdated(st) if st.state == PortForwardState::Stopped
    )));
    eprintln!("[8] Verified live Service PortForward on 127.0.0.1:{bound_port} returning 200 OK");

    // -------------------------------------------------------------------------
    // 9. ScaleWorkload (1 -> 2 -> 1), RolloutRestart, DeleteResource(Pod),
    //    CordonNode -> DrainNode -> UncordonNode on Agent Node
    // -------------------------------------------------------------------------
    exec_collect(
        &backend,
        CoreCommand::ScaleWorkload {
            key: dep_key.clone(),
            replicas: 2,
        },
    )
    .await
    .expect("ScaleWorkload 1 -> 2");
    wait_for_deployment_replicas(&backend, &dep_key, 2, Some(2), Duration::from_secs(60)).await;

    exec_collect(
        &backend,
        CoreCommand::ScaleWorkload {
            key: dep_key.clone(),
            replicas: 1,
        },
    )
    .await
    .expect("ScaleWorkload 2 -> 1");
    wait_for_deployment_replicas(&backend, &dep_key, 1, Some(1), Duration::from_secs(60)).await;

    exec_collect(
        &backend,
        CoreCommand::RolloutRestart {
            key: dep_key.clone(),
        },
    )
    .await
    .expect("RolloutRestart");
    wait_for_deployment_replicas(&backend, &dep_key, 1, Some(1), Duration::from_secs(60)).await;

    // Create a disposable pod via ApplyYaml and delete it via DeleteResource (keeps test repeatable)
    let disposable_pod_yaml = format!(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: e2e-delete-target\n  namespace: {TEST_NS}\nspec:\n  nodeName: {server_node}\n  containers:\n    - name: sleeper\n      image: {busybox_image}\n      command: [\"/bin/sh\", \"-c\", \"exec sleep 300\"]\n"
    );
    exec_collect(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: disposable_pod_yaml,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml e2e-delete-target pod");
    let delete_pod_key = object_key(
        &cid,
        ResourceKindRef::pod(),
        Some(TEST_NS),
        "e2e-delete-target",
    );
    exec_collect(
        &backend,
        CoreCommand::DeleteResource {
            key: delete_pod_key,
            force: false,
            confirmation_name: None,
        },
    )
    .await
    .expect("DeleteResource e2e-delete-target pod");

    // Cordon -> Drain -> Uncordon on the AGENT node
    exec_collect(
        &backend,
        CoreCommand::CordonNode {
            cluster_id: cid.clone(),
            node_name: agent_node.clone(),
        },
    )
    .await
    .expect("CordonNode agent");

    let agent_key = object_key(&cid, ResourceKindRef::node(), None, &agent_node);
    let cordoned_node = exec_collect(
        &backend,
        CoreCommand::FetchResourceFull {
            key: agent_key.clone(),
            strip_managed_fields: true,
        },
    )
    .await
    .expect("FetchResourceFull cordoned agent node");
    let is_unsched = cordoned_node.into_iter().any(|e| match e {
        CoreEvent::ResourceFullLoaded { raw_json, .. } => raw_json
            .pointer("/spec/unschedulable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        _ => false,
    });
    assert!(
        is_unsched,
        "expected {agent_node} spec.unschedulable=true after cordon"
    );

    let drain_events = exec_collect(
        &backend,
        CoreCommand::DrainNode {
            cluster_id: cid.clone(),
            node_name: agent_node.clone(),
            options: DrainOptions {
                grace_period_seconds: Some(5),
                ignore_daemonsets: true,
                delete_emptydir_data: true,
                cordon_first: true,
                dry_run: false,
            },
            confirmation_name: Some(agent_node.clone()),
        },
    )
    .await
    .expect("DrainNode agent");
    let drain_report = drain_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::DrainCompleted(r) => Some(r),
            _ => None,
        })
        .expect("expected DrainCompleted");
    assert!(drain_report.cordoned && !drain_report.dry_run);
    eprintln!("[9] DrainNode agent report: {drain_report:?}");

    exec_collect(
        &backend,
        CoreCommand::UncordonNode {
            cluster_id: cid.clone(),
            node_name: agent_node.clone(),
        },
    )
    .await
    .expect("UncordonNode agent");

    let uncordoned_node = exec_collect(
        &backend,
        CoreCommand::FetchResourceFull {
            key: agent_key,
            strip_managed_fields: true,
        },
    )
    .await
    .expect("FetchResourceFull uncordoned agent node");
    let still_unsched = uncordoned_node.into_iter().any(|e| match e {
        CoreEvent::ResourceFullLoaded { raw_json, .. } => raw_json
            .pointer("/spec/unschedulable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        _ => false,
    });
    assert!(
        !still_unsched,
        "expected {agent_node} schedulable after uncordon"
    );
    eprintln!("[9] Verified Scale (1->2->1), RolloutRestart, Pod Delete, Cordon->Drain->Uncordon");

    // -------------------------------------------------------------------------
    // 10. EvaluateRbac + ProbeControlPlane
    // -------------------------------------------------------------------------
    let rbac_events = exec_collect(
        &backend,
        CoreCommand::EvaluateRbac {
            cluster_id: cid.clone(),
            namespace: Some(TEST_NS.to_owned()),
        },
    )
    .await
    .expect("EvaluateRbac");
    let rbac = rbac_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::RbacPermissionsUpdated { summary, .. } => Some(summary),
            _ => None,
        })
        .expect("expected RbacPermissionsUpdated");
    assert!(
        rbac.is_cluster_admin && rbac.can_exec_pods && rbac.can_port_forward,
        "expected admin RBAC summary on k3d, got {rbac:?}"
    );

    let cp_events = exec_collect(
        &backend,
        CoreCommand::ProbeControlPlane {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("ProbeControlPlane");
    let cp = cp_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::ControlPlaneUpdated { health, .. } => Some(health),
            _ => None,
        })
        .expect("expected ControlPlaneUpdated");
    assert!(cp.livez_ok && cp.readyz_ok && cp.version.contains("k3s"));
    eprintln!(
        "[10] Verified EvaluateRbac and ProbeControlPlane ({})",
        cp.version
    );

    // -------------------------------------------------------------------------
    // 11. Native Helm Release Decode (live helm 4.3.2 secrets!) + DiffHelmRevisions
    // -------------------------------------------------------------------------
    let helm_events = exec_collect(
        &backend,
        CoreCommand::ListHelmReleases {
            cluster_id: cid.clone(),
            namespace: Some(TEST_NS.to_owned()),
        },
    )
    .await
    .expect("ListHelmReleases");
    let releases = helm_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::HelmReleasesUpdated { releases, .. } => Some(releases),
            _ => None,
        })
        .expect("expected HelmReleasesUpdated");
    let demo_rel = releases
        .iter()
        .find(|r| r.name == "clustivo-demo")
        .expect("expected native decode of helm 4.3.2 release `clustivo-demo`");
    assert_eq!(
        demo_rel.revision, 2,
        "expected latest revision 2 for clustivo-demo, got {:?}",
        demo_rel
    );

    let helm_diff_events = exec_collect(
        &backend,
        CoreCommand::DiffHelmRevisions {
            cluster_id: cid.clone(),
            namespace: TEST_NS.to_owned(),
            name: "clustivo-demo".to_owned(),
            from_rev: 1,
            to_rev: 2,
        },
    )
    .await
    .expect("DiffHelmRevisions v1 <-> v2");
    let helm_diff = helm_diff_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::HelmRevisionDiffReady(d) => Some(d),
            _ => None,
        })
        .expect("expected HelmRevisionDiffReady");
    assert!(
        helm_diff.values_added > 0 && helm_diff.manifest_added > 0,
        "expected non-empty v1<->v2 values & manifest diff, got {helm_diff:?}"
    );
    eprintln!(
        "[11] Verified native zero-CLI Helm 4.3.2 decode (rev={}) & diff (values +{}, manifest +{})",
        demo_rel.revision, helm_diff.values_added, helm_diff.manifest_added
    );

    // -------------------------------------------------------------------------
    // 12. Live Analysis Engines on Real k3d State
    // -------------------------------------------------------------------------
    // Refresh pods & nodes snapshot after mutations
    let _ = watch_initial_batch(
        &backend,
        &cid,
        ResourceKindRef::pod(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _ = watch_initial_batch(&backend, &cid, ResourceKindRef::node(), None).await;

    // Sanitizer (:popeye)
    let san_events = exec_collect(
        &backend,
        CoreCommand::RunSanitizer {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("RunSanitizer");
    let san = san_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::SanitizerCompleted(r) => Some(r),
            _ => None,
        })
        .expect("expected SanitizerCompleted");
    assert!(san.score <= 100);
    eprintln!(
        "[12] Sanitizer score={} findings={}",
        san.score,
        san.findings.len()
    );

    // InspectTlsCerts (real openssl self-signed TLS Secret e2e-tls)
    let tls_events = exec_collect(
        &backend,
        CoreCommand::InspectTlsCerts {
            cluster_id: cid.clone(),
            namespace: Some(TEST_NS.to_owned()),
        },
    )
    .await
    .expect("InspectTlsCerts");
    let certs = tls_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::TlsCertsReady { certs, .. } => Some(certs),
            _ => None,
        })
        .expect("expected TlsCertsReady");
    let e2e_cert = certs
        .iter()
        .find(|c| c.key.name == "e2e-tls")
        .expect("expected live TLS Secret `e2e-tls` to be parsed by InspectTlsCerts");
    assert!(
        e2e_cert.subject.contains("e2e.clustivo.local"),
        "expected CN e2e.clustivo.local, got `{}`",
        e2e_cert.subject
    );
    let days = e2e_cert
        .days_remaining
        .expect("expected real days_remaining parsed from X.509 certificate");
    assert!(
        (10..=21).contains(&days),
        "expected ~20 days remaining on 20-day cert, got {days}"
    );
    eprintln!(
        "[12] InspectTlsCerts parsed e2e-tls: subject=`{}` days_remaining={days} status={:?}",
        e2e_cert.subject, e2e_cert.status
    );

    // BuildTopology (all 4 layouts)
    for layout in [
        TopologyLayoutKind::Architecture,
        TopologyLayoutKind::Lanes,
        TopologyLayoutKind::Grouped,
        TopologyLayoutKind::Force,
    ] {
        let topo_events = exec_collect(
            &backend,
            CoreCommand::BuildTopology {
                cluster_id: cid.clone(),
                namespace: Some(TEST_NS.to_owned()),
                layout,
                hidden_kinds: Vec::new(),
                ego_center: None,
                ego_hops: 1,
            },
        )
        .await
        .expect("BuildTopology");
        let graph = topo_events
            .into_iter()
            .find_map(|e| match e {
                CoreEvent::TopologyReady(g) => Some(g),
                _ => None,
            })
            .expect("expected TopologyReady");
        assert!(
            !graph.nodes.is_empty() && !graph.edges.is_empty(),
            "expected non-empty topology graph for layout {layout:?}: nodes={} edges={}",
            graph.nodes.len(),
            graph.edges.len()
        );
    }
    eprintln!("[12] Verified BuildTopology across all 4 layouts");

    // BuildXRayTree
    let xray_events = exec_collect(
        &backend,
        CoreCommand::BuildXRayTree {
            cluster_id: cid.clone(),
            namespace: Some(TEST_NS.to_owned()),
            root: None,
        },
    )
    .await
    .expect("BuildXRayTree");
    let xray_roots = xray_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::XRayTreeReady { roots, .. } => Some(roots),
            _ => None,
        })
        .expect("expected XRayTreeReady");
    assert!(!xray_roots.is_empty(), "expected non-empty XRay roots");

    // ComputeReachability (real NetworkPolicy allow-client-to-http evaluated!)
    let reach_events = exec_collect(
        &backend,
        CoreCommand::ComputeReachability {
            cluster_id: cid.clone(),
            namespace: TEST_NS.to_owned(),
        },
    )
    .await
    .expect("ComputeReachability");
    let reach = reach_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::ReachabilityReady(m) => Some(m),
            _ => None,
        })
        .expect("expected ReachabilityReady");
    assert!(
        !reach.workloads.is_empty() && !reach.cells.is_empty(),
        "expected non-empty reachability matrix, got {reach:?}"
    );
    assert!(
        reach.cells.iter().any(|c| c
            .policies
            .iter()
            .any(|p| p.contains("allow-client-to-http"))),
        "expected allow-client-to-http NetworkPolicy to be evaluated in reachability matrix: {reach:?}"
    );
    eprintln!(
        "[12] Verified ComputeReachability: workloads={} cells={}",
        reach.workloads.len(),
        reach.cells.len()
    );

    // ComputeCapacityMatrix
    let cap_events = exec_collect(
        &backend,
        CoreCommand::ComputeCapacityMatrix {
            cluster_ids: vec![cid.clone()],
        },
    )
    .await
    .expect("ComputeCapacityMatrix");
    let cap_rows = cap_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::CapacityMatrixReady { rows } => Some(rows),
            _ => None,
        })
        .expect("expected CapacityMatrixReady");
    assert!(
        !cap_rows.is_empty(),
        "expected capacity matrix rows from 2 live k3d nodes"
    );

    // InspectWebhooks + InspectOperators + RunUpgradeReadinessScan
    let wh_events = exec_collect(
        &backend,
        CoreCommand::InspectWebhooks {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("InspectWebhooks");
    assert!(
        wh_events
            .iter()
            .any(|e| matches!(e, CoreEvent::WebhooksReady { .. }))
    );

    let op_events = exec_collect(
        &backend,
        CoreCommand::InspectOperators {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("InspectOperators");
    assert!(
        op_events
            .iter()
            .any(|e| matches!(e, CoreEvent::OperatorsReady { .. }))
    );

    let upg_events = exec_collect(
        &backend,
        CoreCommand::RunUpgradeReadinessScan {
            cluster_id: cid.clone(),
            target_version: "1.36".to_owned(),
        },
    )
    .await
    .expect("RunUpgradeReadinessScan");
    assert!(
        upg_events
            .iter()
            .any(|e| matches!(e, CoreEvent::UpgradeReadinessReady(_)))
    );

    // SaveConfigSnapshot + mutate ConfigMap + SaveConfigSnapshot + DiffConfigSnapshots
    let snap1_events = exec_collect(
        &backend,
        CoreCommand::SaveConfigSnapshot {
            cluster_id: cid.clone(),
            label: "e2e-before".to_owned(),
        },
    )
    .await
    .expect("SaveConfigSnapshot before");
    let snap1 = snap1_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::ConfigSnapshotSaved(m) => Some(m),
            _ => None,
        })
        .expect("expected ConfigSnapshotSaved before");

    exec_collect(
        &backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: format!(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: e2e-snap-diff-cm\n  namespace: {TEST_NS}\ndata:\n  added: snapshot-diff-check\n"
            ),
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml e2e-snap-diff-cm");
    let _ = watch_initial_batch(&backend, &cid, cm_kind.clone(), Some(TEST_NS.to_owned())).await;

    let snap2_events = exec_collect(
        &backend,
        CoreCommand::SaveConfigSnapshot {
            cluster_id: cid.clone(),
            label: "e2e-after".to_owned(),
        },
    )
    .await
    .expect("SaveConfigSnapshot after");
    let snap2 = snap2_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::ConfigSnapshotSaved(m) => Some(m),
            _ => None,
        })
        .expect("expected ConfigSnapshotSaved after");

    let snap_diff_events = exec_collect(
        &backend,
        CoreCommand::DiffConfigSnapshots {
            left_id: snap1.id.clone(),
            right_id: snap2.id.clone(),
        },
    )
    .await
    .expect("DiffConfigSnapshots");
    let snap_diff = snap_diff_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::ConfigSnapshotDiffReady(d) => Some(d),
            _ => None,
        })
        .expect("expected ConfigSnapshotDiffReady");
    assert!(
        !snap_diff.entries.is_empty(),
        "expected non-empty snapshot diff after ConfigMap creation, got {snap_diff:?}"
    );
    eprintln!(
        "[12] Verified SaveConfigSnapshot + DiffConfigSnapshots: {} diff entries",
        snap_diff.entries.len()
    );

    // RunJsonPathQuery
    let jp_events = exec_collect(
        &backend,
        CoreCommand::RunJsonPathQuery {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::pod(),
            namespace: Some(TEST_NS.to_owned()),
            expression: "$.metadata.name".to_owned(),
        },
    )
    .await
    .expect("RunJsonPathQuery");
    let jp = jp_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::JsonPathQueryReady(r) => Some(r),
            _ => None,
        })
        .expect("expected JsonPathQueryReady");
    assert!(
        jp.matched_count > 0,
        "expected JSONPath matches on live pods"
    );

    // SweepAllResources (:all)
    let sweep_events = exec_collect(
        &backend,
        CoreCommand::SweepAllResources {
            filter: SweepAllFilter {
                cluster_ids: vec![cid.clone()],
                namespace: Some(TEST_NS.to_owned()),
                ..SweepAllFilter::default()
            },
        },
    )
    .await
    .expect("SweepAllResources");
    let sweep = sweep_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::SweepAllResourcesReady(r) => Some(r),
            _ => None,
        })
        .expect("expected SweepAllResourcesReady");
    assert!(sweep.scanned_kinds > 0 && !sweep.records.is_empty());
    assert!(
        sweep.records.iter().any(|r| r.key.name == "e2e-config"),
        "expected e2e-config in SweepAllResources"
    );
    assert!(
        sweep.records.iter().any(|r| r.key.name == "widget-alpha"),
        "expected custom resource widget-alpha in SweepAllResources"
    );
    eprintln!(
        "[12] Verified SweepAllResources: scanned_kinds={} records={}",
        sweep.scanned_kinds,
        sweep.records.len()
    );

    // Clean up temporary snapshot diff ConfigMap so test is repeatable
    let snap_cm_key = object_key(&cid, cm_kind.clone(), Some(TEST_NS), "e2e-snap-diff-cm");
    drop(
        exec_collect(
            &backend,
            CoreCommand::DeleteResource {
                key: snap_cm_key,
                force: false,
                confirmation_name: None,
            },
        )
        .await,
    );

    // -------------------------------------------------------------------------
    // 13. Clean RealCoreBackend::shutdown()
    // -------------------------------------------------------------------------
    backend.shutdown().await;
    eprintln!("[13] Clean RealCoreBackend::shutdown() completed — 100% PASS!");
}

async fn http_get_localhost(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to local port-forward");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write HTTP request");
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .expect("read HTTP response");
    String::from_utf8_lossy(&buf).into_owned()
}

/// Extended Live 2-Node `k3d` (`v1.35.5+k3s1`) E2E test covering `F-18`, `F-19`, `F-20.1`–`F-20.8`,
/// and `F-23` capabilities against a real Kubernetes 1.35 cluster.
#[test]
#[ignore = "requires live 2-node k3d cluster; set CLUSTIVO_LIVE_K3D_KUBECONFIG and run with -- --ignored"]
fn live_k3d_f18_f19_f20_f23_e2e() {
    let handle = std::thread::Builder::new()
        .name("live_k3d_f18_f19_f20_f23_e2e".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 * 1024 * 1024)
                .build()
                .expect("build tokio runtime");
            rt.block_on(run_live_k3d_f18_f19_f20_f23_e2e());
        })
        .expect("spawn live_k3d_f18_f19_f20_f23_e2e thread");
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}

async fn run_live_k3d_f18_f19_f20_f23_e2e() {
    let _guard = LIVE_CLUSTER_LOCK.lock().await;
    let cluster_name = live_cluster_name();
    let server_node = live_server_node();
    let busybox_image = live_busybox_image();

    let kubeconfig_path = std::env::var("CLUSTIVO_LIVE_K3D_KUBECONFIG")
        .expect("CLUSTIVO_LIVE_K3D_KUBECONFIG must point to the isolated k3d kubeconfig");
    let kubeconfig_pb = PathBuf::from(&kubeconfig_path);
    assert!(
        kubeconfig_pb.exists(),
        "kubeconfig file does not exist: {}",
        kubeconfig_pb.display()
    );

    let tmp_home = tempfile::tempdir().expect("create temp CLUSTIVO_HOME");
    let paths = StandardPaths::for_home(tmp_home.path().to_path_buf());
    let mut cfg = AppConfig {
        kubeconfig_paths: vec![kubeconfig_path.clone()],
        ..AppConfig::default()
    };
    save_config_atomic(&paths, &cfg).expect("save initial hermetic config");

    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths.clone(), Arc::new(MockKeychainBackend::default()))
            .expect("construct RealCoreBackend"),
    );

    let reload_events = exec_collect(&backend, CoreCommand::ReloadKubeconfigs)
        .await
        .expect("ReloadKubeconfigs");
    let entries = reload_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::CatalogUpdated(entries) => Some(entries),
            _ => None,
        })
        .expect("expected CatalogUpdated");
    let k3d_entry = entries
        .iter()
        .find(|e| e.context_name.contains("k3d"))
        .unwrap_or(&entries[0])
        .clone();
    let cid = k3d_entry.cluster_id.clone();

    cfg.cluster_overrides.insert(
        cid.clone(),
        ClusterUserSettings {
            environment: ClusterEnvironment::Development,
            read_only: false,
            display_name: Some(k3d_entry.display_name.clone()),
            ..ClusterUserSettings::default()
        },
    );
    exec_collect(&backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .expect("SaveConfig writable dev");

    exec_collect(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("ConnectCluster");

    let cm_kind = kind_ref(
        "",
        "v1",
        "ConfigMap",
        "configmaps",
        true,
        ResourceCategory::Config,
    );
    let secret_kind = kind_ref(
        "",
        "v1",
        "Secret",
        "secrets",
        true,
        ResourceCategory::Config,
    );
    let pvc_kind = kind_ref(
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        true,
        ResourceCategory::Storage,
    );
    let event_kind = kind_ref("", "v1", "Event", "events", true, ResourceCategory::Cluster);
    let rs_kind = kind_ref(
        "apps",
        "v1",
        "ReplicaSet",
        "replicasets",
        true,
        ResourceCategory::Workloads,
    );

    let dep_key = object_key(
        &cid,
        ResourceKindRef::deployment(),
        Some(TEST_NS),
        "e2e-http",
    );
    // Ensure e2e-http has a Ready pod (in case `live_k3d_full_stack_e2e` just drained agent-0).
    wait_for_deployment_replicas(&backend, &dep_key, 1, Some(1), Duration::from_secs(60)).await;

    let _nodes = watch_initial_batch(&backend, &cid, ResourceKindRef::node(), None).await;
    let pods = watch_initial_batch(
        &backend,
        &cid,
        ResourceKindRef::pod(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _deps = watch_initial_batch(
        &backend,
        &cid,
        ResourceKindRef::deployment(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _svcs = watch_initial_batch(
        &backend,
        &cid,
        ResourceKindRef::service(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _cms = watch_initial_batch(&backend, &cid, cm_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _secrets = watch_initial_batch(
        &backend,
        &cid,
        secret_kind.clone(),
        Some(TEST_NS.to_owned()),
    )
    .await;
    let _pvcs =
        watch_initial_batch(&backend, &cid, pvc_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _events =
        watch_initial_batch(&backend, &cid, event_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _rs = watch_initial_batch(&backend, &cid, rs_kind.clone(), Some(TEST_NS.to_owned())).await;

    let http_pod = pods
        .iter()
        .find(|p| p.key.name.starts_with("e2e-http-") && p.status_phase == "Running")
        .expect("healthy running e2e-http pod must be present")
        .clone();

    Box::pin(verify_f20_yaml_blame(&backend, &dep_key, &http_pod.key)).await;
    Box::pin(verify_f20_orphan_sweep_and_delete(&backend, &cid, &cm_kind)).await;
    Box::pin(verify_f20_live_pod_resize(
        &backend,
        &cid,
        &server_node,
        &busybox_image,
    ))
    .await;
    Box::pin(verify_f20_waterfall_and_incidents(
        &backend,
        &cid,
        &http_pod.key,
        &event_kind,
    ))
    .await;
    Box::pin(verify_f20_pvc_disk_usage(
        &backend,
        &cid,
        &server_node,
        &busybox_image,
        &pvc_kind,
    ))
    .await;
    Box::pin(verify_f20_search_and_break_glass(
        &backend,
        &paths,
        &cid,
        &k3d_entry.display_name,
        &mut cfg,
        &cm_kind,
    ))
    .await;
    Box::pin(verify_f18_sqlite_error_logs(&backend)).await;
    Box::pin(verify_f19_daemon_pf_survival(
        &backend,
        &paths,
        tmp_home.path(),
        &cid,
    ))
    .await;
    Box::pin(verify_f23_providers_and_template_preview(
        &backend,
        tmp_home.path(),
        &cid,
        &cluster_name,
    ))
    .await;

    backend.shutdown().await;
    eprintln!("[F-18/19/20/23] Live k3d E2E v2 suite completed — 100% PASS!");
}

async fn verify_f20_yaml_blame(
    backend: &RealCoreBackend,
    dep_key: &ObjectKey,
    pod_key: &ObjectKey,
) {
    for target_key in [dep_key, pod_key] {
        let blame_events = exec_collect(
            backend,
            CoreCommand::ComputeYamlBlame {
                key: target_key.clone(),
            },
        )
        .await
        .expect("ComputeYamlBlame");
        let report = blame_events
            .into_iter()
            .find_map(|e| match e {
                CoreEvent::YamlBlameReady(r) => Some(r),
                _ => None,
            })
            .expect("expected YamlBlameReady");
        assert!(
            !report.lines.is_empty(),
            "expected non-empty blame lines for {}",
            target_key.display_qualified()
        );
        assert!(
            !report.managers.is_empty(),
            "expected real K8s managedFields managers for {}, got empty",
            target_key.display_qualified()
        );
        eprintln!(
            "[F-20.1] ComputeYamlBlame {} -> {} lines, {} managers ({:?})",
            target_key.display_qualified(),
            report.lines.len(),
            report.managers.len(),
            report
                .managers
                .iter()
                .map(|m| m.manager.as_str())
                .collect::<Vec<_>>()
        );
    }
}

async fn verify_f20_orphan_sweep_and_delete(
    backend: &Arc<RealCoreBackend>,
    cid: &ClusterId,
    cm_kind: &ResourceKindRef,
) {
    let orphan_cm_name = "orphan-cm-e2e";
    let orphan_cm_yaml = format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {orphan_cm_name}\n  namespace: {TEST_NS}\ndata:\n  marker: orphan-backup-check-v2\n  owner: k3d-e2e-v2\n"
    );
    exec_collect(
        backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: orphan_cm_yaml,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml orphan-cm-e2e");
    let _ = watch_initial_batch(backend, cid, cm_kind.clone(), Some(TEST_NS.to_owned())).await;

    let scan_events = exec_collect(
        backend,
        CoreCommand::ScanOrphanedResources {
            cluster_id: cid.clone(),
            namespace: Some(TEST_NS.to_owned()),
            include_kinds: vec!["ConfigMap".to_owned()],
        },
    )
    .await
    .expect("ScanOrphanedResources");
    let orphan_report = scan_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::OrphanedResourcesReady(r) => Some(r),
            _ => None,
        })
        .expect("expected OrphanedResourcesReady");
    let orphan_entry = orphan_report
        .entries
        .iter()
        .find(|e| e.key.name == orphan_cm_name && e.key.kind.kind == "ConfigMap")
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "expected `{orphan_cm_name}` to be detected as orphan; got: {:?}",
                orphan_report
                    .entries
                    .iter()
                    .map(|e| e.key.display_qualified())
                    .collect::<Vec<_>>()
            )
        });

    let del_events = exec_collect(
        backend,
        CoreCommand::DeleteOrphanedResources {
            cluster_id: cid.clone(),
            keys: vec![orphan_entry.key.clone()],
            confirmation_name: None,
        },
    )
    .await
    .expect("DeleteOrphanedResources");
    let del_res = del_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::OrphanedResourcesDeleted(r) => Some(r),
            _ => None,
        })
        .expect("expected OrphanedResourcesDeleted");
    assert!(
        del_res.failed.is_empty() && del_res.deleted_keys.len() == 1,
        "expected clean single deletion, got {del_res:?}"
    );
    let backup_pb = PathBuf::from(&del_res.backup_bundle_path);
    assert!(
        backup_pb.is_file(),
        "orphan YAML backup bundle missing: {}",
        backup_pb.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup_pb)
            .expect("stat orphan backup")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "orphan YAML backup bundle must have 0o600 permissions, got {mode:o}"
        );
    }
    let backup_text = std::fs::read_to_string(&backup_pb).expect("read orphan backup bundle");
    assert!(
        backup_text.contains(orphan_cm_name) && backup_text.contains("orphan-backup-check-v2"),
        "orphan backup YAML must contain full live ConfigMap data, got:\n{backup_text}"
    );
    let post_del_err = exec_collect(
        backend,
        CoreCommand::FetchResourceFull {
            key: orphan_entry.key.clone(),
            strip_managed_fields: true,
        },
    )
    .await
    .expect_err("orphan-cm-e2e must be deleted from live k3d");
    assert_eq!(post_del_err.kind, ErrorKind::NotFound);
    eprintln!(
        "[F-20.2] Verified orphan scan + 0o600 YAML backup ({}) + live deletion",
        backup_pb.display()
    );
}

async fn verify_f20_live_pod_resize(
    backend: &RealCoreBackend,
    cid: &ClusterId,
    server_node: &str,
    busybox_image: &str,
) {
    let resize_pod_name = "e2e-resize-pod";
    let resize_pod_key = object_key(cid, ResourceKindRef::pod(), Some(TEST_NS), resize_pod_name);
    drop(
        exec_collect(
            backend,
            CoreCommand::DeleteResource {
                key: resize_pod_key.clone(),
                force: true,
                confirmation_name: None,
            },
        )
        .await,
    );
    let resize_pod_yaml = format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: {resize_pod_name}
  namespace: {TEST_NS}
  labels:
    app: e2e-resize
spec:
  nodeName: {server_node}
  restartPolicy: Always
  containers:
    - name: resizer
      image: {busybox_image}
      imagePullPolicy: IfNotPresent
      command: ["/bin/sh", "-c", "exec sleep 3600"]
      resizePolicy:
        - resourceName: cpu
          restartPolicy: NotRequired
        - resourceName: memory
          restartPolicy: NotRequired
      resources:
        requests:
          cpu: "50m"
          memory: "32Mi"
        limits:
          cpu: "100m"
          memory: "64Mi"
"#
    );
    exec_collect(
        backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: resize_pod_yaml,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml e2e-resize-pod");

    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let evs = exec_collect(
            backend,
            CoreCommand::FetchResourceFull {
                key: resize_pod_key.clone(),
                strip_managed_fields: true,
            },
        )
        .await
        .expect("FetchResourceFull e2e-resize-pod");
        if let Some(CoreEvent::ResourceFullLoaded { raw_json, .. }) = evs
            .into_iter()
            .find(|e| matches!(e, CoreEvent::ResourceFullLoaded { .. }))
        {
            let phase = raw_json
                .pointer("/status/phase")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let started = raw_json
                .pointer("/status/containerStatuses/0/started")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if phase == "Running" && started {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < ready_deadline,
            "timed out waiting for e2e-resize-pod to become Running"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let resize_specs = vec![PodContainerResizeSpec {
        container_name: "resizer".to_owned(),
        cpu_request: Some("75m".to_owned()),
        cpu_limit: Some("150m".to_owned()),
        memory_request: Some("32Mi".to_owned()),
        memory_limit: Some("64Mi".to_owned()),
        cpu_restart_policy: ContainerResizePolicy::NotRequired,
        memory_restart_policy: ContainerResizePolicy::NotRequired,
    }];

    let preview_events = exec_collect(
        backend,
        CoreCommand::PreviewResizePodInPlace {
            key: resize_pod_key.clone(),
            container_resizes: resize_specs.clone(),
        },
    )
    .await
    .expect("PreviewResizePodInPlace on K8s 1.35");
    let preview = preview_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::PodResizePreviewReady(p) => Some(p),
            _ => None,
        })
        .expect("expected PodResizePreviewReady");
    assert!(
        preview.supported,
        "K8s 1.35 must support live pods/resize; unsupported_reason={:?}",
        preview.unsupported_reason
    );
    assert!(
        preview.will_restart_containers.is_empty()
            && preview.no_restart_containers.iter().any(|c| c == "resizer"),
        "expected NotRequired restart impact, got restart={:?} no_restart={:?}",
        preview.will_restart_containers,
        preview.no_restart_containers
    );
    assert_ne!(
        preview.before_yaml, preview.after_yaml,
        "expected dry-run=server diff between before_yaml and after_yaml"
    );
    assert!(
        preview.after_yaml.contains("75m") && preview.after_yaml.contains("150m"),
        "expected 75m/150m in after_yaml"
    );

    let apply_resize_events = exec_collect(
        backend,
        CoreCommand::ResizePodInPlace {
            key: resize_pod_key.clone(),
            container_resizes: resize_specs,
            confirmation_name: None,
        },
    )
    .await
    .expect("ResizePodInPlace on K8s 1.35");
    let resize_status = apply_resize_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::PodResizeApplied(s) => Some(s),
            _ => None,
        })
        .expect("expected PodResizeApplied");
    eprintln!("[F-20.5] PodResizeApplied response: {resize_status:?}");

    let resize_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut final_spec_cpu_req = String::new();
    let mut final_spec_cpu_lim = String::new();
    let mut final_restarts: i64 = -1;
    let mut observed_status_cpu = None;
    loop {
        let evs = exec_collect(
            backend,
            CoreCommand::FetchResourceFull {
                key: resize_pod_key.clone(),
                strip_managed_fields: true,
            },
        )
        .await
        .expect("FetchResourceFull resized pod");
        if let Some(CoreEvent::ResourceFullLoaded { raw_json, .. }) = evs
            .into_iter()
            .find(|e| matches!(e, CoreEvent::ResourceFullLoaded { .. }))
        {
            final_spec_cpu_req = raw_json
                .pointer("/spec/containers/0/resources/requests/cpu")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            final_spec_cpu_lim = raw_json
                .pointer("/spec/containers/0/resources/limits/cpu")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            final_restarts = raw_json
                .pointer("/status/containerStatuses/0/restartCount")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(-1);
            observed_status_cpu = raw_json
                .pointer("/status/containerStatuses/0/resources/requests/cpu")
                .or_else(|| raw_json.pointer("/status/containerStatuses/0/allocatedResources/cpu"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            if final_spec_cpu_req == "75m"
                && final_spec_cpu_lim == "150m"
                && observed_status_cpu.as_deref() == Some("75m")
            {
                break;
            }
        }
        if tokio::time::Instant::now() >= resize_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(final_spec_cpu_req, "75m", "spec cpu request must be 75m");
    assert_eq!(final_spec_cpu_lim, "150m", "spec cpu limit must be 150m");
    assert_eq!(
        final_restarts, 0,
        "in-place CPU resize with NotRequired policy must have restartCount == 0"
    );
    eprintln!(
        "[F-20.5] Verified LIVE K8s 1.35 pods/resize: spec=({final_spec_cpu_req}/{final_spec_cpu_lim}), status_cpu={observed_status_cpu:?}, restartCount={final_restarts}"
    );

    drop(
        exec_collect(
            backend,
            CoreCommand::DeleteResource {
                key: resize_pod_key,
                force: false,
                confirmation_name: None,
            },
        )
        .await,
    );
}

async fn verify_f20_waterfall_and_incidents(
    backend: &Arc<RealCoreBackend>,
    cid: &ClusterId,
    http_pod_key: &ObjectKey,
    event_kind: &ResourceKindRef,
) {
    let _ = watch_initial_batch(backend, cid, event_kind.clone(), Some(TEST_NS.to_owned())).await;
    let wf_events = exec_collect(
        backend,
        CoreCommand::ComputePodStartupWaterfall {
            key: http_pod_key.clone(),
        },
    )
    .await
    .expect("ComputePodStartupWaterfall");
    let wf = wf_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::PodStartupWaterfallReady(w) => Some(w),
            _ => None,
        })
        .expect("expected PodStartupWaterfallReady");
    assert!(
        !wf.phases.is_empty(),
        "expected non-empty startup waterfall phases for {}",
        http_pod_key.display_qualified()
    );

    let inc_events = exec_collect(
        backend,
        CoreCommand::BuildIncidents {
            cluster_id: cid.clone(),
            namespace: Some(TEST_NS.to_owned()),
        },
    )
    .await
    .expect("BuildIncidents");
    let incidents = inc_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::IncidentsReady(list) => Some(list),
            _ => None,
        })
        .expect("expected IncidentsReady");
    eprintln!(
        "[F-20.6] Startup waterfall phases={} (total={}ms, ready={}); correlated incidents={}",
        wf.phases.len(),
        wf.total_duration_ms,
        wf.is_ready,
        incidents.len()
    );
}

async fn verify_f20_pvc_disk_usage(
    backend: &Arc<RealCoreBackend>,
    cid: &ClusterId,
    server_node: &str,
    busybox_image: &str,
    pvc_kind: &ResourceKindRef,
) {
    let disk_pvc_yaml = format!(
        r#"apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: e2e-disk-pvc
  namespace: {TEST_NS}
spec:
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 32Mi
"#
    );
    let disk_pod_yaml = format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: e2e-pvc-consumer
  namespace: {TEST_NS}
spec:
  nodeName: {server_node}
  containers:
    - name: writer
      image: {busybox_image}
      imagePullPolicy: IfNotPresent
      command: ["/bin/sh", "-c", "echo clustivo-pvc-data > /data/test.txt && exec sleep 3600"]
      volumeMounts:
        - name: vol
          mountPath: /data
  volumes:
    - name: vol
      persistentVolumeClaim:
        claimName: e2e-disk-pvc
"#
    );
    exec_collect(
        backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: disk_pvc_yaml,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml e2e-disk-pvc");
    exec_collect(
        backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: disk_pod_yaml,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml e2e-pvc-consumer");

    let pvc_pod_key = object_key(
        cid,
        ResourceKindRef::pod(),
        Some(TEST_NS),
        "e2e-pvc-consumer",
    );
    let pvc_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < pvc_deadline {
        if let Ok(evs) = exec_collect(
            backend,
            CoreCommand::FetchResourceFull {
                key: pvc_pod_key.clone(),
                strip_managed_fields: true,
            },
        )
        .await
            && evs.iter().any(|e| {
                matches!(
                    e,
                    CoreEvent::ResourceFullLoaded { raw_json, .. }
                        if raw_json.pointer("/status/phase").and_then(serde_json::Value::as_str) == Some("Running")
                )
            })
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let _ = watch_initial_batch(backend, cid, pvc_kind.clone(), Some(TEST_NS.to_owned())).await;
    let _ = watch_initial_batch(
        backend,
        cid,
        ResourceKindRef::pod(),
        Some(TEST_NS.to_owned()),
    )
    .await;

    let pvc_usage_events = exec_collect(
        backend,
        CoreCommand::ComputePvcDiskUsage {
            cluster_id: cid.clone(),
            namespace: Some(TEST_NS.to_owned()),
        },
    )
    .await
    .expect("ComputePvcDiskUsage");
    let pvc_rows = pvc_usage_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::PvcDiskUsageReady(rows) => Some(rows),
            _ => None,
        })
        .expect("expected PvcDiskUsageReady");
    assert!(
        pvc_rows
            .iter()
            .any(|r| r.pvc_key.name == "e2e-disk-pvc" || r.pvc_key.name == "e2e-pvc"),
        "expected at least one live PVC row in ComputePvcDiskUsage, got {pvc_rows:?}"
    );
    eprintln!(
        "[F-20.7] ComputePvcDiskUsage returned {} row(s): {:?}",
        pvc_rows.len(),
        pvc_rows
            .iter()
            .map(|r| (&r.pvc_key.name, r.capacity_bytes, r.used_bytes))
            .collect::<Vec<_>>()
    );

    drop(
        exec_collect(
            backend,
            CoreCommand::DeleteResource {
                key: pvc_pod_key,
                force: false,
                confirmation_name: None,
            },
        )
        .await,
    );
    drop(
        exec_collect(
            backend,
            CoreCommand::DeleteResource {
                key: object_key(cid, pvc_kind.clone(), Some(TEST_NS), "e2e-disk-pvc"),
                force: false,
                confirmation_name: None,
            },
        )
        .await,
    );
}

async fn verify_f20_search_and_break_glass(
    backend: &RealCoreBackend,
    paths: &StandardPaths,
    cid: &ClusterId,
    display_name: &str,
    cfg: &mut AppConfig,
    cm_kind: &ResourceKindRef,
) {
    let img_search = exec_collect(
        backend,
        CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery {
            expr: "image:busybox".to_owned(),
            cluster_ids: vec![cid.clone()],
            limit: 50,
        }),
    )
    .await
    .expect("GlobalSearchAcrossClusters image:busybox");
    let img_hits = img_search
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::GlobalSearchResults(h) => Some(h),
            _ => None,
        })
        .expect("expected GlobalSearchResults for image:busybox");
    assert!(
        img_hits.iter().any(|h| h.key.kind.kind == "Pod"),
        "expected image:busybox to match live pods, got {img_hits:?}"
    );

    let lbl_search = exec_collect(
        backend,
        CoreCommand::GlobalSearchAcrossClusters(GlobalSearchQuery {
            expr: "label.app=e2e-http".to_owned(),
            cluster_ids: vec![cid.clone()],
            limit: 50,
        }),
    )
    .await
    .expect("GlobalSearchAcrossClusters label.app=e2e-http");
    let lbl_hits = lbl_search
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::GlobalSearchResults(h) => Some(h),
            _ => None,
        })
        .expect("expected GlobalSearchResults for label.app=e2e-http");
    assert!(
        lbl_hits.iter().any(|h| h.key.name.contains("e2e-http")),
        "expected label.app=e2e-http to match e2e-http resources, got {lbl_hits:?}"
    );
    eprintln!(
        "[F-20.8] GlobalSearchAcrossClusters matched {} image hits & {} label hits",
        img_hits.len(),
        lbl_hits.len()
    );

    cfg.global_read_only = false;
    cfg.cluster_overrides.get_mut(cid).unwrap().read_only = true;
    exec_collect(backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .expect("SaveConfig per-cluster read_only=true");

    let bg_cm_yaml = format!(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: e2e-breakglass-cm\n  namespace: {TEST_NS}\ndata:\n  mode: break-glass-unlocked\n"
    );
    let ro_err = exec_collect(
        backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: bg_cm_yaml.clone(),
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect_err("per-cluster read_only must block ApplyYaml");
    assert_eq!(ro_err.kind, ErrorKind::ReadOnlyBlocked);

    let unlock_events = exec_collect(
        backend,
        CoreCommand::UnlockClusterTemporarily {
            cluster_id: cid.clone(),
            confirmation_name: display_name.to_owned(),
            duration: BreakGlassDuration::Minutes15,
            reason: Some("live k3d e2e break-glass drill".to_owned()),
        },
    )
    .await
    .expect("UnlockClusterTemporarily");
    assert!(
        unlock_events
            .iter()
            .any(|e| matches!(e, CoreEvent::BreakGlassStateUpdated(s) if s.len() == 1)),
        "expected active break-glass state after unlock, got {unlock_events:?}"
    );

    exec_collect(
        backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: bg_cm_yaml.clone(),
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect("ApplyYaml must succeed during Break-Glass unlock");

    let relock_events = exec_collect(
        backend,
        CoreCommand::RelockCluster {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("RelockCluster");
    assert!(
        relock_events
            .iter()
            .any(|e| matches!(e, CoreEvent::BreakGlassStateUpdated(s) if s.is_empty())),
        "expected empty break-glass state after relock"
    );

    let relocked_err = exec_collect(
        backend,
        CoreCommand::ApplyYaml {
            cluster_id: cid.clone(),
            yaml: bg_cm_yaml,
            force_conflicts: true,
            confirmation_name: None,
        },
    )
    .await
    .expect_err("RelockCluster must re-block ApplyYaml");
    assert_eq!(relocked_err.kind, ErrorKind::ReadOnlyBlocked);

    let store = LocalStore::open(paths).expect("open LocalStore for audit verification");
    let audit_rows = store
        .list_audit_entries(Some(cid), 100)
        .expect("list_audit_entries");
    assert!(
        audit_rows.iter().any(|a| a.action == "break_glass_unlock"),
        "expected break_glass_unlock in SQLite audit_log: {audit_rows:?}"
    );
    assert!(
        audit_rows.iter().any(|a| a.action == "break_glass_revoke"),
        "expected break_glass_revoke in SQLite audit_log: {audit_rows:?}"
    );

    cfg.global_read_only = true;
    exec_collect(backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .expect("SaveConfig global_read_only=true");
    let global_ro_err = exec_collect(
        backend,
        CoreCommand::UnlockClusterTemporarily {
            cluster_id: cid.clone(),
            confirmation_name: display_name.to_owned(),
            duration: BreakGlassDuration::Minutes15,
            reason: Some("must fail under global_read_only".to_owned()),
        },
    )
    .await
    .expect_err("global_read_only must NEVER be bypassed by UnlockClusterTemporarily");
    assert_eq!(global_ro_err.kind, ErrorKind::ReadOnlyBlocked);

    cfg.global_read_only = false;
    cfg.cluster_overrides.get_mut(cid).unwrap().read_only = false;
    exec_collect(backend, CoreCommand::SaveConfig(Box::new(cfg.clone())))
        .await
        .expect("restore writable dev config");
    drop(
        exec_collect(
            backend,
            CoreCommand::DeleteResource {
                key: object_key(cid, cm_kind.clone(), Some(TEST_NS), "e2e-breakglass-cm"),
                force: false,
                confirmation_name: None,
            },
        )
        .await,
    );
    eprintln!(
        "[F-20.8] Verified Break-Glass unlock/relock + dual SQLite audit_log + global_read_only invariant"
    );
}

async fn verify_f18_sqlite_error_logs(backend: &RealCoreBackend) {
    assert_eq!(LATEST_SCHEMA_VERSION, 3, "SQLite schema must be v3");
    let err_log_events = exec_collect(
        backend,
        CoreCommand::ListAppErrorLogs {
            filter: AppErrorLogFilter::default(),
        },
    )
    .await
    .expect("ListAppErrorLogs");
    assert!(
        err_log_events
            .iter()
            .any(|e| matches!(e, CoreEvent::AppErrorLogsLoaded { .. })),
        "expected AppErrorLogsLoaded event"
    );
    eprintln!("[F-18] Verified SQLite app_error_logs schema v3 and ListAppErrorLogs");
}

#[cfg(unix)]
async fn verify_f19_daemon_pf_survival(
    backend: &Arc<RealCoreBackend>,
    paths: &StandardPaths,
    tmp_dir: &std::path::Path,
    cid: &ClusterId,
) {
    let sock_dir = tmp_dir.join("daemon-run");
    std::fs::create_dir_all(&sock_dir).expect("create daemon socket dir");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0o700 daemon socket dir");
    }
    let sock_path = sock_dir.join("live-pf-daemon.sock");
    let endpoint =
        DaemonEndpoint::from_override(&sock_path.to_string_lossy()).expect("daemon endpoint");
    let server_cfg =
        DaemonServerConfig::new(endpoint.clone()).with_pid_path(paths.daemon_pid_path());
    let server = DaemonServer::bind(server_cfg, Arc::clone(backend))
        .await
        .expect("bind live DaemonServer");
    let daemon_shutdown = server.shutdown_token();
    let server_task = tokio::spawn(async move { server.serve().await });

    let client1 = connect_existing(&endpoint, DaemonClientKind::Gui)
        .await
        .expect("connect client1 to live DaemonServer");
    let pf_id = PortForwardId::new("live-daemon-pf-survival");
    let (pf_tx, mut pf_rx) = mpsc::channel(64);
    client1
        .execute(
            CoreCommand::StartPortForward(PortForwardSpec {
                id: pf_id.clone(),
                cluster_id: cid.clone(),
                namespace: TEST_NS.to_owned(),
                target: PortForwardTarget::Service {
                    name: "e2e-http".to_owned(),
                    service_port: 80,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 0,
                allow_non_loopback: false,
                friendly_alias: Some("daemon-survival".to_owned()),
                auto_reconnect: false,
            }),
            pf_tx,
            CancellationToken::new(),
        )
        .await
        .expect("client1 StartPortForward");

    let mut bound_port = None;
    let pf_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < pf_deadline {
        if let Ok(Some(CoreEvent::PortForwardUpdated(status))) =
            tokio::time::timeout(Duration::from_secs(3), pf_rx.recv()).await
            && status.spec.id == pf_id
            && matches!(status.state, PortForwardState::Active)
            && status.bound_local_port > 0
        {
            bound_port = Some(status.bound_local_port);
            break;
        }
    }
    let local_port = bound_port.expect("daemon port-forward must become Active");
    let resp_before = http_get_localhost(local_port, "/").await;
    assert!(
        resp_before.contains("200 OK") && resp_before.contains("CLUSTIVO_K3D_HTTP_OK"),
        "expected 200 OK before client1 disconnect, got:\n{resp_before}"
    );

    client1.shutdown().await;
    drop(client1);

    let resp_after_disconnect = http_get_localhost(local_port, "/").await;
    assert!(
        resp_after_disconnect.contains("200 OK")
            && resp_after_disconnect.contains("CLUSTIVO_K3D_HTTP_OK"),
        "port-forward must survive client1 disconnect, got:\n{resp_after_disconnect}"
    );

    let client2 = connect_existing(&endpoint, DaemonClientKind::Cli)
        .await
        .expect("connect client2 after client1 disconnect");
    let dstatus = client2
        .daemon_status()
        .await
        .expect("client2 daemon_status");
    assert!(
        dstatus.active_port_forwards >= 1,
        "daemon must still track active port-forward after client1 disconnect: {dstatus:?}"
    );

    let (stop_tx, _stop_rx) = mpsc::channel(16);
    client2
        .execute(
            CoreCommand::StopPortForward { id: pf_id },
            stop_tx,
            CancellationToken::new(),
        )
        .await
        .expect("client2 StopPortForward");
    client2.shutdown().await;
    daemon_shutdown.cancel();
    drop(tokio::time::timeout(Duration::from_secs(10), server_task).await);
    eprintln!(
        "[F-19] Verified live DaemonServer port-forward survival (127.0.0.1:{local_port}) across client disconnect & reconnect!"
    );
}

#[cfg(not(unix))]
async fn verify_f19_daemon_pf_survival(
    _backend: &Arc<RealCoreBackend>,
    _paths: &StandardPaths,
    _tmp_dir: &std::path::Path,
    _cid: &ClusterId,
) {
}

async fn verify_f23_providers_and_template_preview(
    backend: &RealCoreBackend,
    tmp_dir: &std::path::Path,
    cid: &ClusterId,
    cluster_name: &str,
) {
    let probe_events = exec_collect(backend, CoreCommand::ProbeLocalClusterProviders)
        .await
        .expect("ProbeLocalClusterProviders");
    let providers = probe_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::LocalClusterProvidersReady(p) => Some(p),
            _ => None,
        })
        .expect("expected LocalClusterProvidersReady");
    let k3d_provider = providers
        .iter()
        .find(|p| p.provider == LocalClusterProvider::K3d)
        .expect("k3d provider entry present");
    assert!(
        k3d_provider.available,
        "k3d CLI must be detected as available: {k3d_provider:?}"
    );
    assert!(
        k3d_provider
            .existing_clusters
            .iter()
            .any(|name| name == cluster_name),
        "expected k3d provider to list live cluster `{cluster_name}`, got {:?}",
        k3d_provider.existing_clusters
    );
    eprintln!(
        "[F-23.5] ProbeLocalClusterProviders detected k3d {:?} with clusters {:?}",
        k3d_provider.version, k3d_provider.existing_clusters
    );

    let chart_dir = tmp_dir.join("preview-helm-chart");
    std::fs::create_dir_all(chart_dir.join("templates")).expect("create chart templates dir");
    std::fs::write(
        chart_dir.join("Chart.yaml"),
        "apiVersion: v2\nname: preview-demo\nversion: 0.1.0\ntype: application\n",
    )
    .expect("write Chart.yaml");
    std::fs::write(
        chart_dir.join("values.yaml"),
        "imageTag: latest\nreplicas: 1\n",
    )
    .expect("write values.yaml");
    std::fs::write(
        chart_dir.join("templates/deployment.yaml"),
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-web
  namespace: {{ .Release.Namespace }}
spec:
  replicas: {{ .Values.replicas }}
  selector:
    matchLabels:
      app: preview-web
  template:
    metadata:
      labels:
        app: preview-web
    spec:
      containers:
        - name: web
          image: nginx:{{ .Values.imageTag }}
"#,
    )
    .expect("write templates/deployment.yaml");

    let preview_events = exec_collect(
        backend,
        CoreCommand::RenderTemplatePreview(TemplatePreviewRequest {
            local_path: chart_dir.to_string_lossy().into_owned(),
            cluster_id: Some(cid.clone()),
            namespace: Some(TEST_NS.to_owned()),
            release_name: Some("preview-e2e".to_owned()),
            diff_against_live: true,
            ..TemplatePreviewRequest::default()
        }),
    )
    .await
    .expect("RenderTemplatePreview live helm template");
    let tpl_report = preview_events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::TemplatePreviewReady(r) => Some(r),
            _ => None,
        })
        .expect("expected TemplatePreviewReady");
    assert_eq!(tpl_report.source_kind, LocalManifestSourceKind::HelmChart);
    assert!(
        !tpl_report.documents.is_empty(),
        "expected rendered Helm manifests, got empty"
    );
    assert!(
        !tpl_report.diagnostics.is_empty(),
        "expected static lint_rendered_manifests diagnostics (e.g. :latest tag / missing limits), got empty"
    );
    eprintln!(
        "[F-23.10] RenderTemplatePreview rendered {} doc(s) with {} lint diagnostic(s)",
        tpl_report.documents.len(),
        tpl_report.diagnostics.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires live k3d cluster with v0.1.3/v0.2.0 CRDs; set CLUSTIVO_LIVE_K3D_KUBECONFIG and run with -- --ignored"]
async fn live_k3d_v013_and_v020_smoke() {
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
    let kubeconfig_path = std::env::var("CLUSTIVO_LIVE_K3D_KUBECONFIG")
        .expect("CLUSTIVO_LIVE_K3D_KUBECONFIG must point to the isolated k3d kubeconfig");
    let home = tempfile::tempdir().expect("temp home");
    let slice_dir = home.path().join("sliced-gitops");
    let paths = StandardPaths::for_home(home.path().to_path_buf());
    let cfg = AppConfig {
        kubeconfig_paths: vec![kubeconfig_path],
        ..AppConfig::default()
    };
    let backend = Arc::new(
        RealCoreBackend::new_with_paths(paths, Arc::new(MockKeychainBackend::new()))
            .expect("RealCoreBackend init"),
    );
    let _ = exec_collect(&backend, CoreCommand::SaveConfig(Box::new(cfg)))
        .await
        .expect("SaveConfig");

    let catalog = exec_collect(&backend, CoreCommand::ReloadKubeconfigs)
        .await
        .expect("ReloadKubeconfigs");
    let entry = catalog
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::CatalogUpdated(list) => list.into_iter().next(),
            _ => None,
        })
        .expect("expected live k3d catalog entry");
    let cid = entry.cluster_id;

    let connect_events = exec_collect(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("ConnectCluster");
    let modules = connect_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::EcosystemModulesDetected { modules, .. } => Some(*modules),
            _ => None,
        })
        .expect("expected EcosystemModulesDetected on connect");
    assert!(modules.argo_cd, "expected argo_cd CRD detected live");
    assert!(modules.flux_cd, "expected flux_cd CRD detected live");
    assert!(
        modules.external_secrets,
        "expected external_secrets CRD detected live"
    );
    assert!(modules.keda, "expected keda CRD detected live");

    // Watch Pods across cluster in the background (streaming informer never returns on its own!)
    let watch_cancel = CancellationToken::new();
    let watch_backend = Arc::clone(&backend);
    let watch_cid = cid.clone();
    let watch_tok = watch_cancel.clone();
    let (watch_tx, _watch_rx) = mpsc::channel(256);
    let watch_task = tokio::spawn(async move {
        drop(
            watch_backend
                .execute(
                    CoreCommand::WatchResourceKind {
                        cluster_ids: vec![watch_cid],
                        kind: ResourceKindRef::pod(),
                        namespace: None,
                        namespaces: Vec::new(),
                    },
                    watch_tx,
                    watch_tok,
                )
                .await,
        );
    });
    // Allow informer initial sync briefly
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut img_rep = None;
    while tokio::time::Instant::now() < deadline {
        let evs = exec_collect(
            &backend,
            CoreCommand::BuildImageInventory {
                cluster_id: cid.clone(),
                namespace: None,
            },
        )
        .await
        .expect("BuildImageInventory");
        if let Some(r) = evs.into_iter().find_map(|e| match e {
            CoreEvent::ImageInventoryReady(r) => Some(r),
            _ => None,
        }) && r.images.iter().any(|i| i.repository.contains("busybox"))
        {
            img_rep = Some(r);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let img_rep = img_rep.expect("expected live busybox image in ImageInventoryReady");
    assert!(img_rep.unique_images >= 1);
    assert!(img_rep.mutable_tag_count >= 1 || img_rep.skewed_repo_count >= 1);
    eprintln!(
        "[v0.2.0] ImageInventory: unique={} mutable={} skew={}",
        img_rep.unique_images, img_rep.mutable_tag_count, img_rep.skewed_repo_count
    );

    // v0.1.3 dashboards
    for (cmd, name) in [
        (
            CoreCommand::InspectAutoScaling {
                cluster_id: cid.clone(),
                namespace: None,
            },
            "AutoScaling",
        ),
        (
            CoreCommand::InspectDeviceResources {
                cluster_id: cid.clone(),
                namespace: None,
            },
            "DeviceResources",
        ),
        (
            CoreCommand::InspectArgoCd {
                cluster_id: cid.clone(),
                namespace: None,
            },
            "ArgoCd",
        ),
        (
            CoreCommand::InspectFluxCd {
                cluster_id: cid.clone(),
                namespace: None,
            },
            "FluxCd",
        ),
        (
            CoreCommand::InspectExternalSecrets {
                cluster_id: cid.clone(),
                namespace: None,
            },
            "ExternalSecrets",
        ),
    ] {
        let res = exec_collect(&backend, cmd).await;
        assert!(res.is_ok(), "{name} failed: {res:?}");
        eprintln!("[v0.1.3] {name} OK ({} events)", res.unwrap().len());
    }

    // v0.2.0 Compliance (all 3 frameworks) + Stranded Capacity + AI Workloads + Operators + Slice
    for fw in clustivo_types::ComplianceFramework::ALL {
        let evs = exec_collect(
            &backend,
            CoreCommand::RunComplianceScorecard {
                cluster_id: cid.clone(),
                framework: fw,
                namespace: None,
            },
        )
        .await
        .expect("RunComplianceScorecard");
        let card = evs
            .into_iter()
            .find_map(|e| match e {
                CoreEvent::ComplianceScorecardReady(c) => Some(c),
                _ => None,
            })
            .expect("expected ComplianceScorecardReady");
        assert!(card.total_controls >= 10);
        assert!(card.sarif_json.is_some());
        eprintln!(
            "[v0.2.0] Compliance {:?}: score={:.1}% controls={}",
            fw, card.score_percent, card.total_controls
        );
    }

    let stranded = exec_collect(
        &backend,
        CoreCommand::AnalyzeStrandedCapacity {
            cluster_id: cid.clone(),
            namespace: None,
        },
    )
    .await
    .expect("AnalyzeStrandedCapacity");
    assert!(
        stranded
            .iter()
            .any(|e| matches!(e, CoreEvent::StrandedCapacityReady(_)))
    );

    let ai = exec_collect(
        &backend,
        CoreCommand::InspectAiWorkloads {
            cluster_id: cid.clone(),
            namespace: None,
        },
    )
    .await
    .expect("InspectAiWorkloads");
    assert!(
        ai.iter()
            .any(|e| matches!(e, CoreEvent::AiWorkloadsReportReady(_)))
    );

    let ops = exec_collect(
        &backend,
        CoreCommand::InspectOperators {
            cluster_id: cid.clone(),
        },
    )
    .await
    .expect("InspectOperators");
    let ops_summary = ops
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::OperatorsReady { summaries, .. } => Some(summaries),
            _ => None,
        })
        .expect("expected OperatorsReady");
    assert!(
        ops_summary.iter().any(|s| {
            s.operator == clustivo_types::OperatorKind::Keda && s.total_resources >= 1
        })
    );
    assert!(ops_summary.iter().any(|s| {
        s.operator == clustivo_types::OperatorKind::ExternalSecrets && s.total_resources >= 1
    }));
    assert!(
        ops_summary.iter().any(|s| {
            s.operator == clustivo_types::OperatorKind::Velero && s.total_resources >= 1
        })
    );
    assert!(ops_summary.iter().any(|s| {
        s.operator == clustivo_types::OperatorKind::Flagger && s.total_resources >= 1
    }));
    assert!(ops_summary.iter().any(|s| {
        s.operator == clustivo_types::OperatorKind::KubeRay && s.total_resources >= 1
    }));
    eprintln!(
        "[v0.2.0] InspectOperators detected {} operator families live",
        ops_summary.len()
    );

    let kwok_mode = std::env::var("CLUSTIVO_KWOK_MODE").is_ok_and(|v| v == "1");
    let slice_ns = if kwok_mode {
        "clustivo-kwok-a"
    } else {
        "clustivo-e2e-a"
    };
    let sliced = exec_collect(
        &backend,
        CoreCommand::ExportSlicedGitOpsDirectory {
            cluster_id: cid.clone(),
            namespace: Some(slice_ns.to_owned()),
            output_dir: slice_dir.to_string_lossy().into_owned(),
        },
    )
    .await
    .expect("ExportSlicedGitOpsDirectory");
    let slice_res = sliced
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::SlicedGitOpsExported(r) => Some(r),
            _ => None,
        })
        .expect("expected SlicedGitOpsExported");
    assert!(slice_res.files_written >= 1);
    eprintln!(
        "[v0.2.0] ExportSlicedGitOpsDirectory wrote {} file(s)",
        slice_res.files_written
    );

    if !kwok_mode {
        // Multi-namespace live log streaming (F-07.1; requires real kubelet)
        let log_evs = exec_collect(
            &backend,
            CoreCommand::StartLogStream(Box::new(LogStreamSpec {
                stream_id: LogStreamId::new("k3d-multi-ns"),
                cluster_id: cid,
                namespace: "clustivo-e2e-a".to_owned(),
                target: LogTarget::LabelSelector("app in (e2e-a,e2e-b)".to_owned()),
                follow: false,
                previous: false,
                timestamps: false,
                tail_lines: Some(20),
                since_seconds: None,
                max_concurrent_streams: 4,
                include_init_containers: false,
                watch_rollout: false,
                additional_namespaces: vec!["clustivo-e2e-b".to_owned()],
                additional_cluster_ids: Vec::new(),
            })),
        )
        .await
        .expect("multi-ns StartLogStream");
        let log_text: String = log_evs
            .iter()
            .filter_map(|e| match e {
                CoreEvent::LogChunkReceived(c) => Some(
                    c.lines
                        .iter()
                        .map(|l| l.plain_text.as_str())
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            log_text.contains("CLUSTIVO_NS_A_OK"),
            "expected ns-a log line, got `{log_text}`"
        );
        eprintln!("[F-07.1] multi-ns StartLogStream captured `{log_text}`");
    } else {
        eprintln!("[KWOK] skipping kubelet-only StartLogStream assertion");
    }

    watch_cancel.cancel();
    drop(watch_task.await);
}

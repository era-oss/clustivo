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

use clustivo_core::{CoreBackend, RealCoreBackend};
use clustivo_platform::{MockKeychainBackend, StandardPaths, save_config_atomic};
use clustivo_types::{
    AppConfig, ClusterConnectionState, ClusterEnvironment, ClusterId, ClusterUserSettings,
    CoreCommand, CoreEvent, DrainOptions, ErrorKind, ExportFormat, LocalDevClusterKind,
    LogStreamId, LogStreamSpec, LogTarget, ObjectKey, PortForwardId, PortForwardSpec,
    PortForwardState, PortForwardTarget, ResourceCategory, ResourceKindRef, ResourceRecord,
    ResourceUid, SecretPatchEntry, SweepAllFilter, TerminalSessionId, TerminalSize, TerminalTarget,
    TopologyLayoutKind, VtGridSnapshot,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const TEST_NS: &str = "clustivo-e2e";
const AGENT_NODE: &str = "k3d-clustivo-e2e-agent-0";
const SERVER_NODE: &str = "k3d-clustivo-e2e-server-0";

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
    for row in &snapshot.rows {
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

#[tokio::test]
#[ignore = "requires live 2-node k3d cluster; set CLUSTIVO_LIVE_K3D_KUBECONFIG and run with -- --ignored"]
async fn live_k3d_full_stack_e2e() {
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
    exec_collect(&backend, CoreCommand::SaveConfig(cfg.clone()))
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
        nodes.iter().any(|n| n.key.name == SERVER_NODE)
            && nodes.iter().any(|n| n.key.name == AGENT_NODE),
        "expected both {SERVER_NODE} and {AGENT_NODE}, got {:?}",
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
            left: left_cm.clone(),
            right: right_cm.clone(),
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
    exec_collect(&backend, CoreCommand::SaveConfig(cfg.clone()))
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
    exec_collect(&backend, CoreCommand::SaveConfig(cfg.clone()))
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
        CoreCommand::StartLogStream(LogStreamSpec {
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
        }),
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
                    .map(|l| l.raw_text.as_str())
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
        CoreCommand::StartLogStream(LogStreamSpec {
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
        }),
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
                    .map(|l| l.raw_text.as_str())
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
        CoreCommand::StartLogStream(LogStreamSpec {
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
        }),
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
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: e2e-delete-target\n  namespace: {TEST_NS}\nspec:\n  nodeName: {SERVER_NODE}\n  containers:\n    - name: sleeper\n      image: busybox:1.36\n      command: [\"/bin/sh\", \"-c\", \"exec sleep 300\"]\n"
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

    // Cordon -> Drain -> Uncordon on the AGENT node (k3d-clustivo-e2e-agent-0)
    exec_collect(
        &backend,
        CoreCommand::CordonNode {
            cluster_id: cid.clone(),
            node_name: AGENT_NODE.to_owned(),
        },
    )
    .await
    .expect("CordonNode agent");

    let agent_key = object_key(&cid, ResourceKindRef::node(), None, AGENT_NODE);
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
        "expected {AGENT_NODE} spec.unschedulable=true after cordon"
    );

    let drain_events = exec_collect(
        &backend,
        CoreCommand::DrainNode {
            cluster_id: cid.clone(),
            node_name: AGENT_NODE.to_owned(),
            options: DrainOptions {
                grace_period_seconds: Some(5),
                ignore_daemonsets: true,
                delete_emptydir_data: true,
                cordon_first: true,
                dry_run: false,
            },
            confirmation_name: Some(AGENT_NODE.to_owned()),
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
            node_name: AGENT_NODE.to_owned(),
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
        "expected {AGENT_NODE} schedulable after uncordon"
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

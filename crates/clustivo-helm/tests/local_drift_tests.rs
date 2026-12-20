//! Unit and subprocess integration tests for `clustivo_helm::local_drift` (`F-06.9`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use clustivo_helm::{
    HelmCliError, LocalDriftOptions, build_kustomize_build_args, compute_local_drift,
    diff_local_directory_against_cluster, parse_yaml_documents, strip_volatile_manifest_fields,
};
use clustivo_types::{LocalDriftStatus, LocalManifestSourceKind};
use serde_json::json;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "clustivo-local-drift-{label}-{}-{id}",
            std::process::id()
        ));
        drop(std::fs::remove_dir_all(&dir));
        if let Err(err) = std::fs::create_dir_all(&dir) {
            panic!("create temp dir failed: {err}");
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

#[cfg(unix)]
fn write_mock_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    let content = format!("#!/bin/sh\n{body}\n");
    if let Err(err) = std::fs::write(&path, content) {
        panic!("write mock script failed: {err}");
    }
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(err) => panic!("stat script failed: {err}"),
    };
    let mut perms = meta.permissions();
    perms.set_mode(0o755);
    if let Err(err) = std::fs::set_permissions(&path, perms) {
        panic!("chmod script failed: {err}");
    }
    path
}

#[test]
fn parse_yaml_documents_handles_multidoc_comments_and_lists() {
    let yaml = r#"
# leading comment
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg-a
data:
  k: v
---
# empty doc with comments only
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Service
    metadata:
      name: svc-1
  - apiVersion: v1
    kind: Service
    metadata:
      name: svc-2
"#;
    let docs = parse_yaml_documents(yaml).expect("parse yaml docs");
    assert_eq!(docs.len(), 3);
    assert_eq!(docs[0]["metadata"]["name"], "cfg-a");
    assert_eq!(docs[1]["metadata"]["name"], "svc-1");
    assert_eq!(docs[2]["metadata"]["name"], "svc-2");
}

#[test]
fn strip_volatile_fields_clears_noise_and_preserves_headless_cluster_ip() {
    let svc = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": "web",
            "namespace": "default",
            "uid": "1234",
            "resourceVersion": "999",
            "generation": 2,
            "creationTimestamp": "2026-01-01T00:00:00Z",
            "managedFields": [{"manager": "kubectl"}],
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": "{}",
                "keep": "yes"
            }
        },
        "spec": {
            "clusterIP": "10.96.0.42",
            "clusterIPs": ["10.96.0.42"],
            "ports": [{ "port": 80 }]
        },
        "status": { "loadBalancer": {} }
    });
    let stripped = strip_volatile_manifest_fields(&svc);
    assert!(stripped.get("status").is_none());
    assert!(stripped.pointer("/metadata/uid").is_none());
    assert!(stripped.pointer("/metadata/resourceVersion").is_none());
    assert!(stripped.pointer("/metadata/managedFields").is_none());
    assert!(
        stripped
            .pointer("/metadata/annotations/kubectl.kubernetes.io~1last-applied-configuration")
            .is_none()
    );
    assert_eq!(
        stripped.pointer("/metadata/annotations/keep"),
        Some(&json!("yes"))
    );
    assert!(stripped.pointer("/spec/clusterIP").is_none());
    assert!(stripped.pointer("/spec/clusterIPs").is_none());

    let headless = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "name": "db-headless" },
        "spec": { "clusterIP": "None" }
    });
    let headless_stripped = strip_volatile_manifest_fields(&headless);
    assert_eq!(
        headless_stripped.pointer("/spec/clusterIP"),
        Some(&json!("None"))
    );
}

#[test]
fn compute_local_drift_classifies_all_states_and_emits_unified_diff() {
    let local_docs = vec![
        (
            "01-sync.yaml".to_owned(),
            r#"
apiVersion: v1
kind: ConfigMap
data:
  mode: prod
metadata:
  name: synced-cm
"#
            .to_owned(),
        ),
        (
            "02-drift.yaml".to_owned(),
            r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  replicas: 4
"#
            .to_owned(),
        ),
        (
            "03-local.yaml".to_owned(),
            r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: viewer-extra
rules: []
"#
            .to_owned(),
        ),
        ("04-bad.yaml".to_owned(), "kind: [unclosed".to_owned()),
    ];

    let live = vec![
        // Different key ordering + volatile metadata -> MUST still be InSync
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "synced-cm",
                "namespace": "payments",
                "resourceVersion": "42",
                "uid": "u-1"
            },
            "data": { "mode": "prod" }
        }),
        // Replicas differ -> Drifted
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "api",
                "namespace": "payments",
                "generation": 7
            },
            "spec": { "replicas": 2 },
            "status": { "readyReplicas": 2 }
        }),
        // Only in live cluster -> ClusterOnly
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "orphan-cm",
                "namespace": "payments"
            },
            "data": { "a": "1" }
        }),
    ];

    let entries = compute_local_drift(
        LocalManifestSourceKind::RawYaml,
        &local_docs,
        &live,
        Some("payments"),
        true,
    );
    assert_eq!(entries.len(), 5);

    let synced = entries
        .iter()
        .find(|e| e.name == "synced-cm")
        .expect("synced");
    assert_eq!(synced.status, LocalDriftStatus::InSync);

    let drifted = entries.iter().find(|e| e.name == "api").expect("drifted");
    assert_eq!(drifted.status, LocalDriftStatus::Drifted);
    assert!(drifted.summary.contains("-  replicas: 2"));
    assert!(drifted.summary.contains("+  replicas: 4"));

    // ClusterRole must NOT inherit default_namespace "payments"
    let local_only = entries
        .iter()
        .find(|e| e.name == "viewer-extra")
        .expect("local only");
    assert_eq!(local_only.status, LocalDriftStatus::LocalOnly);
    assert_eq!(local_only.namespace, None);

    let cluster_only = entries
        .iter()
        .find(|e| e.name == "orphan-cm")
        .expect("cluster only");
    assert_eq!(cluster_only.status, LocalDriftStatus::ClusterOnly);

    let parse_err = entries
        .iter()
        .find(|e| e.status == LocalDriftStatus::ParseError)
        .expect("parse error");
    assert_eq!(parse_err.source_file, "04-bad.yaml");
}

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => panic!("tokio runtime failed: {err}"),
    };
    rt.block_on(fut)
}

#[test]
fn plain_yaml_directory_drift_and_path_validation() {
    let dir = TempDir::new("plain");
    std::fs::write(
        dir.path().join("app.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-1\n  namespace: default\ndata:\n  v: \"2\"\n",
    )
    .expect("write yaml");

    let live = vec![json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "cm-1", "namespace": "default" },
        "data": { "v": "1" }
    })];

    block_on(async {
        let report =
            diff_local_directory_against_cluster(dir.path(), &live, &LocalDriftOptions::default())
                .await
                .expect("plain yaml drift report");
        assert_eq!(report.source_kind, LocalManifestSourceKind::RawYaml);
        assert_eq!(report.drifted_count, 1);
        assert_eq!(report.in_sync_count, 0);

        // Path safety checks
        let err_empty =
            diff_local_directory_against_cluster(Path::new(""), &[], &LocalDriftOptions::default())
                .await
                .expect_err("empty path must fail");
        assert!(matches!(err_empty, HelmCliError::Io { .. }));

        let err_missing = diff_local_directory_against_cluster(
            &dir.path().join("does-not-exist"),
            &[],
            &LocalDriftOptions::default(),
        )
        .await
        .expect_err("missing path must fail");
        assert!(matches!(err_missing, HelmCliError::Io { .. }));

        let err_file = diff_local_directory_against_cluster(
            &dir.path().join("app.yaml"),
            &[],
            &LocalDriftOptions::default(),
        )
        .await
        .expect_err("file path must fail");
        assert!(matches!(err_file, HelmCliError::Io { .. }));

        let err_nul = diff_local_directory_against_cluster(
            Path::new("bad\0path"),
            &[],
            &LocalDriftOptions::default(),
        )
        .await
        .expect_err("nul path must fail");
        assert!(matches!(err_nul, HelmCliError::Io { .. }));
    });
}

#[test]
fn missing_tool_returns_not_installed_error() {
    let helm_dir = TempDir::new("helm-missing");
    std::fs::write(
        helm_dir.path().join("Chart.yaml"),
        "apiVersion: v2\nname: demo\nversion: 0.1.0\n",
    )
    .expect("write Chart.yaml");
    let opts = LocalDriftOptions {
        helm_binary: PathBuf::from("clustivo-nonexistent-helm-binary-xyz"),
        ..LocalDriftOptions::default()
    };

    let kust_dir = TempDir::new("kust-missing");
    std::fs::write(
        kust_dir.path().join("kustomization.yaml"),
        "resources: []\n",
    )
    .expect("write kustomization.yaml");
    let kust_opts = LocalDriftOptions {
        kustomize_binary: Some(PathBuf::from("clustivo-nonexistent-kustomize-binary-xyz")),
        ..LocalDriftOptions::default()
    };

    block_on(async {
        let err = diff_local_directory_against_cluster(helm_dir.path(), &[], &opts)
            .await
            .expect_err("missing helm must fail");
        assert!(matches!(err, HelmCliError::NotInstalled { .. }));

        let err_k = diff_local_directory_against_cluster(kust_dir.path(), &[], &kust_opts)
            .await
            .expect_err("missing kustomize must fail");
        assert!(matches!(err_k, HelmCliError::NotInstalled { .. }));
    });
}

#[test]
fn build_kustomize_build_args_preserves_spaces_without_shell_quoting() {
    let p = Path::new("/tmp/my overlay/$(id)");
    let args = build_kustomize_build_args(p);
    assert_eq!(args, vec!["build", "--", "/tmp/my overlay/$(id)"]);

    let dash = Path::new("--enable-helm");
    assert_eq!(
        build_kustomize_build_args(dash),
        vec!["build", "--", "--enable-helm"]
    );
}

#[cfg(unix)]
#[test]
fn kustomize_and_helm_render_via_mock_binaries_with_spaces() {
    let root = TempDir::new("mock-render");
    let kust_dir = root.path().join("my kustomize overlay");
    std::fs::create_dir_all(&kust_dir).expect("create overlay");
    std::fs::write(kust_dir.join("kustomization.yaml"), "resources: []\n")
        .expect("write kustomization");

    let mock_kustomize = write_mock_script(
        root.path(),
        "mock-kustomize",
        r#"printf "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: from-kustomize\n  namespace: prod\ndata:\n  env: prod\n""#,
    );

    let live = vec![json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "from-kustomize", "namespace": "prod" },
        "data": { "env": "prod" }
    })];

    let helm_dir = root.path().join("my helm chart");
    std::fs::create_dir_all(&helm_dir).expect("create chart");
    std::fs::write(
        helm_dir.join("Chart.yaml"),
        "apiVersion: v2\nname: demo\nversion: 0.1.0\n",
    )
    .expect("write chart");

    let mock_helm = write_mock_script(
        root.path(),
        "mock-helm",
        r#"printf "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: from-helm\n  namespace: prod\ndata:\n  ver: \"2\"\n""#,
    );

    block_on(async {
        let report = diff_local_directory_against_cluster(
            &kust_dir,
            &live,
            &LocalDriftOptions {
                kustomize_binary: Some(mock_kustomize),
                ..LocalDriftOptions::default()
            },
        )
        .await
        .expect("kustomize drift");
        assert_eq!(report.source_kind, LocalManifestSourceKind::Kustomize);
        assert_eq!(report.in_sync_count, 1);

        let helm_report = diff_local_directory_against_cluster(
            &helm_dir,
            &live,
            &LocalDriftOptions {
                helm_binary: mock_helm,
                release_name: "demo".to_owned(),
                ..LocalDriftOptions::default()
            },
        )
        .await
        .expect("helm drift");
        assert_eq!(helm_report.source_kind, LocalManifestSourceKind::HelmChart);
        assert_eq!(helm_report.local_only_count, 1);
        assert_eq!(helm_report.cluster_only_count, 1);
    });
}

#[cfg(unix)]
#[test]
fn helm_cli_timeout_aborts_pipe_readers_even_when_grandchild_holds_fds() {
    use std::time::{Duration, Instant};

    let root = TempDir::new("helm-timeout-grandchild");
    let mock_helm = write_mock_script(
        root.path(),
        "mock-helm-grandchild",
        // Spawn a background grandchild inheriting stdout/stderr, then exit immediately so
        // `child.wait()` succeeds while `stdout_task` / `stderr_task` stay blocked until timeout.
        "(sleep 10) &\nexit 0",
    );

    let cli =
        clustivo_helm::HelmCli::with_binary(&mock_helm).with_timeout(Duration::from_millis(80));

    let started = Instant::now();
    block_on(async {
        let err = cli
            .version()
            .await
            .expect_err("command whose grandchild keeps pipes open must time out cleanly");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    });
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "helm timeout hung for {:?}",
        started.elapsed()
    );
}

#[test]
fn local_drift_handles_api_version_migration_live_lists_cluster_crds_and_headless_services() {
    let local_docs = vec![
        // 1. API version migration: autoscaling/v2beta2 local vs autoscaling/v2 live
        (
            "hpa.yaml".to_owned(),
            r#"
apiVersion: autoscaling/v2beta2
kind: HorizontalPodAutoscaler
metadata:
  name: api-hpa
spec:
  maxReplicas: 10
"#
            .to_owned(),
        ),
        // 2. Cluster-scoped GatewayClass & custom cluster-scoped CRD with default_namespace = Some("prod")
        (
            "gateway-class.yaml".to_owned(),
            r#"
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: corp-gw
spec:
  controllerName: example.io/gw-controller
---
apiVersion: custom.example.io/v1
kind: ClusterWidget
metadata:
  name: global-widget
spec:
  enabled: true
"#
            .to_owned(),
        ),
        // 3. Headless Service (local omits clusterIPs; live has clusterIPs: ["None"])
        (
            "headless-svc.yaml".to_owned(),
            r#"
apiVersion: v1
kind: Service
metadata:
  name: db-headless
spec:
  clusterIP: None
  ports:
    - port: 5432
"#
            .to_owned(),
        ),
    ];

    // Live manifests wrapped inside a `kind: List`
    let live = vec![json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "autoscaling/v2",
                "kind": "HorizontalPodAutoscaler",
                "metadata": { "name": "api-hpa", "namespace": "prod" },
                "spec": { "maxReplicas": 10 }
            },
            {
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": { "name": "corp-gw" },
                "spec": { "controllerName": "example.io/gw-controller" }
            },
            {
                "apiVersion": "custom.example.io/v1",
                "kind": "ClusterWidget",
                "metadata": { "name": "global-widget" },
                "spec": { "enabled": true }
            },
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "db-headless", "namespace": "prod" },
                "spec": {
                    "clusterIP": "None",
                    "clusterIPs": ["None"],
                    "ports": [{ "port": 5432 }]
                }
            }
        ]
    })];

    let entries = compute_local_drift(
        LocalManifestSourceKind::RawYaml,
        &local_docs,
        &live,
        Some("prod"),
        true,
    );
    assert_eq!(
        entries.len(),
        4,
        "expected 4 matched entries (no duplicate LocalOnly/ClusterOnly), got: {entries:?}"
    );

    let hpa = entries
        .iter()
        .find(|e| e.name == "api-hpa")
        .expect("hpa entry");
    assert_eq!(hpa.status, LocalDriftStatus::Drifted);
    assert!(hpa.summary.contains("autoscaling/v2"));

    let gw = entries
        .iter()
        .find(|e| e.name == "corp-gw")
        .expect("GatewayClass entry");
    assert_eq!(gw.status, LocalDriftStatus::InSync);
    assert_eq!(gw.namespace, None);
    assert!(!gw.local_yaml.contains("namespace:"));

    let crd = entries
        .iter()
        .find(|e| e.name == "global-widget")
        .expect("cluster CRD entry");
    assert_eq!(crd.status, LocalDriftStatus::InSync);
    assert_eq!(crd.namespace, None);
    assert!(!crd.local_yaml.contains("namespace:"));

    let svc = entries
        .iter()
        .find(|e| e.name == "db-headless")
        .expect("headless svc entry");
    assert_eq!(svc.status, LocalDriftStatus::InSync);
}

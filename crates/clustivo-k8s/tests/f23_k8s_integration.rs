#![cfg(feature = "test-support")]

//! Integration tests covering Track 2 `clustivo-k8s` bug fixes (`T2-03` through `T2-41`) and
//! `F-23` expansion Kubernetes helpers (`F-23.3`, `F-23.5`, `F-23.7`, `F-23.8`, `F-23.9`)
//! against the deterministic in-process `FakeKubeServer`.

use std::collections::BTreeMap;
use std::time::Duration;

use clustivo_k8s::discovery::extract_printer_columns_from_crd;
use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_k8s::openapi::parse_openapi_v3_document;
use clustivo_k8s::{
    ClusterPool, ControlPlaneProber, DiscoveryCache, ExternalPrometheusClient, KubeconfigCatalog,
    MetricsClient, NodeDebugPodSpec, PodExecOptions, RuntimeSecurityPodKind, apply_yaml,
    build_hubble_istio_promql, build_hubble_l7_promql, deterministic_pod_color_index,
    fetch_admission_webhooks, fetch_capi_resources, fetch_federation_resources,
    fetch_kubelet_stats_summary, fetch_pipeline_resources, fetch_pod_logs_once,
    fetch_policy_reports, fetch_prometheus_volume_stats, fetch_runtime_security_resources,
    find_runtime_security_pods, kubelet_node_stats_to_volume_series, parse_log_line,
    preview_pod_resize, project_dynamic_object, promql_tetragon_policy_events,
    query_hubble_l7_metrics, resize_pvc, resolve_target_pod, rollout_rollback, strip_ansi_escapes,
    update_pvc_volume_attributes_class, wait_for_pod_running,
};
use clustivo_types::{
    ClusterId, ClusterUserSettings, ControlPlaneProbeState, ErrorKind, ExternalPrometheusConfig,
    HealthLevel, LogSeverity, MetricsSourceKind, ObjectKey, PodContainerResizeSpec, PortForwardId,
    PortForwardSpec, PortForwardTarget, PrometheusAuthKind, PrometheusConfig, ResourceCategory,
    ResourceKindRef, ResourceUid,
};
use kube::api::DynamicObject;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

fn make_key(
    cluster: &str,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    ns: Option<&str>,
    name: &str,
) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced: ns.is_some(),
            short_names: Vec::new(),
            category: ResourceCategory::Workloads,
        },
        namespace: ns.map(str::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{kind}-{name}")),
    }
}

#[tokio::test]
async fn t2_03_t2_04_t2_38_vac_dotted_name_and_pod_resize_422_and_qos_validation() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // T2-03: Dotted RFC 1123 DNS subdomain VAC name succeeds.
    let pvc_key = make_key(
        "c1",
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        Some("default"),
        "data-expandable",
    );
    update_pvc_volume_attributes_class(&client, &pvc_key, "ebs.csi.aws.com-gp3-high")
        .await
        .unwrap();
    let updated_pvc = server
        .get_object(
            "/api/v1/persistentvolumeclaims",
            "default",
            "data-expandable",
        )
        .unwrap();
    assert_eq!(
        updated_pvc
            .pointer("/spec/volumeAttributesClassName")
            .and_then(Value::as_str),
        Some("ebs.csi.aws.com-gp3-high")
    );

    // Seed a Guaranteed Pod (`requests == limits` on both cpu & memory).
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "guar-pod", "namespace": "default" },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx:1.27",
                    "resources": {
                        "requests": { "cpu": "500m", "memory": "256Mi" },
                        "limits": { "cpu": "500m", "memory": "256Mi" }
                    }
                }]
            },
            "status": { "phase": "Running" }
        }),
    );
    let pod_key = make_key("c1", "", "v1", "Pod", "pods", Some("default"), "guar-pod");

    // T2-38: Client-side cpu_request > cpu_limit and memory_request > memory_limit rejected.
    let bad_cpu = vec![PodContainerResizeSpec {
        container_name: "app".to_owned(),
        cpu_request: Some("1000m".to_owned()),
        cpu_limit: Some("500m".to_owned()),
        ..PodContainerResizeSpec::default()
    }];
    let err_cpu = preview_pod_resize(&client, &pod_key, &bad_cpu)
        .await
        .unwrap_err();
    assert_eq!(err_cpu.kind, ErrorKind::Validation);
    assert!(err_cpu.message.contains("cpu_request"));

    let bad_mem_vs_live = vec![PodContainerResizeSpec {
        container_name: "app".to_owned(),
        memory_request: Some("512Mi".to_owned()),
        ..PodContainerResizeSpec::default()
    }];
    let err_mem = preview_pod_resize(&client, &pod_key, &bad_mem_vs_live)
        .await
        .unwrap_err();
    assert_eq!(err_mem.kind, ErrorKind::Validation);
    assert!(err_mem.message.contains("memory_request"));

    // T2-38: QoS-class change (`Guaranteed` -> `Burstable`) emits warning in preview.
    let qos_change = vec![PodContainerResizeSpec {
        container_name: "app".to_owned(),
        cpu_request: Some("250m".to_owned()),
        cpu_limit: Some("1000m".to_owned()),
        ..PodContainerResizeSpec::default()
    }];
    let preview_qos = preview_pod_resize(&client, &pod_key, &qos_change)
        .await
        .unwrap();
    assert!(preview_qos.supported);
    assert!(
        preview_qos
            .server_status_resize
            .as_deref()
            .is_some_and(|s| s.contains("QoS")
                && s.contains("Guaranteed")
                && s.contains("Burstable")),
        "expected QoS class warning, got {:?}",
        preview_qos.server_status_resize
    );

    // T2-04: Genuine K8s 422 validation error (e.g. `pod updates may not change` / `immutable`)
    // MUST propagate as an error instead of being swallowed as `supported: false`!
    server.set_pod_resize_status_code_with_message(
        Some(422),
        Some(
            "Pod \"guar-pod\" is invalid: spec.containers[0].resources: Forbidden: pod updates may not change QoS class (immutable)"
                .to_owned(),
        ),
    );
    let err_422 = preview_pod_resize(&client, &pod_key, &qos_change)
        .await
        .unwrap_err();
    assert!(
        err_422.message.contains("QoS") || err_422.message.contains("422"),
        "expected genuine 422 error verbatim, got: {}",
        err_422.message
    );

    server.shutdown();
}

#[tokio::test]
async fn t2_12_v1beta1_policy_report_v1_map_and_namespace_filter() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Seed v1 MutatingAdmissionPolicy & Binding (checked before v1beta1/v1alpha1).
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicy",
            "metadata": { "name": "ga-v1-map" }
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicyBinding",
            "metadata": { "name": "ga-v1-map-binding" }
        }),
    );

    let webhooks = fetch_admission_webhooks(&client).await.unwrap();
    assert_eq!(webhooks.mutating_admission_policies.len(), 1);
    assert_eq!(
        webhooks.mutating_admission_policies[0]
            .get("apiVersion")
            .and_then(Value::as_str),
        Some("admissionregistration.k8s.io/v1")
    );
    assert_eq!(webhooks.mutating_admission_policy_bindings.len(), 1);

    // Seed wgpolicyk8s.io/v1beta1 PolicyReport & ClusterPolicyReport with mixed namespaces.
    server.upsert_object(
        "/apis/wgpolicyk8s.io/v1beta1/policyreports",
        json!({
            "apiVersion": "wgpolicyk8s.io/v1beta1",
            "kind": "PolicyReport",
            "metadata": { "name": "polr-payments", "namespace": "payments" },
            "results": [{
                "policy": "require-non-root",
                "result": "fail",
                "resources": [{ "kind": "Pod", "namespace": "payments", "name": "pay-0" }]
            }]
        }),
    );
    server.upsert_object(
        "/apis/wgpolicyk8s.io/v1beta1/clusterpolicyreports",
        json!({
            "apiVersion": "wgpolicyk8s.io/v1beta1",
            "kind": "ClusterPolicyReport",
            "metadata": { "name": "cpolr-all" },
            "results": [
                {
                    "policy": "check-labels",
                    "result": "fail",
                    "resources": [{ "kind": "Pod", "namespace": "payments", "name": "pay-0" }]
                },
                {
                    "policy": "check-labels",
                    "result": "fail",
                    "resources": [{ "kind": "Pod", "namespace": "other-ns", "name": "other-0" }]
                }
            ]
        }),
    );

    let snap = fetch_policy_reports(&client, None, Some("payments"))
        .await
        .unwrap();
    assert_eq!(snap.policy_reports.len(), 1);
    assert_eq!(
        snap.policy_reports[0]
            .get("apiVersion")
            .and_then(Value::as_str),
        Some("wgpolicyk8s.io/v1beta1")
    );
    assert_eq!(snap.cluster_policy_reports.len(), 1);
    let filtered_results = snap.cluster_policy_reports[0]
        .get("results")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(filtered_results.len(), 1);
    assert_eq!(
        filtered_results[0]
            .pointer("/resources/0/namespace")
            .and_then(Value::as_str),
        Some("payments")
    );

    server.shutdown();
}

#[tokio::test]
async fn t2_18_t2_19_t2_20_t2_33_pvc_bound_apply_yaml_and_sts_rollback() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let discovery = DiscoveryCache::new();
    discovery.refresh(&client).await.unwrap();

    // T2-18: Unbound (Pending) PVC must be rejected cleanly by resize_pvc.
    server.upsert_object(
        "/api/v1/persistentvolumeclaims",
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": { "name": "pending-pvc", "namespace": "default" },
            "spec": {
                "storageClassName": "gp3-expandable",
                "resources": { "requests": { "storage": "10Gi" } }
            },
            "status": { "phase": "Pending" }
        }),
    );
    let pending_key = make_key(
        "c1",
        "",
        "v1",
        "PersistentVolumeClaim",
        "persistentvolumeclaims",
        Some("default"),
        "pending-pvc",
    );
    let pending_err = resize_pvc(&client, &discovery, &pending_key, "20Gi")
        .await
        .unwrap_err();
    assert_eq!(pending_err.kind, ErrorKind::Validation);
    assert!(pending_err.message.contains("Pending"));

    // T2-19: apply_yaml strips metadata.managedFields before Patch::Apply.
    let yaml_with_mf = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: strip-mf-cm
  namespace: default
  managedFields:
    - manager: kubectl-apply
      operation: Apply
data:
  key: value
"#;
    let outcome = apply_yaml(&client, &discovery, yaml_with_mf, false, false)
        .await
        .unwrap();
    assert_eq!(outcome.applied_objects.len(), 1);
    let stored_cm = server
        .get_object("/api/v1/configmaps", "default", "strip-mf-cm")
        .unwrap();
    assert!(stored_cm.pointer("/metadata/managedFields").is_none());

    // T2-20: Partial multi-doc apply failure includes already-applied summary.
    let partial_yaml = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: doc-one-ok
  namespace: default
data:
  a: "1"
---
apiVersion: v1
kind: ConfigMap
metadata:
  namespace: default
data:
  broken: "missing-name"
"#;
    let partial_err = apply_yaml(&client, &discovery, partial_yaml, false, false)
        .await
        .unwrap_err();
    assert!(
        partial_err.message.contains("ConfigMap default/doc-one-ok"),
        "expected applied_objects summary in error, got: {}",
        partial_err.message
    );

    // T2-33: StatefulSet rollback via ControllerRevision.
    server.upsert_object(
        "/apis/apps/v1/statefulsets",
        json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "pg", "namespace": "default", "uid": "sts-pg-uid" },
            "spec": {
                "template": {
                    "metadata": { "labels": { "app": "pg" } },
                    "spec": { "containers": [{ "name": "pg", "image": "postgres:17" }] }
                }
            }
        }),
    );
    server.upsert_object(
        "/apis/apps/v1/controllerrevisions",
        json!({
            "apiVersion": "apps/v1",
            "kind": "ControllerRevision",
            "metadata": {
                "name": "pg-rev1",
                "namespace": "default",
                "ownerReferences": [{ "kind": "StatefulSet", "name": "pg", "uid": "sts-pg-uid", "controller": true }]
            },
            "revision": 1,
            "data": {
                "spec": {
                    "template": {
                        "metadata": { "labels": { "app": "pg", "controller-revision-hash": "pg-rev1" } },
                        "spec": { "containers": [{ "name": "pg", "image": "postgres:16" }] }
                    }
                }
            }
        }),
    );
    server.upsert_object(
        "/apis/apps/v1/controllerrevisions",
        json!({
            "apiVersion": "apps/v1",
            "kind": "ControllerRevision",
            "metadata": {
                "name": "pg-rev2",
                "namespace": "default",
                "ownerReferences": [{ "kind": "StatefulSet", "name": "pg", "uid": "sts-pg-uid", "controller": true }]
            },
            "revision": 2,
            "data": {
                "spec": {
                    "template": {
                        "metadata": { "labels": { "app": "pg" } },
                        "spec": { "containers": [{ "name": "pg", "image": "postgres:17" }] }
                    }
                }
            }
        }),
    );
    let sts_key = make_key(
        "c1",
        "apps",
        "v1",
        "StatefulSet",
        "statefulsets",
        Some("default"),
        "pg",
    );
    let rolled = rollout_rollback(&client, &discovery, &sts_key, None)
        .await
        .unwrap();
    assert_eq!(rolled, 1);
    let updated_sts = server
        .get_object("/apis/apps/v1/statefulsets", "default", "pg")
        .unwrap();
    assert_eq!(
        updated_sts
            .pointer("/spec/template/spec/containers/0/image")
            .and_then(Value::as_str),
        Some("postgres:16")
    );

    server.shutdown();
}

#[tokio::test]
async fn t2_23_t2_24_t2_25_t2_27_t2_31_t2_37_wait_pf_notvisible_merge_patch_and_pool() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // T2-23: NodeDebugPodSpec optional namespace + wait_for_pod_running (Running & ImagePullBackOff).
    let custom_spec = NodeDebugPodSpec::for_node("node-a", "busybox:1.36").with_namespace("debug");
    assert_eq!(custom_spec.namespace, "debug");

    // Interactive shell includes `ash` fallback (T2-34).
    let shell_opts = PodExecOptions::interactive_shell("default", "web-0", None, Vec::new());
    assert!(shell_opts.command.join(" ").contains("ash"));

    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "dbg-ok", "namespace": "debug" },
            "status": { "phase": "Running" }
        }),
    );
    wait_for_pod_running(
        &client,
        "debug",
        "dbg-ok",
        CancellationToken::new(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "dbg-bad-img", "namespace": "debug" },
            "status": {
                "phase": "Pending",
                "containerStatuses": [{
                    "name": "debugger",
                    "state": { "waiting": { "reason": "ImagePullBackOff", "message": "pull access denied" } }
                }]
            }
        }),
    );
    let fail_fast = wait_for_pod_running(
        &client,
        "debug",
        "dbg-bad-img",
        CancellationToken::new(),
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(fail_fast.message.contains("ImagePullBackOff"));

    // T2-24: Service selector fallback skips NotReady/Terminating pods and resolves named target_port_name.
    server.upsert_object(
        "/api/v1/services",
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "named-port-svc", "namespace": "default" },
            "spec": {
                "selector": { "app": "named-app" },
                "ports": [{ "name": "http", "port": 80, "targetPort": "http-metrics" }]
            }
        }),
    );
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "a-terminating",
                "namespace": "default",
                "labels": { "app": "named-app" },
                "deletionTimestamp": "2026-03-01T12:00:00Z"
            },
            "spec": { "containers": [{ "name": "app", "ports": [{ "name": "http-metrics", "containerPort": 9091 }] }] },
            "status": {
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }),
    );
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "b-not-ready",
                "namespace": "default",
                "labels": { "app": "named-app" }
            },
            "spec": { "containers": [{ "name": "app", "ports": [{ "name": "http-metrics", "containerPort": 9091 }] }] },
            "status": {
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "False" }]
            }
        }),
    );
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "c-ready",
                "namespace": "default",
                "labels": { "app": "named-app" }
            },
            "spec": { "containers": [{ "name": "app", "ports": [{ "name": "http-metrics", "containerPort": 9091 }] }] },
            "status": {
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }),
    );
    let pf_spec = PortForwardSpec {
        id: PortForwardId::new("pf-named"),
        cluster_id: ClusterId::from("c1"),
        namespace: "default".to_owned(),
        target: PortForwardTarget::Service {
            name: "named-port-svc".to_owned(),
            service_port: 80,
        },
        local_host: "127.0.0.1".to_owned(),
        local_port: 0,
        allow_non_loopback: false,
        auto_reconnect: false,
        friendly_alias: None,
    };
    let (resolved_pod, resolved_port) = resolve_target_pod(&client, &pf_spec).await.unwrap();
    assert_eq!(resolved_pod, "c-ready");
    assert_eq!(resolved_port, 9091);

    // T2-25: HTTP 403 / 404 on /livez and /readyz reports NotVisible (NOT fake green OK).
    server.set_path_status_override("/livez", Some(403));
    server.set_path_status_override("/readyz", Some(404));
    let cp_hidden = ControlPlaneProber::new()
        .probe(&client, &server.url())
        .await
        .unwrap();
    assert!(!cp_hidden.livez_ok);
    assert!(!cp_hidden.readyz_ok);
    assert_eq!(
        cp_hidden.livez_state,
        Some(ControlPlaneProbeState::NotVisible)
    );
    assert_eq!(
        cp_hidden.readyz_state,
        Some(ControlPlaneProbeState::NotVisible)
    );
    assert_eq!(
        cp_hidden.effective_livez_state(),
        ControlPlaneProbeState::NotVisible
    );
    server.set_path_status_override("/livez", None);
    server.set_path_status_override("/readyz", None);

    // T2-27, T2-31, T2-37: Isolated per-session rate limiters, merge_patch_object, active_ssh_tunnel_count.
    let pool = ClusterPool::with_rate_limit(50.0, 100);
    let c1 = ClusterId::from("cluster-a");
    let c2 = ClusterId::from("cluster-b");
    pool.apply_cluster_user_settings(
        &c1,
        &ClusterUserSettings {
            api_qps: Some(15),
            api_burst: Some(30),
            ..ClusterUserSettings::default()
        },
    );
    let s1 = pool
        .connect_with_kube_config(c1.clone(), server.kube_config().unwrap())
        .await
        .unwrap();
    let s2 = pool
        .connect_with_kube_config(c2.clone(), server.kube_config().unwrap())
        .await
        .unwrap();
    assert!((s1.rate_limiter.qps() - 15.0).abs() < f32::EPSILON);
    assert_eq!(s1.rate_limiter.burst(), 30);
    assert!((s2.rate_limiter.qps() - 50.0).abs() < f32::EPSILON);
    assert_eq!(s2.rate_limiter.burst(), 100);
    assert_eq!(pool.active_ssh_tunnel_count(), 0);

    server.upsert_object(
        "/api/v1/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "app-config", "namespace": "default" },
            "data": { "env": "prod" }
        }),
    );
    let cm_key = make_key(
        "cluster-a",
        "",
        "v1",
        "ConfigMap",
        "configmaps",
        Some("default"),
        "app-config",
    );
    let dry = pool
        .merge_patch_object(
            &cm_key,
            json!({
                "metadata": {
                    "annotations": {
                        "argocd.argoproj.io/refresh": "normal"
                    }
                }
            }),
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        dry.pointer("/metadata/annotations/argocd.argoproj.io~1refresh")
            .and_then(Value::as_str),
        Some("normal")
    );
    assert!(
        server
            .get_object("/api/v1/configmaps", "default", "app-config")
            .unwrap()
            .pointer("/metadata/annotations/argocd.argoproj.io~1refresh")
            .is_none(),
        "dry_run merge_patch_object must not mutate stored object"
    );

    let patched = pool
        .merge_patch_object(
            &cm_key,
            json!({
                "metadata": {
                    "annotations": {
                        "argocd.argoproj.io/refresh": "hard"
                    }
                }
            }),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        patched
            .pointer("/metadata/annotations/argocd.argoproj.io~1refresh")
            .and_then(Value::as_str),
        Some("hard")
    );

    server.shutdown();
}

#[test]
fn t2_16_t2_22_t2_30_t2_34_t2_39_t2_40_t2_41_pure_k8s_unit_fixes() {
    // T2-22: ANSI escape stripping + (pod, container) color hash.
    assert_eq!(
        strip_ansi_escapes("\x1b[32mINFO\x1b[0m \x1b]0;title\x07hello"),
        "INFO hello"
    );
    let parsed = parse_log_line(
        1,
        "pod-a",
        "sidecar",
        deterministic_pod_color_index("pod-a", "sidecar"),
        "\x1b[31mERROR failed to bind\x1b[0m",
        false,
    );
    assert_eq!(parsed.plain_text, "ERROR failed to bind");
    assert_eq!(parsed.severity, LogSeverity::Error);
    // Different containers on the same pod hash independently.
    let c_app = deterministic_pod_color_index("pod-same", "app");
    let c_envoy = deterministic_pod_color_index("pod-same", "envoy");
    let c_init = deterministic_pod_color_index("pod-same", "init-db");
    assert!(c_app != c_envoy || c_app != c_init);

    // T2-30: Kubeconfig directory scanner skips .DS_Store, *.bak, *.swp, and binary files.
    let dir = std::env::temp_dir().join(format!(
        "clustivo-t2-30-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(".DS_Store"), b"junk").unwrap();
    std::fs::write(dir.join("prod.yaml.bak"), b"apiVersion: v1\n").unwrap();
    std::fs::write(dir.join("dev.swp"), b"swap").unwrap();
    std::fs::write(dir.join("binary-blob"), b"\x00\x01\x02\x03").unwrap();
    std::fs::write(dir.join("valid-kubeconfig.yaml"), b"apiVersion: v1\n").unwrap();
    let catalog = KubeconfigCatalog::from_paths([&dir]);
    let discovered = catalog.discover_files();
    assert_eq!(discovered.len(), 1);
    assert!(discovered[0].ends_with("valid-kubeconfig.yaml"));
    std::fs::remove_dir_all(&dir).unwrap();

    // T2-34: OpenAPI deprecation broadened + x-kubernetes-int-or-string.
    let v3_doc = json!({
        "components": {
            "schemas": {
                "io.k8s.api.core.v1.ServicePort": {
                    "type": "object",
                    "properties": {
                        "targetPort": {
                            "x-kubernetes-int-or-string": true,
                            "description": "Port number or name on the pod."
                        },
                        "legacyMode": {
                            "type": "string",
                            "description": "This field is deprecated and will be removed."
                        }
                    }
                }
            }
        }
    });
    let schema =
        parse_openapi_v3_document(&ClusterId::from("c1"), "v1", "ServicePort", &v3_doc).unwrap();
    let tp = schema
        .fields
        .iter()
        .find(|f| f.name == "targetPort")
        .unwrap();
    assert_eq!(tp.field_type, "int-or-string");
    let legacy = schema
        .fields
        .iter()
        .find(|f| f.name == "legacyMode")
        .unwrap();
    assert!(legacy.deprecated);

    // T2-16, T2-39, T2-40: Projection of managedFields strip, DRA ResourceSlice/Claim, PV/PVC, Ingress, Gateway, HTTPRoute.
    let cid = ClusterId::from("c1");
    let slice_obj: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceSlice",
        "metadata": {
            "name": "gpu-slice-0",
            "managedFields": [{ "manager": "kubelet" }]
        },
        "spec": {
            "driver": "gpu.nvidia.com",
            "nodeName": "gpu-node-1",
            "pool": { "name": "h100-pool" },
            "devices": [{ "name": "gpu-0" }, { "name": "gpu-1" }]
        }
    }))
    .unwrap();
    let slice_kind = ResourceKindRef {
        group: "resource.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "ResourceSlice".to_owned(),
        plural: "resourceslices".to_owned(),
        namespaced: false,
        short_names: Vec::new(),
        category: ResourceCategory::Cluster,
    };
    let slice_rec = project_dynamic_object(&cid, &slice_kind, &slice_obj, &[]);
    assert_eq!(
        slice_rec.extra_columns.get("Driver").map(String::as_str),
        Some("gpu.nvidia.com")
    );
    assert_eq!(
        slice_rec.extra_columns.get("Node").map(String::as_str),
        Some("gpu-node-1")
    );
    assert_eq!(
        slice_rec.extra_columns.get("Pool").map(String::as_str),
        Some("h100-pool")
    );
    assert_eq!(
        slice_rec.extra_columns.get("Devices").map(String::as_str),
        Some("2")
    );
    assert!(
        slice_rec
            .summary_json
            .as_ref()
            .and_then(|v| v.pointer("/metadata/managedFields"))
            .is_none()
    );

    let claim_obj: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": { "name": "train-gpu", "namespace": "ml" },
        "status": {
            "allocation": {
                "devices": {
                    "results": [{ "driver": "gpu.nvidia.com", "pool": "h100-pool", "device": "gpu-0" }]
                }
            },
            "reservedFor": [{ "name": "trainer-0" }]
        }
    }))
    .unwrap();
    let claim_kind = ResourceKindRef {
        group: "resource.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "ResourceClaim".to_owned(),
        plural: "resourceclaims".to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Cluster,
    };
    let claim_rec = project_dynamic_object(&cid, &claim_kind, &claim_obj, &[]);
    assert_eq!(
        claim_rec
            .extra_columns
            .get("Allocation State")
            .map(String::as_str),
        Some("Allocated (In Use)")
    );
    assert_eq!(claim_rec.health, HealthLevel::Healthy);

    let pv_obj: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": { "name": "pv-0" },
        "spec": {
            "capacity": { "storage": "100Gi" },
            "accessModes": ["ReadWriteOnce", "ReadOnlyMany"],
            "storageClassName": "gp3",
            "persistentVolumeReclaimPolicy": "Retain"
        },
        "status": { "phase": "Bound" }
    }))
    .unwrap();
    let pv_kind = ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "PersistentVolume".to_owned(),
        plural: "persistentvolumes".to_owned(),
        namespaced: false,
        short_names: Vec::new(),
        category: ResourceCategory::Storage,
    };
    let pv_rec = project_dynamic_object(&cid, &pv_kind, &pv_obj, &[]);
    assert_eq!(
        pv_rec.extra_columns.get("AccessModes").map(String::as_str),
        Some("RWO,ROX")
    );
    assert_eq!(
        pv_rec.extra_columns.get("StorageClass").map(String::as_str),
        Some("gp3")
    );
    assert_eq!(
        pv_rec
            .extra_columns
            .get("ReclaimPolicy")
            .map(String::as_str),
        Some("Retain")
    );

    let ing_obj: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": { "name": "web-ing", "namespace": "default" },
        "spec": {
            "ingressClassName": "nginx",
            "tls": [{ "hosts": ["app.example.com"] }],
            "rules": [{ "host": "app.example.com" }]
        },
        "status": { "loadBalancer": { "ingress": [{ "ip": "203.0.113.10" }] } }
    }))
    .unwrap();
    let ing_kind = ResourceKindRef {
        group: "networking.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "Ingress".to_owned(),
        plural: "ingresses".to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Networking,
    };
    let ing_rec = project_dynamic_object(&cid, &ing_kind, &ing_obj, &[]);
    assert_eq!(
        ing_rec.extra_columns.get("Hosts").map(String::as_str),
        Some("app.example.com")
    );
    assert_eq!(
        ing_rec.extra_columns.get("Ports").map(String::as_str),
        Some("80, 443")
    );

    // T2-41: CRD additionalPrinterColumns sorted with priority == 0 first.
    let crd_json = json!({
        "spec": {
            "group": "example.io",
            "names": { "kind": "Widget" },
            "versions": [{
                "name": "v1",
                "additionalPrinterColumns": [
                    { "name": "Extra", "type": "string", "jsonPath": ".spec.extra", "priority": 1 },
                    { "name": "Status", "type": "string", "jsonPath": ".status.phase", "priority": 0 },
                    { "name": "Replicas", "type": "integer", "jsonPath": ".spec.replicas" }
                ]
            }]
        }
    });
    let mut by_gvk = BTreeMap::new();
    extract_printer_columns_from_crd(&crd_json, &mut by_gvk);
    let cols = by_gvk.get("example.io/v1/Widget").unwrap();
    let names: Vec<&str> = cols.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["Status", "Replicas", "Extra"]);
}

#[tokio::test]
async fn f23_and_t2_15_t2_26_t2_34_hubble_l7_tetragon_and_prometheus_volume_stats() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let metrics = MetricsClient::new();

    // T2-26: build_hubble_istio_promql queries p95 (0.95).
    let edge_q = build_hubble_istio_promql(Some("default"));
    assert!(
        edge_q
            .hubble_p99_latency_ms
            .contains("histogram_quantile(0.95")
    );
    assert!(
        edge_q
            .istio_p99_latency_ms
            .contains("histogram_quantile(0.95")
    );

    // F-23.3 & F-23.8: Hubble L7 + Tetragon PromQL builders.
    let l7_q = build_hubble_l7_promql(Some("payments"));
    assert!(
        l7_q.http_requests_rps
            .contains("hubble_http_requests_total")
    );
    assert!(l7_q.http_p95_latency_ms.contains("histogram_quantile(0.95"));
    assert!(l7_q.dns_queries_rps.contains("hubble_dns_queries_total"));
    assert!(
        l7_q.dns_error_responses_rps
            .contains("hubble_dns_responses_total")
    );
    assert!(l7_q.drop_rate_by_reason.contains("hubble_drop_total"));
    assert!(
        l7_q.tetragon_policy_events_rate
            .contains("tetragon_policy_events_total")
    );
    assert!(promql_tetragon_policy_events(None).contains("tetragon_policy_events_total"));

    // T2-34: discover_prometheus_service honors PrometheusConfig.{scheme, path_prefix}.
    let custom_prom_cfg = PrometheusConfig {
        service_namespace: Some("monitoring".to_owned()),
        service_name: Some("kube-prometheus-stack-prometheus".to_owned()),
        service_port: Some(9090),
        scheme: Some("https".to_owned()),
        path_prefix: Some("/prom".to_owned()),
        tenant_org_id: Some("tenant-a".to_owned()),
        ..PrometheusConfig::default()
    };
    let custom_svc = metrics
        .discover_prometheus_service(&client, Some(&custom_prom_cfg))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(custom_svc.scheme, "https");
    assert_eq!(custom_svc.path_prefix, "/prom");
    assert!(
        custom_svc
            .api_proxy_base_path()
            .contains("https:kube-prometheus-stack-prometheus:9090/proxy/prom")
    );

    // Standard auto-discovered Prometheus proxy query for Hubble L7 + Tetragon + concurrent volume stats.
    let prom_svc = metrics
        .discover_prometheus_service(&client, None)
        .await
        .unwrap()
        .unwrap();
    let l7 = query_hubble_l7_metrics(&client, &prom_svc, Some("default"))
        .await
        .unwrap();
    assert!(!l7.edges.is_empty());
    assert!(!l7.summaries.is_empty());
    assert!((l7.dns_queries_rps - 42.0).abs() < 1e-6);
    assert!((l7.dns_error_responses_rps - 1.5).abs() < 1e-6);
    assert_eq!(l7.drops_by_reason.get("POLICY_DENIED").copied(), Some(3.0));
    assert_eq!(l7.tetragon_policy_events_rps, Some(0.5));

    // T2-15: Concurrent fetch_prometheus_volume_stats & ExternalPrometheusClient::fetch_volume_stats
    // + KubeletStats tagging.
    let proxy_vols = fetch_prometheus_volume_stats(&client, &prom_svc, None)
        .await
        .unwrap();
    assert_eq!(proxy_vols.len(), 1);

    let ext_cfg = ExternalPrometheusConfig {
        external_url: server.url(),
        auth_kind: PrometheusAuthKind::None,
        allow_insecure_http: true,
        ..ExternalPrometheusConfig::default()
    };
    let ext_client = ExternalPrometheusClient::new(ext_cfg, None, None, None, None, None).unwrap();
    let ext_vols = ext_client.fetch_volume_stats(None).await.unwrap();
    assert_eq!(ext_vols.len(), 1);
    let ext_l7 = ext_client.query_hubble_l7_metrics(None).await.unwrap();
    assert_eq!(ext_l7.tetragon_policy_events_rps, Some(0.5));

    let kubelet = fetch_kubelet_stats_summary(&client, &ClusterId::from("c1"), "worker-1")
        .await
        .unwrap();
    let vol_series = kubelet_node_stats_to_volume_series(&kubelet);
    assert!(!vol_series.is_empty());
    assert!(
        vol_series
            .iter()
            .all(|s| s.source == MetricsSourceKind::KubeletStats)
    );

    server.shutdown();
}

#[tokio::test]
async fn f23_capi_pipelines_runtime_security_and_federation_fetchers_and_graceful_403_404() {
    let server = FakeKubeServer::start().await.unwrap();
    server.seed_f23_expansion_fixtures();
    let client = server.kube_client().unwrap();

    // F-23.5: CAPI fetcher.
    let capi = fetch_capi_resources(&client, Some("capi-system"))
        .await
        .unwrap();
    assert!(capi.detected);
    assert_eq!(capi.clusters.len(), 1);
    assert_eq!(capi.machine_deployments.len(), 1);
    assert_eq!(capi.machines.len(), 1);
    assert_eq!(capi.kubeadm_control_planes.len(), 1);
    assert_eq!(capi.all_objects().len(), 4);

    // F-23.7: Tekton + Argo Workflows fetcher (including Tekton v1 -> v1beta1 fallback).
    let pipes = fetch_pipeline_resources(&client, Some("ci")).await.unwrap();
    assert!(pipes.detected_tekton);
    assert!(pipes.detected_argo);
    assert_eq!(pipes.tekton_pipelines.len(), 1);
    assert_eq!(pipes.tekton_pipeline_runs.len(), 1);
    assert_eq!(pipes.tekton_task_runs.len(), 1);
    assert_eq!(pipes.argo_workflows.len(), 1);
    assert_eq!(pipes.argo_cron_workflows.len(), 1);

    // F-23.8: Tetragon TracingPolicy/Namespaced + Falco/Tetragon DaemonSet pods + Falco JSON pod logs.
    let rsec = fetch_runtime_security_resources(&client, Some("payments"))
        .await
        .unwrap();
    assert!(rsec.detected_tetragon);
    assert!(rsec.detected_falco);
    assert_eq!(rsec.tracing_policies.len(), 1);
    assert_eq!(rsec.tracing_policies_namespaced.len(), 1);
    assert_eq!(rsec.pods.len(), 2);
    let pods = find_runtime_security_pods(&client).await.unwrap();
    let falco_pod = pods
        .iter()
        .find(|p| p.kind == RuntimeSecurityPodKind::Falco)
        .unwrap();
    assert_eq!(falco_pod.pod_name, "falco-ds-abc");
    let tetragon_pod = pods
        .iter()
        .find(|p| p.kind == RuntimeSecurityPodKind::Tetragon)
        .unwrap();
    assert_eq!(
        tetragon_pod.container_name.as_deref(),
        Some("export-stdout")
    );

    let falco_logs = fetch_pod_logs_once(
        &client,
        &falco_pod.namespace,
        &falco_pod.pod_name,
        falco_pod.container_name.as_deref(),
        Some(10),
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(falco_logs.len(), 1);
    assert!(falco_logs[0].is_json);
    assert!(
        falco_logs[0]
            .plain_text
            .contains("Terminal shell in container")
    );

    // F-23.9: Karmada + OCM + Rancher Fleet federation fetcher.
    let fed = fetch_federation_resources(&client, None).await.unwrap();
    assert!(fed.detected_karmada);
    assert!(fed.detected_ocm);
    assert!(fed.detected_fleet);
    assert_eq!(fed.karmada_clusters.len(), 1);
    assert_eq!(fed.karmada_propagation_policies.len(), 1);
    assert_eq!(fed.karmada_resource_bindings.len(), 1);
    assert_eq!(fed.ocm_managed_clusters.len(), 1);
    assert_eq!(fed.ocm_manifest_works.len(), 1);
    assert_eq!(fed.fleet_git_repos.len(), 1);

    // Graceful 403/404 degradation: never fail connect/fetch when optional CRDs are absent or forbidden.
    server.set_path_status_override("/apis/cluster.x-k8s.io/v1beta1/clusters", Some(403));
    server.set_path_status_override("/apis/cluster.karmada.io/v1alpha1/clusters", Some(404));
    let capi_403 = fetch_capi_resources(&client, None).await.unwrap();
    assert!(capi_403.clusters.is_empty());
    let fed_404 = fetch_federation_resources(&client, None).await.unwrap();
    assert!(fed_404.karmada_clusters.is_empty());

    // 401 Unauthorized MUST still propagate as SignInNeeded!
    server.set_force_unauthorized(true);
    let unauth = fetch_capi_resources(&client, None).await.unwrap_err();
    assert_eq!(unauth.kind, ErrorKind::SignInNeeded);

    server.shutdown();
}

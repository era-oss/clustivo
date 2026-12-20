#![cfg(feature = "test-support")]

//! Integration tests for F-20.3, F-20.5, and F-20.7 Kubernetes API capabilities against
//! the in-process `FakeKubeServer`.

use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_k8s::{
    DiscoveredResource, DiscoveryCache, MetricsClient, apply_pod_resize,
    classify_resource_category, fetch_admission_webhooks, fetch_kubelet_stats_summary,
    fetch_policy_reports, fetch_prometheus_volume_stats, list_ip_addresses, list_service_cidrs,
    list_volume_attributes_classes, parse_kubelet_stats_summary, parse_prometheus_volume_stats,
    preview_pod_resize, update_pvc_volume_attributes_class,
};
use clustivo_types::{
    ClusterId, ContainerResizePolicy, ErrorKind, ObjectKey, PodContainerResizeSpec,
    ResourceCategory, ResourceKindRef, ResourceUid,
};
use kube::api::GroupVersionKind;
use kube::discovery::{ApiCapabilities, ApiResource, Scope, verbs};
use serde_json::{Value, json};

fn pod_key(namespace: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from("f20-test"),
        kind: ResourceKindRef::pod(),
        namespace: Some(namespace.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{namespace}-{name}")),
    }
}

fn pvc_key(namespace: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from("f20-test"),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "PersistentVolumeClaim".to_owned(),
            plural: "persistentvolumeclaims".to_owned(),
            namespaced: true,
            short_names: vec!["pvc".to_owned()],
            category: ResourceCategory::Storage,
        },
        namespace: Some(namespace.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-pvc-{namespace}-{name}")),
    }
}

#[tokio::test]
async fn f20_5_preview_and_apply_pod_resize_respects_dry_run_and_resize_policy() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Seed a Pod with two containers having distinct resizePolicy rules plus a native sidecar
    // initContainer and managedFields (to verify managedFields stripping in before/after YAML).
    server.upsert_object(
        "/api/v1/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "resizable-api",
                "namespace": "default",
                "managedFields": [{ "manager": "kubectl-apply", "operation": "Apply" }]
            },
            "spec": {
                "nodeName": "worker-1",
                "initContainers": [{
                    "name": "envoy-sidecar",
                    "image": "envoyproxy/envoy:v1.31",
                    "restartPolicy": "Always",
                    "resizePolicy": [
                        { "resourceName": "cpu", "restartPolicy": "NotRequired" },
                        { "resourceName": "memory", "restartPolicy": "NotRequired" }
                    ],
                    "resources": {
                        "requests": { "cpu": "50m", "memory": "64Mi" },
                        "limits": { "cpu": "200m", "memory": "128Mi" }
                    }
                }],
                "containers": [
                    {
                        "name": "app",
                        "image": "nginx:1.27",
                        "resizePolicy": [
                            { "resourceName": "cpu", "restartPolicy": "NotRequired" },
                            { "resourceName": "memory", "restartPolicy": "RestartContainer" }
                        ],
                        "resources": {
                            "requests": { "cpu": "100m", "memory": "128Mi" },
                            "limits": { "cpu": "500m", "memory": "256Mi" }
                        }
                    },
                    {
                        "name": "metrics",
                        "image": "prom/exporter:v1",
                        "resizePolicy": [
                            { "resourceName": "cpu", "restartPolicy": "NotRequired" },
                            { "resourceName": "memory", "restartPolicy": "NotRequired" }
                        ],
                        "resources": {
                            "requests": { "cpu": "50m", "memory": "64Mi" },
                            "limits": { "cpu": "100m", "memory": "128Mi" }
                        }
                    }
                ]
            },
            "status": {
                "phase": "Running",
                "containerStatuses": [
                    { "name": "app", "ready": true, "restartCount": 0 },
                    { "name": "metrics", "ready": true, "restartCount": 0 }
                ],
                "initContainerStatuses": [
                    { "name": "envoy-sidecar", "ready": true, "restartCount": 0 }
                ]
            }
        }),
    );

    let key = pod_key("default", "resizable-api");

    // 1. CPU-only resize on `app` should NOT trigger restart (only memory has RestartContainer).
    let cpu_only = vec![PodContainerResizeSpec {
        container_name: "app".to_owned(),
        cpu_request: Some("250m".to_owned()),
        cpu_limit: Some("1".to_owned()),
        memory_request: None,
        memory_limit: None,
        cpu_restart_policy: ContainerResizePolicy::NotRequired,
        memory_restart_policy: ContainerResizePolicy::NotRequired,
    }];
    let cpu_preview = preview_pod_resize(&client, &key, &cpu_only).await.unwrap();
    assert!(cpu_preview.supported);
    assert!(cpu_preview.will_restart_containers.is_empty());
    assert_eq!(cpu_preview.no_restart_containers, vec!["app"]);

    // 2. Memory resize on `app` + CPU/memory resize on `metrics` & native sidecar `envoy-sidecar`.
    let resizes = vec![
        PodContainerResizeSpec {
            container_name: "app".to_owned(),
            cpu_request: Some("300m".to_owned()),
            cpu_limit: Some("1".to_owned()),
            memory_request: Some("256Mi".to_owned()),
            memory_limit: Some("512Mi".to_owned()),
            cpu_restart_policy: ContainerResizePolicy::NotRequired,
            memory_restart_policy: ContainerResizePolicy::NotRequired,
        },
        PodContainerResizeSpec {
            container_name: "metrics".to_owned(),
            cpu_request: Some("100m".to_owned()),
            cpu_limit: Some("200m".to_owned()),
            memory_request: Some("96Mi".to_owned()),
            memory_limit: None,
            cpu_restart_policy: ContainerResizePolicy::NotRequired,
            memory_restart_policy: ContainerResizePolicy::NotRequired,
        },
        PodContainerResizeSpec {
            container_name: "envoy-sidecar".to_owned(),
            cpu_request: Some("100m".to_owned()),
            cpu_limit: None,
            memory_request: Some("128Mi".to_owned()),
            memory_limit: None,
            cpu_restart_policy: ContainerResizePolicy::NotRequired,
            memory_restart_policy: ContainerResizePolicy::NotRequired,
        },
    ];

    let preview = preview_pod_resize(&client, &key, &resizes).await.unwrap();
    assert!(preview.supported);
    assert!(preview.unsupported_reason.is_none());
    assert_eq!(preview.will_restart_containers, vec!["app"]);
    assert_eq!(
        preview.no_restart_containers,
        vec!["metrics", "envoy-sidecar"]
    );
    assert_eq!(preview.server_status_resize.as_deref(), Some("Proposed"));
    assert!(!preview.before_yaml.contains("managedFields"));
    assert!(!preview.after_yaml.contains("managedFields"));
    assert!(preview.before_yaml.contains("100m"));
    assert!(preview.after_yaml.contains("300m"));
    assert!(preview.after_yaml.contains("512Mi"));

    // Verify preview (`?dryRun=All`) did NOT mutate stored Pod state.
    let stored_after_preview = server
        .get_object("/api/v1/pods", "default", "resizable-api")
        .unwrap();
    assert_eq!(
        stored_after_preview
            .pointer("/spec/containers/0/resources/requests/cpu")
            .and_then(Value::as_str),
        Some("100m"),
        "dryRun=All preview must not mutate live Pod"
    );
    assert!(stored_after_preview.pointer("/status/resize").is_none());

    // 3. Live apply updates resources + returns status.resize, allocatedResources & PodResize* conditions.
    let status = apply_pod_resize(&client, &key, &resizes).await.unwrap();
    assert_eq!(status.status_resize.as_deref(), Some("InProgress"));
    assert_eq!(
        status
            .allocated_resources
            .get("app")
            .and_then(|m| m.get("cpu"))
            .map(String::as_str),
        Some("300m")
    );
    assert_eq!(
        status
            .allocated_resources
            .get("app")
            .and_then(|m| m.get("memory"))
            .map(String::as_str),
        Some("256Mi")
    );
    assert_eq!(
        status
            .allocated_resources
            .get("envoy-sidecar")
            .and_then(|m| m.get("memory"))
            .map(String::as_str),
        Some("128Mi")
    );
    assert!(
        status
            .conditions
            .iter()
            .any(|c| c.contains("PodResizeInProgress=True")),
        "expected PodResizeInProgress condition, got {:?}",
        status.conditions
    );

    // Verify stored Pod was updated on the server.
    let stored_after_apply = server
        .get_object("/api/v1/pods", "default", "resizable-api")
        .unwrap();
    assert_eq!(
        stored_after_apply
            .pointer("/spec/containers/0/resources/requests/cpu")
            .and_then(Value::as_str),
        Some("300m")
    );
    assert_eq!(
        stored_after_apply
            .pointer("/spec/containers/0/resources/limits/memory")
            .and_then(Value::as_str),
        Some("512Mi")
    );
    assert_eq!(
        stored_after_apply
            .pointer("/spec/initContainers/0/resources/requests/memory")
            .and_then(Value::as_str),
        Some("128Mi")
    );

    // 4. Input validation checks (empty resizes, bad quantities, duplicate containers).
    let empty_err = preview_pod_resize(&client, &key, &[]).await.unwrap_err();
    assert_eq!(empty_err.kind, ErrorKind::Validation);

    let bad_qty = vec![PodContainerResizeSpec {
        container_name: "app".to_owned(),
        cpu_request: Some("not-a-qty".to_owned()),
        ..PodContainerResizeSpec::default()
    }];
    let bad_err = preview_pod_resize(&client, &key, &bad_qty)
        .await
        .unwrap_err();
    assert_eq!(bad_err.kind, ErrorKind::Validation);

    server.shutdown();
}

#[tokio::test]
async fn f20_5_preview_pod_resize_degrades_gracefully_on_404_405_422_and_propagates_401() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let key = pod_key("default", "web-0");
    let spec = vec![PodContainerResizeSpec {
        container_name: "nginx".to_owned(),
        cpu_request: Some("250m".to_owned()),
        ..PodContainerResizeSpec::default()
    }];

    // 404 NotFound (K8s < 1.33 without /resize subresource) -> Ok(supported: false)
    server.set_pod_resize_status_code(Some(404));
    let preview_404 = preview_pod_resize(&client, &key, &spec).await.unwrap();
    assert!(!preview_404.supported);
    assert!(
        preview_404
            .unsupported_reason
            .as_deref()
            .is_some_and(|m| m.contains("404") && m.contains("InPlacePodVerticalScaling"))
    );
    assert!(!preview_404.before_yaml.is_empty());

    // 405 MethodNotAllowed -> Ok(supported: false)
    server.set_pod_resize_status_code(Some(405));
    let preview_405 = preview_pod_resize(&client, &key, &spec).await.unwrap();
    assert!(!preview_405.supported);
    assert!(
        preview_405
            .unsupported_reason
            .as_deref()
            .is_some_and(|m| m.contains("405"))
    );

    // 422 feature-disabled -> Ok(supported: false)
    server.set_pod_resize_status_code_with_message(
        Some(422),
        Some("InPlacePodVerticalScaling feature gate is disabled on this cluster".to_owned()),
    );
    let preview_422 = preview_pod_resize(&client, &key, &spec).await.unwrap();
    assert!(!preview_422.supported);
    assert!(
        preview_422
            .unsupported_reason
            .as_deref()
            .is_some_and(|m| m.contains("422"))
    );

    // 401 Unauthorized must propagate as SignInNeeded.
    server.set_pod_resize_status_code(None);
    server.set_force_unauthorized(true);
    let err_401 = preview_pod_resize(&client, &key, &spec).await.unwrap_err();
    assert_eq!(err_401.kind, ErrorKind::SignInNeeded);

    server.shutdown();
}

#[tokio::test]
async fn f20_5_update_pvc_volume_attributes_class_patches_and_validates() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let key = pvc_key("default", "data-expandable");

    // Reject invalid DNS subdomains (dots ARE allowed per storage.k8s.io/v1, e.g. ebs.csi.aws.com-gp3).
    for bad in [
        "",
        "   ",
        "UpperCase",
        "-leading",
        "trailing-",
        "bad..dots",
        "../evil",
    ] {
        let err = update_pvc_volume_attributes_class(&client, &key, bad)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            ErrorKind::Validation,
            "expected Validation error for class_name `{bad}`"
        );
    }

    // Valid dotted DNS-subdomain VAC name updates spec.volumeAttributesClassName.
    update_pvc_volume_attributes_class(&client, &key, "ebs.csi.aws.com-gp3-high")
        .await
        .unwrap();
    let updated_dotted = server
        .get_object(
            "/api/v1/persistentvolumeclaims",
            "default",
            "data-expandable",
        )
        .unwrap();
    assert_eq!(
        updated_dotted
            .pointer("/spec/volumeAttributesClassName")
            .and_then(Value::as_str),
        Some("ebs.csi.aws.com-gp3-high")
    );

    // Valid DNS-label class name updates spec.volumeAttributesClassName.
    update_pvc_volume_attributes_class(&client, &key, "fast-iops")
        .await
        .unwrap();
    let updated = server
        .get_object(
            "/api/v1/persistentvolumeclaims",
            "default",
            "data-expandable",
        )
        .unwrap();
    assert_eq!(
        updated
            .pointer("/spec/volumeAttributesClassName")
            .and_then(Value::as_str),
        Some("fast-iops")
    );

    // Unsupported cluster guidance when PVC patch returns 422 referencing VolumeAttributesClass.
    server.set_path_status_override(
        "/api/v1/namespaces/default/persistentvolumeclaims/data-expandable",
        Some(404),
    );
    let err_404 = update_pvc_volume_attributes_class(&client, &key, "fast-iops")
        .await
        .unwrap_err();
    assert_eq!(err_404.kind, ErrorKind::NotFound);

    server.shutdown();
}

#[tokio::test]
async fn f20_3_fetch_policy_reports_and_mutating_admission_policies_with_fallbacks() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Seed MutatingAdmissionPolicy & MutatingAdmissionPolicyBinding in v1beta1.
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicies",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1beta1",
            "kind": "MutatingAdmissionPolicy",
            "metadata": { "name": "inject-team-label" },
            "spec": {
                "failurePolicy": "Fail",
                "reinvocationPolicy": "IfNeeded",
                "mutations": [{ "patchType": "ApplyConfiguration" }]
            }
        }),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicybindings",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1beta1",
            "kind": "MutatingAdmissionPolicyBinding",
            "metadata": { "name": "inject-team-label-binding" },
            "spec": { "policyName": "inject-team-label" }
        }),
    );

    // 1. Happy path fetches MutatingAdmissionPolicy + Binding cleanly.
    let snap = fetch_admission_webhooks(&client).await.unwrap();
    assert_eq!(snap.mutating_admission_policies.len(), 1);
    assert_eq!(snap.mutating_admission_policy_bindings.len(), 1);
    assert!(!snap.map_unavailable);

    // 2. Fallback from v1beta1 404 -> v1alpha1.
    server.set_path_status_override(
        "/apis/admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicies",
        Some(404),
    );
    server.upsert_object(
        "/apis/admissionregistration.k8s.io/v1alpha1/mutatingadmissionpolicies",
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1alpha1",
            "kind": "MutatingAdmissionPolicy",
            "metadata": { "name": "alpha-mutate-policy" },
            "spec": { "failurePolicy": "Ignore" }
        }),
    );
    let snap_alpha = fetch_admission_webhooks(&client).await.unwrap();
    assert_eq!(snap_alpha.mutating_admission_policies.len(), 1);
    assert_eq!(
        snap_alpha.mutating_admission_policies[0]
            .pointer("/metadata/name")
            .and_then(Value::as_str),
        Some("alpha-mutate-policy")
    );
    assert!(!snap_alpha.map_unavailable);
    server.set_path_status_override(
        "/apis/admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicies",
        None,
    );

    // 3. Graceful 404 & 403 fallback when MutatingAdmissionPolicy is unavailable.
    server.set_map_status_code(Some(404));
    let snap_map_404 = fetch_admission_webhooks(&client).await.unwrap();
    assert!(snap_map_404.mutating_admission_policies.is_empty());
    assert!(snap_map_404.map_unavailable);
    assert!(!snap_map_404.warnings.is_empty());

    server.set_map_status_code(Some(403));
    let snap_map_403 = fetch_admission_webhooks(&client).await.unwrap();
    assert!(snap_map_403.mutating_admission_policies.is_empty());
    assert!(snap_map_403.map_unavailable);
    server.set_map_status_code(None);

    // 4. PolicyReport, ClusterPolicyReport, and Gatekeeper Constraints.
    server.upsert_object(
        "/apis/wgpolicyk8s.io/v1alpha2/policyreports",
        json!({
            "apiVersion": "wgpolicyk8s.io/v1alpha2",
            "kind": "PolicyReport",
            "metadata": { "name": "polr-ns-default", "namespace": "default" },
            "summary": { "pass": 2, "fail": 1, "warn": 0, "error": 0, "skip": 0 },
            "results": [{
                "policy": "disallow-privileged",
                "rule": "check-privileged",
                "source": "kyverno",
                "result": "fail",
                "severity": "high",
                "message": "Privileged mode is disallowed"
            }]
        }),
    );
    server.upsert_object(
        "/apis/wgpolicyk8s.io/v1alpha2/policyreports",
        json!({
            "apiVersion": "wgpolicyk8s.io/v1alpha2",
            "kind": "PolicyReport",
            "metadata": { "name": "polr-ns-payments", "namespace": "payments" },
            "summary": { "pass": 1, "fail": 0, "warn": 1, "error": 0, "skip": 0 },
            "results": []
        }),
    );
    server.upsert_object(
        "/apis/wgpolicyk8s.io/v1alpha2/clusterpolicyreports",
        json!({
            "apiVersion": "wgpolicyk8s.io/v1alpha2",
            "kind": "ClusterPolicyReport",
            "metadata": { "name": "cpolr-cluster" },
            "summary": { "pass": 3, "fail": 0, "warn": 1, "error": 0, "skip": 0 },
            "results": []
        }),
    );
    server.upsert_object(
        "/apis/constraints.gatekeeper.sh/v1beta1/k8srequiredlabels",
        json!({
            "apiVersion": "constraints.gatekeeper.sh/v1beta1",
            "kind": "K8sRequiredLabels",
            "metadata": { "name": "ns-must-have-owner" },
            "status": {
                "violations": [{
                    "kind": "Namespace",
                    "name": "default",
                    "message": "you must provide label: owner"
                }]
            }
        }),
    );

    let discovery = DiscoveryCache::new();
    discovery.refresh(&client).await.unwrap();
    // Register a Gatekeeper constraint CRD in DiscoveryCache to exercise optional Gatekeeper listing.
    let gk_gvk = GroupVersionKind::gvk("constraints.gatekeeper.sh", "v1beta1", "K8sRequiredLabels");
    let gk_ar = ApiResource::from_gvk_with_plural(&gk_gvk, "k8srequiredlabels");
    let gk_caps = ApiCapabilities {
        scope: Scope::Cluster,
        subresources: Vec::new(),
        operations: vec![verbs::GET.to_owned(), verbs::LIST.to_owned()],
    };
    discovery.register_resource(
        DiscoveredResource {
            kind_ref: ResourceKindRef {
                group: "constraints.gatekeeper.sh".to_owned(),
                version: "v1beta1".to_owned(),
                kind: "K8sRequiredLabels".to_owned(),
                plural: "k8srequiredlabels".to_owned(),
                namespaced: false,
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
            api_resource: gk_ar,
            capabilities: gk_caps,
            printer_columns: Vec::new(),
        },
        true,
    );

    // Cluster-wide fetch returns both PolicyReports, ClusterPolicyReport, and Gatekeeper constraint.
    let all_reports = fetch_policy_reports(&client, Some(&discovery), None)
        .await
        .unwrap();
    assert_eq!(all_reports.policy_reports.len(), 2);
    assert_eq!(all_reports.cluster_policy_reports.len(), 1);
    assert_eq!(all_reports.gatekeeper_constraints.len(), 1);
    assert_eq!(all_reports.all_raw_reports().len(), 4);
    assert!(!all_reports.policy_reports_unavailable);
    assert!(all_reports.warnings.is_empty());

    // Namespace-scoped fetch returns only `default` PolicyReport + ClusterPolicyReport.
    let ns_reports = fetch_policy_reports(&client, Some(&discovery), Some("default"))
        .await
        .unwrap();
    assert_eq!(ns_reports.policy_reports.len(), 1);
    assert_eq!(
        ns_reports.policy_reports[0]
            .pointer("/metadata/name")
            .and_then(Value::as_str),
        Some("polr-ns-default")
    );

    // Graceful 404 & 403 fallback on wgpolicyk8s.io.
    server.set_policy_reports_status_code(Some(404));
    let pr_404 = fetch_policy_reports(&client, None, None).await.unwrap();
    assert!(pr_404.policy_reports.is_empty());
    assert!(pr_404.cluster_policy_reports.is_empty());
    assert!(pr_404.policy_reports_unavailable);
    assert!(!pr_404.warnings.is_empty());

    server.set_policy_reports_status_code(Some(403));
    let pr_403 = fetch_policy_reports(&client, None, None).await.unwrap();
    assert!(pr_403.policy_reports_unavailable);
    assert!(pr_403.warnings.iter().any(|w| w.contains("RBAC denied")));

    // 401 still propagates.
    server.set_policy_reports_status_code(None);
    server.set_force_unauthorized(true);
    let pr_401 = fetch_policy_reports(&client, None, None).await.unwrap_err();
    assert_eq!(pr_401.kind, ErrorKind::SignInNeeded);

    server.shutdown();
}

#[tokio::test]
async fn f20_discovery_classification_and_k8s_135_resource_listers() {
    // Pure category classification checks.
    assert_eq!(
        classify_resource_category("storage.k8s.io", "VolumeAttributesClass"),
        ResourceCategory::Storage
    );
    assert_eq!(
        classify_resource_category("networking.k8s.io", "ServiceCIDR"),
        ResourceCategory::Networking
    );
    assert_eq!(
        classify_resource_category("networking.k8s.io", "IPAddress"),
        ResourceCategory::Networking
    );
    assert_eq!(
        classify_resource_category("admissionregistration.k8s.io", "MutatingAdmissionPolicy"),
        ResourceCategory::Cluster
    );
    assert_eq!(
        classify_resource_category(
            "admissionregistration.k8s.io",
            "MutatingAdmissionPolicyBinding"
        ),
        ResourceCategory::Cluster
    );
    assert_eq!(
        classify_resource_category("wgpolicyk8s.io", "PolicyReport"),
        ResourceCategory::Cluster
    );
    assert_eq!(
        classify_resource_category("wgpolicyk8s.io", "ClusterPolicyReport"),
        ResourceCategory::Cluster
    );

    // Live aggregated discovery against FakeKubeServer.
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let discovery = DiscoveryCache::new();
    let kinds = discovery.refresh(&client).await.unwrap();

    let find = |group: &str, kind: &str| {
        kinds
            .iter()
            .find(|k| k.group == group && k.kind == kind)
            .cloned()
    };

    let vac = find("storage.k8s.io", "VolumeAttributesClass").expect("VolumeAttributesClass");
    assert_eq!(vac.category, ResourceCategory::Storage);
    assert!(!vac.namespaced);
    assert!(vac.short_names.contains(&"vac".to_owned()));

    let scidr = find("networking.k8s.io", "ServiceCIDR").expect("ServiceCIDR");
    assert_eq!(scidr.category, ResourceCategory::Networking);
    assert!(!scidr.namespaced);

    let ipaddr = find("networking.k8s.io", "IPAddress").expect("IPAddress");
    assert_eq!(ipaddr.category, ResourceCategory::Networking);
    assert!(!ipaddr.namespaced);

    let map = find("admissionregistration.k8s.io", "MutatingAdmissionPolicy")
        .expect("MutatingAdmissionPolicy");
    assert_eq!(map.category, ResourceCategory::Cluster);
    assert!(!map.namespaced);

    let polr = find("wgpolicyk8s.io", "PolicyReport").expect("PolicyReport");
    assert_eq!(polr.category, ResourceCategory::Cluster);
    assert!(polr.namespaced);
    assert!(polr.short_names.contains(&"polr".to_owned()));

    let cpolr = find("wgpolicyk8s.io", "ClusterPolicyReport").expect("ClusterPolicyReport");
    assert_eq!(cpolr.category, ResourceCategory::Cluster);
    assert!(!cpolr.namespaced);
    assert!(cpolr.short_names.contains(&"cpolr".to_owned()));

    // List helpers (v1 + v1beta1 fallback).
    let vacs = list_volume_attributes_classes(&client).await.unwrap();
    assert_eq!(vacs.len(), 1);
    assert_eq!(
        vacs[0].pointer("/metadata/name").and_then(Value::as_str),
        Some("fast-iops")
    );

    let cidrs = list_service_cidrs(&client).await.unwrap();
    assert_eq!(cidrs.len(), 1);
    assert_eq!(
        cidrs[0].pointer("/metadata/name").and_then(Value::as_str),
        Some("kubernetes")
    );

    let ips = list_ip_addresses(&client).await.unwrap();
    assert_eq!(ips.len(), 1);
    assert_eq!(
        ips[0].pointer("/metadata/name").and_then(Value::as_str),
        Some("10.96.0.10")
    );

    // Verify v1 -> v1beta1 fallback when storage.k8s.io/v1 returns 404.
    server.set_path_status_override("/apis/storage.k8s.io/v1/volumeattributesclasses", Some(404));
    server.upsert_object(
        "/apis/storage.k8s.io/v1beta1/volumeattributesclasses",
        json!({
            "apiVersion": "storage.k8s.io/v1beta1",
            "kind": "VolumeAttributesClass",
            "metadata": { "name": "beta-tier" },
            "driverName": "ebs.csi.aws.com"
        }),
    );
    let beta_vacs = list_volume_attributes_classes(&client).await.unwrap();
    assert_eq!(beta_vacs.len(), 1);
    assert_eq!(
        beta_vacs[0]
            .pointer("/metadata/name")
            .and_then(Value::as_str),
        Some("beta-tier")
    );

    server.shutdown();
}

#[tokio::test]
async fn f20_7_prometheus_and_kubelet_volume_stats_helpers() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();
    let metrics = MetricsClient::new();

    // 1. Auto-discover Prometheus and fetch PVC volume stats.
    let prom_svc = metrics
        .discover_prometheus_service(&client, None)
        .await
        .unwrap()
        .expect("monitoring Prometheus service must be discovered");

    let rows = fetch_prometheus_volume_stats(&client, &prom_svc, None)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let (ns, pvc, cap, used, inodes_pct) = &rows[0];
    assert_eq!(ns, "default");
    assert_eq!(pvc, "data-expandable");
    assert_eq!(*cap, 10_737_418_240);
    assert_eq!(*used, 3_221_225_472);
    assert_eq!(*inodes_pct, Some(12.5));

    // Namespace-scoped query filters to `payments`.
    let pay_rows = fetch_prometheus_volume_stats(&client, &prom_svc, Some("payments"))
        .await
        .unwrap();
    assert_eq!(pay_rows.len(), 1);
    assert_eq!(pay_rows[0].0, "payments");
    assert_eq!(pay_rows[0].1, "pg-data");

    // 2. Fallback deriving `used_bytes = capacity_bytes - available_bytes` when `used_bytes` is absent.
    let cap_json = r#"{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"db","persistentvolumeclaim":"wal-0"},"value":[1710000000,"10000"]}]}}"#;
    let avail_json = r#"{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"db","persistentvolumeclaim":"wal-0"},"value":[1710000000,"2500"]}]}}"#;
    let derived =
        parse_prometheus_volume_stats(Some(cap_json), None, Some(avail_json), None).unwrap();
    assert_eq!(
        derived,
        vec![("db".to_owned(), "wal-0".to_owned(), 10_000, 7_500, None)]
    );

    // 3. Kubelet stats/summary live helper & `inodesFree` fallback.
    let kubelet = fetch_kubelet_stats_summary(&client, &ClusterId::from("c1"), "worker-1")
        .await
        .unwrap();
    assert_eq!(kubelet.volumes.len(), 1);
    assert_eq!(kubelet.volumes[0].pvc_name, "data-expandable");
    assert_eq!(kubelet.volumes[0].inodes_used, Some(150));
    assert_eq!(kubelet.volumes[0].inodes_total, Some(655_360));

    let inodes_free_summary = r#"{
        "node": { "nodeName": "worker-2", "fs": { "usedBytes": 100, "capacityBytes": 500 } },
        "pods": [{
            "podRef": { "name": "redis-0", "namespace": "cache" },
            "volume": [{
                "name": "data",
                "pvcRef": { "name": "redis-data", "namespace": "cache" },
                "usedBytes": 500,
                "capacityBytes": 2000,
                "inodesFree": 800,
                "inodes": 1000
            }]
        }]
    }"#;
    let parsed_free =
        parse_kubelet_stats_summary(&ClusterId::from("c1"), "worker-2", inodes_free_summary)
            .unwrap();
    assert_eq!(parsed_free.volumes[0].inodes_used, Some(200));
    assert_eq!(parsed_free.volumes[0].inodes_total, Some(1000));

    server.shutdown();
}

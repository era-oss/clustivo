#![cfg(feature = "test-support")]

//! Integration tests for P0 Wave 2 `clustivo-k8s` capabilities against `FakeKubeServer`:
//! - `P0-1`: Ephemeral RBAC impersonation wire headers, secret 403 simulation, header clearing,
//!   preflight `check_impersonate_permission` on `base_client`, and input validation.
//! - `P0-5`: Dynamic fetchers for `PodCertificateRequest`, `Kueue` + `JobSet` (with version
//!   fallback and `403`/`404` tolerance), and `DRA` `ResourceSlice` preservation of
//!   `resourceHealth`, `taints`, `sharedCounters`, and `migProfile`.

use std::collections::BTreeMap;

use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_k8s::{
    ClusterPool, fetch_dra_resources, fetch_kueue_and_jobset_resources,
    fetch_pod_certificate_requests,
};
use clustivo_types::{ClusterId, ErrorKind, ImpersonationSpec};
use kube::Client;
use kube::api::{Api, DynamicObject, GroupVersionKind, ListParams};
use kube::discovery::ApiResource;
use serde_json::{Value, json};

#[tokio::test]
async fn impersonation_sends_and_clears_wire_headers_and_checks_base_client_rbac() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("p0-imp-cluster");
    let session = pool
        .connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    // Initially no impersonation headers are active.
    assert!(pool.active_impersonation(&cid).is_none());
    let _ = pool.list_namespaces(&cid).await.unwrap();
    assert!(server.recorded_impersonation_headers().is_empty());

    // Preflight RBAC check uses base_client and honors denied override.
    let mut extra = BTreeMap::new();
    extra.insert(
        "team".to_owned(),
        vec!["platform".to_owned(), "sre".to_owned()],
    );
    let spec = ImpersonationSpec {
        user: "readonly-dev".to_owned(),
        groups: vec!["developers".to_owned(), "system:authenticated".to_owned()],
        uid: Some("uid-12345".to_owned()),
        extra,
        allow_mutations: false,
    };

    server.set_impersonate_ssar_allowed(Some(false));
    assert!(
        !session
            .rbac
            .check_impersonate_permission(session.base_client(), &spec)
            .await
            .unwrap()
    );
    server.set_impersonate_ssar_allowed(Some(true));
    assert!(
        session
            .rbac
            .check_impersonate_permission(session.base_client(), &spec)
            .await
            .unwrap()
    );

    // Activate impersonation and verify wire headers (including repeated groups & multi-value extra).
    server.set_denied_secrets_impersonated_user(Some("readonly-dev".to_owned()));
    pool.set_session_impersonation(&cid, spec.clone()).unwrap();
    assert_eq!(pool.active_impersonation(&cid), Some(spec));

    server.clear_recorded_impersonation_headers();
    let _ = pool.list_namespaces(&cid).await.unwrap();
    let recorded = server.recorded_impersonation_headers();

    assert!(recorded.contains(&("impersonate-user".to_owned(), "readonly-dev".to_owned())));
    assert!(recorded.contains(&("impersonate-uid".to_owned(), "uid-12345".to_owned())));
    assert!(recorded.contains(&("impersonate-group".to_owned(), "developers".to_owned())));
    assert!(recorded.contains(&(
        "impersonate-group".to_owned(),
        "system:authenticated".to_owned()
    )));
    assert!(recorded.contains(&("impersonate-extra-team".to_owned(), "platform".to_owned())));
    assert!(recorded.contains(&("impersonate-extra-team".to_owned(), "sre".to_owned())));

    // Impersonated effective_client hits 403 Forbidden on Secrets for readonly-dev.
    let gvk = GroupVersionKind::gvk("", "v1", "Secret");
    let ar = ApiResource::from_gvk_with_plural(&gvk, "secrets");
    let imp_client: Client = pool.effective_client(&cid).unwrap();
    let secrets_api: Api<DynamicObject> = Api::namespaced_with(imp_client, "default", &ar);
    let err = secrets_api
        .list(&ListParams::default())
        .await
        .expect_err("readonly-dev must receive 403 on secrets");
    assert!(matches!(err, kube::Error::Api(st) if st.code == 403));

    // Clearing impersonation completely stops impersonation headers and restores base identity.
    pool.clear_session_impersonation(&cid).unwrap();
    assert!(pool.active_impersonation(&cid).is_none());
    server.clear_recorded_impersonation_headers();

    let _ = pool.list_namespaces(&cid).await.unwrap();
    assert!(
        server.recorded_impersonation_headers().is_empty(),
        "expected zero impersonation headers after clear_session_impersonation"
    );
    let base_secrets_api: Api<DynamicObject> =
        Api::namespaced_with(pool.effective_client(&cid).unwrap(), "default", &ar);
    assert!(base_secrets_api.list(&ListParams::default()).await.is_ok());

    server.shutdown();
}

#[tokio::test]
async fn impersonation_rejects_invalid_specs_without_mutating_active_session() {
    let server = FakeKubeServer::start().await.unwrap();
    let pool = ClusterPool::new();
    let cid = ClusterId::from("p0-imp-validate");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let bad_empty = ImpersonationSpec::default();
    assert_eq!(
        pool.set_session_impersonation(&cid, bad_empty)
            .unwrap_err()
            .kind,
        ErrorKind::Validation
    );

    let bad_crlf = ImpersonationSpec {
        user: "alice\r\nX-Injected: evil".to_owned(),
        ..ImpersonationSpec::default()
    };
    assert_eq!(
        pool.set_session_impersonation(&cid, bad_crlf)
            .unwrap_err()
            .kind,
        ErrorKind::Validation
    );

    let bad_too_many_groups = ImpersonationSpec {
        user: "alice".to_owned(),
        groups: (0..17).map(|i| format!("g-{i}")).collect(),
        ..ImpersonationSpec::default()
    };
    assert_eq!(
        pool.set_session_impersonation(&cid, bad_too_many_groups)
            .unwrap_err()
            .kind,
        ErrorKind::Validation
    );

    assert!(pool.active_impersonation(&cid).is_none());
    server.shutdown();
}

#[tokio::test]
async fn fetch_pod_certificate_requests_falls_back_versions_and_tolerates_403_404() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Missing CRD returns empty cleanly.
    let empty = fetch_pod_certificate_requests(&client, Some("default"))
        .await
        .unwrap();
    assert!(empty.is_empty());

    // Seed under v1alpha1 to verify v1 -> v1beta1 -> v1alpha1 fallback.
    server.upsert_object(
        "/apis/certificates.k8s.io/v1alpha1/podcertificaterequests",
        json!({
            "apiVersion": "certificates.k8s.io/v1alpha1",
            "kind": "PodCertificateRequest",
            "metadata": { "name": "checkout-spiffe-0", "namespace": "payments" },
            "spec": {
                "podName": "checkout-0",
                "serviceAccountName": "checkout-sa",
                "signerName": "spiffe.io/workload-signer"
            },
            "status": {
                "conditions": [{ "type": "Issued", "status": "True" }]
            }
        }),
    );

    let items = fetch_pod_certificate_requests(&client, Some("payments"))
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0].get("apiVersion").and_then(Value::as_str),
        Some("certificates.k8s.io/v1alpha1")
    );
    assert_eq!(
        items[0].pointer("/spec/signerName").and_then(Value::as_str),
        Some("spiffe.io/workload-signer")
    );

    // Namespace filter excludes unrelated namespace.
    let other_ns = fetch_pod_certificate_requests(&client, Some("other"))
        .await
        .unwrap();
    assert!(other_ns.is_empty());

    // 403 Forbidden is tolerated gracefully.
    server.set_path_status_override(
        "/apis/certificates.k8s.io/v1/namespaces/payments/podcertificaterequests",
        Some(403),
    );
    let denied = fetch_pod_certificate_requests(&client, Some("payments"))
        .await
        .unwrap();
    assert!(denied.is_empty());

    server.shutdown();
}

#[tokio::test]
async fn fetch_kueue_and_jobset_supports_version_fallback_and_403_tolerance() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Absent CRDs report not detected cleanly.
    let absent = fetch_kueue_and_jobset_resources(&client, None)
        .await
        .unwrap();
    assert!(!absent.kueue_detected);
    assert!(!absent.jobset_detected);
    assert!(absent.all_objects().is_empty());

    // Seed Kueue under v1beta2 (verifies v1beta1 -> v1beta2 fallback) and JobSet under v1alpha2.
    server.upsert_object(
        "/apis/kueue.x-k8s.io/v1beta2/clusterqueues",
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta2",
            "kind": "ClusterQueue",
            "metadata": { "name": "gpu-pool-cq" },
            "spec": { "cohort": "ml-training" }
        }),
    );
    server.upsert_object(
        "/apis/kueue.x-k8s.io/v1beta2/localqueues",
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta2",
            "kind": "LocalQueue",
            "metadata": { "name": "team-a-lq", "namespace": "ml" },
            "spec": { "clusterQueue": "gpu-pool-cq" }
        }),
    );
    server.upsert_object(
        "/apis/kueue.x-k8s.io/v1beta2/workloads",
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta2",
            "kind": "Workload",
            "metadata": { "name": "llm-train-wl", "namespace": "ml" },
            "spec": { "queueName": "team-a-lq", "priority": 100 }
        }),
    );
    server.upsert_object(
        "/apis/kueue.x-k8s.io/v1beta2/resourceflavors",
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta2",
            "kind": "ResourceFlavor",
            "metadata": { "name": "h100-sxm" }
        }),
    );
    server.upsert_object(
        "/apis/jobset.x-k8s.io/v1alpha2/jobsets",
        json!({
            "apiVersion": "jobset.x-k8s.io/v1alpha2",
            "kind": "JobSet",
            "metadata": {
                "name": "distributed-train",
                "namespace": "ml",
                "labels": { "kueue.x-k8s.io/queue-name": "team-a-lq" }
            }
        }),
    );

    let snap = fetch_kueue_and_jobset_resources(&client, Some("ml"))
        .await
        .unwrap();
    assert!(snap.kueue_detected);
    assert!(snap.jobset_detected);
    assert_eq!(snap.cluster_queues.len(), 1);
    assert_eq!(
        snap.cluster_queues[0]
            .get("apiVersion")
            .and_then(Value::as_str),
        Some("kueue.x-k8s.io/v1beta2")
    );
    assert_eq!(snap.local_queues.len(), 1);
    assert_eq!(snap.workloads.len(), 1);
    assert_eq!(snap.resource_flavors.len(), 1);
    assert_eq!(snap.jobsets.len(), 1);
    assert_eq!(snap.all_objects().len(), 5);

    // 403 on ClusterQueue is tolerated without failing JobSet discovery.
    server.set_path_status_override("/apis/kueue.x-k8s.io/v1beta1/clusterqueues", Some(403));
    let partial = fetch_kueue_and_jobset_resources(&client, Some("ml"))
        .await
        .unwrap();
    assert!(partial.cluster_queues.is_empty());
    assert!(partial.jobset_detected);

    server.shutdown();
}

#[tokio::test]
async fn fetch_dra_resources_preserves_health_taints_shared_counters_and_mig_profile() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    server.upsert_object(
        "/apis/resource.k8s.io/v1beta1/resourceslices",
        json!({
            "apiVersion": "resource.k8s.io/v1beta1",
            "kind": "ResourceSlice",
            "metadata": { "name": "node-gpu-0-mig" },
            "spec": {
                "driver": "gpu.nvidia.com",
                "nodeName": "gpu-node-0",
                "pool": { "name": "gpu-node-0", "generation": 1, "resourceSliceCount": 1 },
                "sharedCounters": [
                    { "name": "mig-slices-0", "counters": { "memory": { "value": "80Gi" } } }
                ],
                "devices": [{
                    "name": "mig-1g-10gb-0",
                    "basic": {
                        "attributes": {
                            "migProfile": { "string": "1g.10gb" }
                        },
                        "taints": [{
                            "key": "gpu.nvidia.com/ecc-error",
                            "value": "true",
                            "effect": "NoSchedule"
                        }],
                        "resourceHealth": {
                            "health": "Unhealthy",
                            "message": "uncorrectable ECC error detected"
                        }
                    }
                }]
            }
        }),
    );

    let dra = fetch_dra_resources(&client, None).await.unwrap();
    assert!(dra.detected);
    assert_eq!(dra.resource_slices.len(), 1);
    let slice = &dra.resource_slices[0];
    assert!(
        slice
            .pointer("/spec/sharedCounters/0/name")
            .and_then(Value::as_str)
            == Some("mig-slices-0")
    );
    assert_eq!(
        slice
            .pointer("/spec/devices/0/basic/attributes/migProfile/string")
            .and_then(Value::as_str),
        Some("1g.10gb")
    );
    assert_eq!(
        slice
            .pointer("/spec/devices/0/basic/taints/0/effect")
            .and_then(Value::as_str),
        Some("NoSchedule")
    );
    assert_eq!(
        slice
            .pointer("/spec/devices/0/basic/resourceHealth/health")
            .and_then(Value::as_str),
        Some("Unhealthy")
    );

    server.shutdown();
}

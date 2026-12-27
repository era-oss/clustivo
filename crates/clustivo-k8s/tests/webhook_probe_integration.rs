#![cfg(feature = "test-support")]

//! Integration tests for `probe_webhook_audit_context` and `ClusterPool::probe_webhook_audit_context`
//! against `FakeKubeServer` and a minimal loopback mock for `remainingItemCount`.

use clustivo_k8s::discovery::api_resource_to_kind_ref;
use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_k8s::{ClusterPool, DiscoveredResource, DiscoveryCache, probe_webhook_audit_context};
use clustivo_types::{ClusterId, WebhookObjectProbeStatus};
use kube::api::GroupVersionKind;
use kube::discovery::{ApiCapabilities, ApiResource, Scope, verbs};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn register_crd_in_cache(
    cache: &DiscoveryCache,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
) {
    let gvk = GroupVersionKind::gvk(group, version, kind);
    let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
    let caps = ApiCapabilities {
        scope: if namespaced {
            Scope::Namespaced
        } else {
            Scope::Cluster
        },
        subresources: Vec::new(),
        operations: vec![verbs::GET.to_owned(), verbs::LIST.to_owned()],
    };
    let kind_ref = api_resource_to_kind_ref(&ar, &caps);
    cache.register_resource(
        DiscoveredResource {
            kind_ref,
            api_resource: ar,
            capabilities: caps,
            printer_columns: Vec::new(),
        },
        true,
    );
}

#[tokio::test]
async fn probe_resolves_discovery_and_crd_fallback_labels_counts_and_skips_cluster_scoped() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Update kube-system with custom labels and add a custom critical namespace.
    server.upsert_object(
        "/api/v1/namespaces",
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "kube-system",
                "labels": {
                    "kubernetes.io/metadata.name": "kube-system",
                    "app.kubernetes.io/managed-by": "k8s-system",
                    "env": "system"
                }
            }
        }),
    );
    server.upsert_object(
        "/api/v1/namespaces",
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "kube-node-lease",
                "labels": {
                    "kubernetes.io/metadata.name": "kube-node-lease"
                }
            }
        }),
    );
    server.upsert_object(
        "/api/v1/namespaces",
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "platform-critical",
                "labels": {
                    "tier": "critical"
                }
            }
        }),
    );

    // Seed CRD fallback definitions for a Namespaced CRD and a Cluster-scoped CRD.
    server.upsert_object(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "scaledobjects.keda.sh" },
            "spec": {
                "group": "keda.sh",
                "scope": "Namespaced",
                "names": { "kind": "ScaledObject", "plural": "scaledobjects" },
                "versions": [
                    { "name": "v1alpha1", "served": true, "storage": false },
                    { "name": "v1", "served": true, "storage": true }
                ]
            }
        }),
    );
    server.upsert_object(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "clustertriggerauthentications.keda.sh" },
            "spec": {
                "group": "keda.sh",
                "scope": "Cluster",
                "names": {
                    "kind": "ClusterTriggerAuthentication",
                    "plural": "clustertriggerauthentications"
                },
                "versions": [
                    { "name": "v1alpha1", "served": true, "storage": true }
                ]
            }
        }),
    );

    // Seed 5 VMServiceScrape objects in kube-system (discovered via cache).
    for i in 1..=5 {
        server.upsert_object(
            "/apis/operator.victoriametrics.com/v1beta1/vmservicescrapes",
            json!({
                "apiVersion": "operator.victoriametrics.com/v1beta1",
                "kind": "VMServiceScrape",
                "metadata": {
                    "name": format!("kube-scrape-{i}"),
                    "namespace": "kube-system"
                }
            }),
        );
    }
    // Seed 1 ScaledObject in platform-critical.
    server.upsert_object(
        "/apis/keda.sh/v1/scaledobjects",
        json!({
            "apiVersion": "keda.sh/v1",
            "kind": "ScaledObject",
            "metadata": {
                "name": "critical-scaler",
                "namespace": "platform-critical"
            }
        }),
    );

    // Seed VMServiceScrape in discovery cache; leave KEDA CRDs out to exercise CRD GET fallback.
    let discovery = DiscoveryCache::new();
    register_crd_in_cache(
        &discovery,
        "operator.victoriametrics.com",
        "v1beta1",
        "VMServiceScrape",
        "vmservicescrapes",
        true,
    );

    let webhook_configs = vec![
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "vm-operator" },
            "webhooks": [{
                "name": "vmservicescrape.kb.io",
                "rules": [{
                    "apiGroups": ["operator.victoriametrics.com"],
                    "apiVersions": ["v1beta1"],
                    "resources": ["vmservicescrapes", "vmservicescrapes/status"]
                }]
            }]
        }),
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "keda-admission" },
            "webhooks": [{
                "name": "keda.sh",
                "rules": [{
                    "apiGroups": ["keda.sh"],
                    "apiVersions": ["*"],
                    "resources": ["scaledobjects", "clustertriggerauthentications"]
                }]
            }]
        }),
        // Wildcard and core rules must not trigger CRD GET or object count probes.
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "core-wildcard" },
            "webhooks": [{
                "name": "pods.example.io",
                "rules": [{
                    "apiGroups": ["", "*", "apps"],
                    "apiVersions": ["*"],
                    "resources": ["pods", "*", "deployments"]
                }]
            }]
        }),
    ];

    let ctx = probe_webhook_audit_context(
        &client,
        &discovery,
        &webhook_configs,
        &[
            " platform-critical ".to_owned(),
            String::new(),
            "platform-critical".to_owned(),
        ],
    )
    .await;

    assert_eq!(ctx.critical_namespaces, vec!["platform-critical"]);

    // 1. Discovery + CRD fallback scopes populated accurately.
    let vm_meta = ctx
        .resource_scopes
        .get("operator.victoriametrics.com/vmservicescrapes")
        .expect("VMServiceScrape scope from discovery");
    assert!(vm_meta.namespaced);
    assert_eq!(vm_meta.kind, "VMServiceScrape");
    assert_eq!(vm_meta.version, "v1beta1");

    let so_meta = ctx
        .resource_scopes
        .get("keda.sh/scaledobjects")
        .expect("ScaledObject scope from CRD fallback");
    assert!(so_meta.namespaced);
    assert_eq!(so_meta.kind, "ScaledObject");
    assert_eq!(so_meta.version, "v1");

    let cta_meta = ctx
        .resource_scopes
        .get("keda.sh/clustertriggerauthentications")
        .expect("ClusterTriggerAuthentication scope from CRD fallback");
    assert!(!cta_meta.namespaced);
    assert_eq!(cta_meta.kind, "ClusterTriggerAuthentication");
    assert_eq!(cta_meta.version, "v1alpha1");

    // 2. Namespace labels fetched (with kubernetes.io/metadata.name ensured).
    let ks_labels = ctx
        .namespace_labels
        .get("kube-system")
        .expect("kube-system labels");
    assert_eq!(
        ks_labels
            .get("kubernetes.io/metadata.name")
            .map(String::as_str),
        Some("kube-system")
    );
    assert_eq!(ks_labels.get("env").map(String::as_str), Some("system"));
    assert!(ctx.namespace_labels.contains_key("kube-node-lease"));
    let pc_labels = ctx
        .namespace_labels
        .get("platform-critical")
        .expect("platform-critical labels");
    assert_eq!(
        pc_labels
            .get("kubernetes.io/metadata.name")
            .map(String::as_str),
        Some("platform-critical")
    );
    assert_eq!(pc_labels.get("tier").map(String::as_str), Some("critical"));

    // 3. Existing objects counted accurately.
    let vm_ks = ctx
        .existing_objects
        .get("kube-system|operator.victoriametrics.com/vmservicescrapes")
        .expect("VMServiceScrape count in kube-system");
    assert_eq!(vm_ks.status, WebhookObjectProbeStatus::Counted);
    assert_eq!(vm_ks.count, 5);
    assert_eq!(vm_ks.kind, "VMServiceScrape");

    let so_ks = ctx
        .existing_objects
        .get("kube-system|keda.sh/scaledobjects")
        .expect("ScaledObject count in kube-system");
    assert_eq!(so_ks.status, WebhookObjectProbeStatus::Counted);
    assert_eq!(so_ks.count, 0);

    let so_pc = ctx
        .existing_objects
        .get("platform-critical|keda.sh/scaledobjects")
        .expect("ScaledObject count in platform-critical");
    assert_eq!(so_pc.status, WebhookObjectProbeStatus::Counted);
    assert_eq!(so_pc.count, 1);

    // 4. Cluster-scoped CRD must NOT be probed in kube-system or extra critical namespaces.
    assert!(
        !ctx.existing_objects
            .contains_key("kube-system|keda.sh/clustertriggerauthentications")
    );
    assert!(
        !ctx.existing_objects
            .contains_key("platform-critical|keda.sh/clustertriggerauthentications")
    );
    assert!(
        !ctx.existing_objects
            .keys()
            .any(|k| k.starts_with("kube-node-lease|"))
    );
}

#[tokio::test]
async fn probe_handles_403_and_404_gracefully_without_failing() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    server.set_path_status_override("/api/v1/namespaces/kube-system", Some(403));
    server.set_path_status_override(
        "/apis/operator.victoriametrics.com/v1beta1/namespaces/kube-system/vmservicescrapes",
        Some(403),
    );
    server.set_path_status_override(
        "/apis/monitoring.coreos.com/v1/namespaces/kube-system/servicemonitors",
        Some(404),
    );
    server.set_path_status_override(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/missing.example.io",
        Some(403),
    );

    let discovery = DiscoveryCache::new();
    register_crd_in_cache(
        &discovery,
        "operator.victoriametrics.com",
        "v1beta1",
        "VMServiceScrape",
        "vmservicescrapes",
        true,
    );
    register_crd_in_cache(
        &discovery,
        "monitoring.coreos.com",
        "v1",
        "ServiceMonitor",
        "servicemonitors",
        true,
    );

    let webhook_configs = vec![json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "multi-crd" },
        "webhooks": [{
            "name": "multi.example.io",
            "rules": [
                {
                    "apiGroups": ["operator.victoriametrics.com"],
                    "apiVersions": ["v1beta1"],
                    "resources": ["vmservicescrapes"]
                },
                {
                    "apiGroups": ["monitoring.coreos.com"],
                    "apiVersions": ["v1"],
                    "resources": ["servicemonitors"]
                },
                {
                    "apiGroups": ["example.io"],
                    "apiVersions": ["v1"],
                    "resources": ["missing"]
                }
            ]
        }]
    })];

    let ctx = probe_webhook_audit_context(&client, &discovery, &webhook_configs, &[]).await;

    // 403 on kube-system Namespace GET is silently skipped.
    assert!(!ctx.namespace_labels.contains_key("kube-system"));
    // 403 on missing CRD GET records no resource scope and marks existing_objects SkippedNoPermission.
    assert!(!ctx.resource_scopes.contains_key("example.io/missing"));
    let missing_crd_probe = ctx
        .existing_objects
        .get("kube-system|example.io/missing")
        .expect("missing CRD 403 probe entry");
    assert_eq!(
        missing_crd_probe.status,
        WebhookObjectProbeStatus::SkippedNoPermission
    );
    assert_eq!(missing_crd_probe.count, 0);
    assert!(missing_crd_probe.detail.is_some());

    let vm_probe = ctx
        .existing_objects
        .get("kube-system|operator.victoriametrics.com/vmservicescrapes")
        .expect("VMServiceScrape probe entry");
    assert_eq!(
        vm_probe.status,
        WebhookObjectProbeStatus::SkippedNoPermission
    );
    assert_eq!(vm_probe.count, 0);
    assert!(vm_probe.detail.is_some());

    let sm_probe = ctx
        .existing_objects
        .get("kube-system|monitoring.coreos.com/servicemonitors")
        .expect("ServiceMonitor probe entry");
    assert_eq!(sm_probe.status, WebhookObjectProbeStatus::UnableToVerify);
    assert_eq!(sm_probe.count, 0);
    assert!(sm_probe.detail.is_some());
}

#[tokio::test]
async fn probe_adds_remaining_item_count_to_listed_items() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let Ok(n) = socket.read(&mut buf).await else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or_default();
            let path = first_line.split_whitespace().nth(1).unwrap_or_default();
            let (status, body) = if path.starts_with(
                "/apis/operator.victoriametrics.com/v1beta1/namespaces/kube-system/vmservicescrapes",
            ) {
                assert!(
                    path.contains("limit=50"),
                    "expected limit=50 query param, got: {path}"
                );
                (
                    "200 OK",
                    json!({
                        "apiVersion": "operator.victoriametrics.com/v1beta1",
                        "kind": "VMServiceScrapeList",
                        "metadata": {
                            "resourceVersion": "42",
                            "remainingItemCount": 12
                        },
                        "items": [
                            { "apiVersion": "operator.victoriametrics.com/v1beta1", "kind": "VMServiceScrape", "metadata": { "name": "a", "namespace": "kube-system" } },
                            { "apiVersion": "operator.victoriametrics.com/v1beta1", "kind": "VMServiceScrape", "metadata": { "name": "b", "namespace": "kube-system" } }
                        ]
                    })
                    .to_string(),
                )
            } else {
                (
                    "404 Not Found",
                    json!({
                        "kind": "Status",
                        "apiVersion": "v1",
                        "status": "Failure",
                        "reason": "NotFound",
                        "message": "not found",
                        "code": 404
                    })
                    .to_string(),
                )
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if socket.write_all(response.as_bytes()).await.is_err() {
                continue;
            }
        }
    });

    let uri: http::Uri = format!("http://{addr}").parse().unwrap();
    let cfg = kube::Config::new(uri);
    let client = kube::Client::try_from(cfg).unwrap();

    let discovery = DiscoveryCache::new();
    register_crd_in_cache(
        &discovery,
        "operator.victoriametrics.com",
        "v1beta1",
        "VMServiceScrape",
        "vmservicescrapes",
        true,
    );
    let webhook_configs = vec![json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "vm-operator" },
        "webhooks": [{
            "name": "vmservicescrape.kb.io",
            "rules": [{
                "apiGroups": ["operator.victoriametrics.com"],
                "apiVersions": ["v1beta1"],
                "resources": ["vmservicescrapes"]
            }]
        }]
    })];

    let ctx = probe_webhook_audit_context(&client, &discovery, &webhook_configs, &[]).await;
    server_task.abort();

    let vm_probe = ctx
        .existing_objects
        .get("kube-system|operator.victoriametrics.com/vmservicescrapes")
        .expect("VMServiceScrape probe entry");
    assert_eq!(vm_probe.status, WebhookObjectProbeStatus::Counted);
    assert_eq!(vm_probe.count, 14);
}

#[tokio::test]
async fn pool_probe_returns_default_context_with_normalized_namespaces_when_disconnected() {
    let pool = ClusterPool::new();
    let ctx = pool
        .probe_webhook_audit_context(
            &ClusterId::from("missing-cluster"),
            &[],
            &["  argocd  ".to_owned(), String::new(), "argocd".to_owned()],
        )
        .await;

    assert_eq!(ctx.critical_namespaces, vec!["argocd"]);
    assert!(ctx.resource_scopes.is_empty());
    assert!(ctx.namespace_labels.is_empty());
    assert!(ctx.existing_objects.is_empty());
}

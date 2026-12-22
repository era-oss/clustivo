#![cfg(feature = "test-support")]

//! Integration tests for Lens 2026 Sprints 2–3 Layer 1 Kubernetes discovery, graceful
//! multi-version probing, secret stripping, and ESO redaction against `FakeKubeServer`.

use clustivo_k8s::discovery::api_resource_to_kind_ref;
use clustivo_k8s::fakekube::FakeKubeServer;
use clustivo_k8s::{
    ClusterPool, DiscoveredResource, DiscoveryCache, fetch_argocd_resources,
    fetch_autoscaling_resources, fetch_dra_resources, fetch_eso_resources, fetch_flux_resources,
};
use clustivo_types::{
    ClusterId, ErrorKind, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use kube::api::GroupVersionKind;
use kube::discovery::{ApiCapabilities, ApiResource, Scope, verbs};
use serde_json::{Value, json};

fn register_crd_in_cache(
    cache: &DiscoveryCache,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
    preferred: bool,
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
        preferred,
    );
}

#[tokio::test]
async fn fetch_autoscaling_resources_supports_version_fallback_and_cm_tolerance() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Seed HPA only on v1 to exercise autoscaling v2 -> v1 fallback.
    server.upsert_object(
        "/apis/autoscaling/v1/horizontalpodautoscalers",
        json!({
            "apiVersion": "autoscaling/v1",
            "kind": "HorizontalPodAutoscaler",
            "metadata": { "name": "api-hpa", "namespace": "prod" },
            "spec": { "minReplicas": 2, "maxReplicas": 10 }
        }),
    );
    // KEDA ScaledObject & ScaledJob.
    server.upsert_object(
        "/apis/keda.sh/v1alpha1/scaledobjects",
        json!({
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": { "name": "orders-so", "namespace": "prod" }
        }),
    );
    server.upsert_object(
        "/apis/keda.sh/v1alpha1/scaledjobs",
        json!({
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledJob",
            "metadata": { "name": "batch-sj", "namespace": "prod" }
        }),
    );
    // Karpenter NodePool on v1beta1 (v1 -> v1beta1 fallback) and NodeClaim on v1.
    server.upsert_object(
        "/apis/karpenter.sh/v1beta1/nodepools",
        json!({
            "apiVersion": "karpenter.sh/v1beta1",
            "kind": "NodePool",
            "metadata": { "name": "general-compute" }
        }),
    );
    server.upsert_object(
        "/apis/karpenter.sh/v1/nodeclaims",
        json!({
            "apiVersion": "karpenter.sh/v1",
            "kind": "NodeClaim",
            "metadata": { "name": "general-compute-abc" }
        }),
    );
    // EC2NodeClass on v1beta1.
    server.upsert_object(
        "/apis/karpenter.k8s.aws/v1beta1/ec2nodeclasses",
        json!({
            "apiVersion": "karpenter.k8s.aws/v1beta1",
            "kind": "EC2NodeClass",
            "metadata": { "name": "default" }
        }),
    );
    // VPA.
    server.upsert_object(
        "/apis/autoscaling.k8s.io/v1/verticalpodautoscalers",
        json!({
            "apiVersion": "autoscaling.k8s.io/v1",
            "kind": "VerticalPodAutoscaler",
            "metadata": { "name": "api-vpa", "namespace": "prod" }
        }),
    );
    // Cluster Autoscaler status ConfigMap.
    server.upsert_object(
        "/api/v1/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "cluster-autoscaler-status", "namespace": "kube-system" },
            "data": { "status": "Cluster-autoscaler status at 2026-01-01\nHealth: Healthy" }
        }),
    );

    let snap = fetch_autoscaling_resources(&client, Some("prod"))
        .await
        .unwrap();
    assert!(snap.detected_keda);
    assert!(snap.detected_karpenter);
    assert!(snap.detected_vpa);
    assert!(snap.detected_cluster_autoscaler);
    assert_eq!(snap.hpas.len(), 1);
    assert_eq!(
        snap.hpas[0].get("apiVersion").and_then(Value::as_str),
        Some("autoscaling/v1")
    );
    assert_eq!(snap.scaled_objects.len(), 1);
    assert_eq!(snap.scaled_jobs.len(), 1);
    assert_eq!(snap.node_pools.len(), 1);
    assert_eq!(snap.node_claims.len(), 1);
    assert_eq!(snap.ec2_node_classes.len(), 1);
    assert_eq!(snap.vpas.len(), 1);
    assert!(snap.cluster_autoscaler_status_cm.is_some());
    assert_eq!(snap.all_objects().len(), 8);

    // 403 on cluster-autoscaler-status ConfigMap and HPA is swallowed cleanly.
    server.set_path_status_override(
        "/api/v1/namespaces/kube-system/configmaps/cluster-autoscaler-status",
        Some(403),
    );
    server.set_path_status_override(
        "/apis/autoscaling/v2/namespaces/prod/horizontalpodautoscalers",
        Some(403),
    );
    let snap_403 = fetch_autoscaling_resources(&client, Some("prod"))
        .await
        .unwrap();
    assert!(snap_403.cluster_autoscaler_status_cm.is_none());
    assert!(!snap_403.detected_cluster_autoscaler);
    assert!(snap_403.hpas.is_empty());

    // 401 MUST propagate.
    server.set_force_unauthorized(true);
    let err = fetch_autoscaling_resources(&client, Some("prod"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::SignInNeeded);

    server.shutdown();
}

#[tokio::test]
async fn fetch_dra_resources_falls_back_to_v1beta2_and_tracks_version() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Seed all 4 DRA kinds on v1beta2 so v1 returns 404 and falls back to v1beta2.
    server.upsert_object(
        "/apis/resource.k8s.io/v1beta2/resourceclaims",
        json!({
            "apiVersion": "resource.k8s.io/v1beta2",
            "kind": "ResourceClaim",
            "metadata": { "name": "gpu-claim", "namespace": "ml" }
        }),
    );
    server.upsert_object(
        "/apis/resource.k8s.io/v1beta2/resourceclaimtemplates",
        json!({
            "apiVersion": "resource.k8s.io/v1beta2",
            "kind": "ResourceClaimTemplate",
            "metadata": { "name": "gpu-tmpl", "namespace": "ml" }
        }),
    );
    server.upsert_object(
        "/apis/resource.k8s.io/v1beta2/deviceclasses",
        json!({
            "apiVersion": "resource.k8s.io/v1beta2",
            "kind": "DeviceClass",
            "metadata": { "name": "gpu.nvidia.com" }
        }),
    );
    server.upsert_object(
        "/apis/resource.k8s.io/v1beta2/resourceslices",
        json!({
            "apiVersion": "resource.k8s.io/v1beta2",
            "kind": "ResourceSlice",
            "metadata": { "name": "node-1-slice" }
        }),
    );

    let snap = fetch_dra_resources(&client, Some("ml")).await.unwrap();
    assert!(snap.detected);
    assert_eq!(snap.dra_api_version.as_deref(), Some("v1beta2"));
    assert_eq!(snap.resource_claims.len(), 1);
    assert_eq!(snap.resource_claim_templates.len(), 1);
    assert_eq!(snap.device_classes.len(), 1);
    assert_eq!(snap.resource_slices.len(), 1);
    assert_eq!(snap.all_objects().len(), 4);

    // 403 tolerance.
    server.set_path_status_override("/apis/resource.k8s.io/v1/deviceclasses", Some(403));
    let snap_403 = fetch_dra_resources(&client, Some("ml")).await.unwrap();
    assert!(snap_403.device_classes.is_empty());

    server.shutdown();
}

#[tokio::test]
async fn fetch_argocd_resources_infers_install_ns_and_strips_secret_credentials() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/applications",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": { "name": "payments", "namespace": "gitops-system" }
        }),
    );
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/applicationsets",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "ApplicationSet",
            "metadata": { "name": "microservices", "namespace": "gitops-system" }
        }),
    );
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/appprojects",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "AppProject",
            "metadata": { "name": "default", "namespace": "gitops-system" }
        }),
    );
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/rollouts",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Rollout",
            "metadata": { "name": "checkout", "namespace": "gitops-system" }
        }),
    );
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/analysistemplates",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "AnalysisTemplate",
            "metadata": { "name": "success-rate", "namespace": "gitops-system" }
        }),
    );
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/clusteranalysistemplates",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "ClusterAnalysisTemplate",
            "metadata": { "name": "global-latency" }
        }),
    );
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/analysisruns",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "AnalysisRun",
            "metadata": { "name": "checkout-run-1", "namespace": "gitops-system" }
        }),
    );
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/experiments",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Experiment",
            "metadata": { "name": "ab-exp", "namespace": "gitops-system" }
        }),
    );

    // Seed an Argo CD repo Secret with sensitive fields + a non-Argo Secret that must be ignored.
    server.upsert_object(
        "/api/v1/secrets",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "repo-main",
                "namespace": "gitops-system",
                "labels": { "argocd.argoproj.io/secret-type": "repository" }
            },
            "data": {
                "url": "aHR0cHM6Ly9naXRodWIuY29tL29yZy9yZXBv",
                "name": "bWFpbg==",
                "password": "c3VwZXItc2VjcmV0LXB3",
                "sshPrivateKey": "c3NoLWtleS1ieXRlcw==",
                "tlsClientCertKey": "dGxzLWtleS1ieXRlcw==",
                "githubAppPrivateKey": "Z2gtYXBwLWtleQ=="
            }
        }),
    );
    server.upsert_object(
        "/api/v1/secrets",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "cluster-prod",
                "namespace": "gitops-system",
                "labels": { "argocd.argoproj.io/secret-type": "cluster" }
            },
            "data": {
                "name": "cHJvZA==",
                "server": "aHR0cHM6Ly9wcm9kLmt1YmUuaW50ZXJuYWw=",
                "config": "eyJiZWFyZXJUb2tlbiI6InNlY3JldCJ9"
            }
        }),
    );
    server.upsert_object(
        "/api/v1/secrets",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "unrelated-secret", "namespace": "gitops-system" },
            "data": { "foo": "YmFy" }
        }),
    );
    server.upsert_object(
        "/api/v1/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "argocd-cm", "namespace": "gitops-system" },
            "data": { "url": "https://argocd.example.com" }
        }),
    );

    let snap = fetch_argocd_resources(&client, None, None).await.unwrap();
    assert!(snap.detected_argo_cd);
    assert!(snap.detected_rollouts);
    assert_eq!(snap.install_namespace, "gitops-system");
    assert_eq!(snap.all_objects().len(), 8);
    assert_eq!(snap.settings_secrets.len(), 2);
    assert!(snap.argocd_cm.is_some());
    assert!(snap.argocd_rbac_cm.is_none());
    assert!(snap.argocd_gpg_keys_cm.is_none());

    // Ensure sensitive secret keys are NEVER present in returned JSON.
    let serialized = serde_json::to_string(&snap.settings_secrets).unwrap();
    for forbidden in [
        "c3VwZXItc2VjcmV0LXB3",
        "c3NoLWtleS1ieXRlcw==",
        "dGxzLWtleS1ieXRlcw==",
        "Z2gtYXBwLWtleQ==",
        "eyJiZWFyZXJUb2tlbiI6InNlY3JldCJ9",
    ] {
        assert!(!serialized.contains(forbidden), "leaked {forbidden}");
    }
    assert!(serialized.contains("aHR0cHM6Ly9naXRodWIuY29tL29yZy9yZXBv"));
    assert!(serialized.contains("aHR0cHM6Ly9wcm9kLmt1YmUuaW50ZXJuYWw="));

    // Missing argocd-cm under 403 must degrade to None.
    server.set_path_status_override(
        "/api/v1/namespaces/gitops-system/configmaps/argocd-cm",
        Some(403),
    );
    let snap_403 = fetch_argocd_resources(&client, None, Some("gitops-system"))
        .await
        .unwrap();
    assert!(snap_403.argocd_cm.is_none());

    server.shutdown();
}

#[tokio::test]
async fn fetch_flux_resources_probes_all_10_kinds_with_multi_version_fallback() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Seed older served API versions to exercise v1->v1beta2, v2->v2beta2, v1beta3->v1beta2.
    let entries = [
        (
            "/apis/kustomize.toolkit.fluxcd.io/v1beta2/kustomizations",
            "kustomize.toolkit.fluxcd.io/v1beta2",
            "Kustomization",
            "infra",
        ),
        (
            "/apis/helm.toolkit.fluxcd.io/v2beta2/helmreleases",
            "helm.toolkit.fluxcd.io/v2beta2",
            "HelmRelease",
            "redis",
        ),
        (
            "/apis/source.toolkit.fluxcd.io/v1beta2/gitrepositories",
            "source.toolkit.fluxcd.io/v1beta2",
            "GitRepository",
            "flux-system",
        ),
        (
            "/apis/source.toolkit.fluxcd.io/v1/helmrepositories",
            "source.toolkit.fluxcd.io/v1",
            "HelmRepository",
            "bitnami",
        ),
        (
            "/apis/source.toolkit.fluxcd.io/v1beta2/helmcharts",
            "source.toolkit.fluxcd.io/v1beta2",
            "HelmChart",
            "redis-chart",
        ),
        (
            "/apis/source.toolkit.fluxcd.io/v1beta2/ocirepositories",
            "source.toolkit.fluxcd.io/v1beta2",
            "OCIRepository",
            "app-oci",
        ),
        (
            "/apis/source.toolkit.fluxcd.io/v1beta2/buckets",
            "source.toolkit.fluxcd.io/v1beta2",
            "Bucket",
            "s3-bucket",
        ),
        (
            "/apis/notification.toolkit.fluxcd.io/v1beta3/alerts",
            "notification.toolkit.fluxcd.io/v1beta3",
            "Alert",
            "slack-alert",
        ),
        (
            "/apis/notification.toolkit.fluxcd.io/v1beta2/providers",
            "notification.toolkit.fluxcd.io/v1beta2",
            "Provider",
            "slack",
        ),
        (
            "/apis/notification.toolkit.fluxcd.io/v1/receivers",
            "notification.toolkit.fluxcd.io/v1",
            "Receiver",
            "gh-hook",
        ),
    ];
    for (coll, api_ver, kind, name) in entries {
        // Note: Receiver is probed on ["v1beta3", "v1beta2"], so v1 is intentionally absent to verify graceful empty.
        server.upsert_object(
            coll,
            json!({
                "apiVersion": api_ver,
                "kind": kind,
                "metadata": { "name": name, "namespace": "flux-system" }
            }),
        );
    }

    let snap = fetch_flux_resources(&client, Some("flux-system"))
        .await
        .unwrap();
    assert!(snap.detected);
    assert_eq!(snap.kustomizations.len(), 1);
    assert_eq!(
        snap.kustomizations[0]
            .get("apiVersion")
            .and_then(Value::as_str),
        Some("kustomize.toolkit.fluxcd.io/v1beta2")
    );
    assert_eq!(snap.helm_releases.len(), 1);
    assert_eq!(
        snap.helm_releases[0]
            .get("apiVersion")
            .and_then(Value::as_str),
        Some("helm.toolkit.fluxcd.io/v2beta2")
    );
    assert_eq!(snap.git_repositories.len(), 1);
    assert_eq!(snap.helm_repositories.len(), 1);
    assert_eq!(snap.helm_charts.len(), 1);
    assert_eq!(snap.oci_repositories.len(), 1);
    assert_eq!(snap.buckets.len(), 1);
    assert_eq!(snap.alerts.len(), 1);
    assert_eq!(snap.providers.len(), 1);
    assert!(snap.receivers.is_empty());
    assert_eq!(snap.all_objects().len(), 9);

    server.shutdown();
}

#[tokio::test]
async fn fetch_eso_resources_discovers_generators_falls_back_and_redacts_inline_secrets() {
    let server = FakeKubeServer::start().await.unwrap();
    let client = server.kube_client().unwrap();

    // Seed ExternalSecret on v1beta1 (tests v1 -> v1beta1 fallback).
    server.upsert_object(
        "/apis/external-secrets.io/v1beta1/externalsecrets",
        json!({
            "apiVersion": "external-secrets.io/v1beta1",
            "kind": "ExternalSecret",
            "metadata": { "name": "db-ext", "namespace": "app" }
        }),
    );
    server.upsert_object(
        "/apis/external-secrets.io/v1beta1/secretstores",
        json!({
            "apiVersion": "external-secrets.io/v1beta1",
            "kind": "SecretStore",
            "metadata": { "name": "webhook-store", "namespace": "app" },
            "spec": {
                "provider": {
                    "webhook": {
                        "headers": {
                            "Authorization": "Bearer secret-store-tok",
                            "Accept": "application/json"
                        }
                    }
                }
            }
        }),
    );
    server.upsert_object(
        "/apis/external-secrets.io/v1/clustersecretstores",
        json!({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ClusterSecretStore",
            "metadata": { "name": "global-aws" },
            "spec": {
                "provider": {
                    "aws": { "service": "SecretsManager" }
                }
            }
        }),
    );
    server.upsert_object(
        "/apis/external-secrets.io/v1alpha1/clusterexternalsecrets",
        json!({
            "apiVersion": "external-secrets.io/v1alpha1",
            "kind": "ClusterExternalSecret",
            "metadata": { "name": "shared-certs" }
        }),
    );
    server.upsert_object(
        "/apis/external-secrets.io/v1alpha1/pushsecrets",
        json!({
            "apiVersion": "external-secrets.io/v1alpha1",
            "kind": "PushSecret",
            "metadata": { "name": "push-app-key", "namespace": "app" }
        }),
    );
    server.upsert_object(
        "/apis/generators.external-secrets.io/v1alpha1/fakes",
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "Fake",
            "metadata": { "name": "fake-creds", "namespace": "app" },
            "spec": {
                "data": { "password": "raw-fake-password" }
            }
        }),
    );
    server.upsert_object(
        "/apis/generators.external-secrets.io/v1alpha1/webhooks",
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "Webhook",
            "metadata": { "name": "wh-creds", "namespace": "app" },
            "spec": {
                "headers": { "X-Api-Key": "raw-webhook-apikey" }
            }
        }),
    );
    // Custom generator only discovered via DiscoveryCache.
    server.upsert_object(
        "/apis/generators.external-secrets.io/v1alpha1/customgenerators",
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "CustomGenerator",
            "metadata": { "name": "custom-1", "namespace": "app" }
        }),
    );

    // 1) Without DiscoveryCache -> uses built-in fallback list (finds Fake + Webhook, redacts them).
    let snap_fb = fetch_eso_resources(&client, Some("app"), None)
        .await
        .unwrap();
    assert!(snap_fb.detected);
    assert_eq!(snap_fb.eso_api_version.as_deref(), Some("v1"));
    assert_eq!(snap_fb.external_secrets.len(), 1);
    assert_eq!(snap_fb.secret_stores.len(), 1);
    assert_eq!(snap_fb.cluster_secret_stores.len(), 1);
    assert_eq!(snap_fb.cluster_external_secrets.len(), 1);
    assert_eq!(snap_fb.push_secrets.len(), 1);
    assert_eq!(snap_fb.generators.len(), 2);

    let fb_json = serde_json::to_string(&snap_fb.all_objects()).unwrap();
    assert!(!fb_json.contains("secret-store-tok"));
    assert!(!fb_json.contains("raw-fake-password"));
    assert!(!fb_json.contains("raw-webhook-apikey"));
    assert!(fb_json.contains("[REDACTED]"));

    // 2) With DiscoveryCache containing CustomGenerator -> dynamically discovers CustomGenerator!
    let cache = DiscoveryCache::new();
    register_crd_in_cache(
        &cache,
        "generators.external-secrets.io",
        "v1alpha1",
        "CustomGenerator",
        "customgenerators",
        true,
        true,
    );
    register_crd_in_cache(
        &cache,
        "generators.external-secrets.io",
        "v1alpha1",
        "Fake",
        "fakes",
        true,
        true,
    );
    let snap_disc = fetch_eso_resources(&client, Some("app"), Some(&cache))
        .await
        .unwrap();
    assert_eq!(snap_disc.generators.len(), 2);
    let gen_kinds: Vec<&str> = snap_disc
        .generators
        .iter()
        .filter_map(|g| g.get("kind").and_then(Value::as_str))
        .collect();
    assert!(gen_kinds.contains(&"CustomGenerator"));
    assert!(gen_kinds.contains(&"Fake"));

    // 403 tolerance.
    server.set_path_status_override(
        "/apis/external-secrets.io/v1/clustersecretstores",
        Some(403),
    );
    let snap_403 = fetch_eso_resources(&client, Some("app"), Some(&cache))
        .await
        .unwrap();
    assert!(snap_403.cluster_secret_stores.is_empty());

    server.shutdown();
}

#[tokio::test]
async fn cluster_pool_merge_patch_status_sends_merge_patch_to_status_subresource() {
    let server = FakeKubeServer::start().await.unwrap();
    server.upsert_object(
        "/apis/argoproj.io/v1alpha1/rollouts",
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Rollout",
            "metadata": { "name": "checkout", "namespace": "prod" },
            "spec": { "paused": true },
            "status": {
                "phase": "Paused",
                "pauseConditions": [{ "reason": "CanaryPauseStep" }]
            }
        }),
    );

    let pool = ClusterPool::with_rate_limit(50.0, 100);
    let cid = ClusterId::from("rollout-test");
    pool.connect_with_kube_config(cid.clone(), server.kube_config().unwrap())
        .await
        .unwrap();

    let key = ObjectKey {
        cluster_id: cid,
        kind: ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Rollout".to_owned(),
            plural: "rollouts".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        },
        namespace: Some("prod".to_owned()),
        name: "checkout".to_owned(),
        uid: ResourceUid::new("uid-rollout-checkout"),
    };

    pool.merge_patch_status(
        &key,
        json!({ "status": { "promoteFull": true, "pauseConditions": null } }),
    )
    .await
    .unwrap();

    let patches = server.recorded_status_patches();
    assert_eq!(patches.len(), 1);
    assert_eq!(
        patches[0].0,
        "/apis/argoproj.io/v1alpha1/namespaces/prod/rollouts/checkout/status"
    );
    assert!(
        patches[0]
            .1
            .as_deref()
            .is_some_and(|ct| ct.contains("application/merge-patch+json")),
        "expected application/merge-patch+json, got {:?}",
        patches[0].1
    );

    let updated = server
        .get_object("/apis/argoproj.io/v1alpha1/rollouts", "prod", "checkout")
        .unwrap();
    assert_eq!(
        updated
            .pointer("/status/promoteFull")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(updated.pointer("/status/pauseConditions").is_none());

    server.shutdown();
}

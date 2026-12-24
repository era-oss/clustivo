use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clustivo_helm::{
    argo_rollout_action_patch, build_argo_cd_dashboard_report, build_flux_dashboard_report,
    build_flux_lineage_graph, extract_flux_source_ref, flux_force_at_patch, parse_argo_analysis,
    parse_argo_experiment, parse_argo_rollout, parse_argo_settings_snapshot,
    parse_argocd_application, parse_flux_notification, parse_flux_source, parse_gitops_object,
};
use clustivo_types::{ArgoRolloutAction, ArgoRolloutStrategy, ClusterId, HealthLevel};
use serde_json::json;

#[test]
fn parses_canary_rollout_steps_weights_pause_and_images() {
    let cid = ClusterId::from("prod-us");
    let raw = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Rollout",
        "metadata": {
            "name": "checkout-api",
            "namespace": "payments",
            "uid": "ro-uid-1"
        },
        "spec": {
            "replicas": 6,
            "paused": false,
            "strategy": {
                "canary": {
                    "steps": [
                        { "setWeight": 10 },
                        { "pause": { "duration": "5m" } },
                        { "analysis": { "templates": [{ "templateName": "success-rate" }] } },
                        { "pause": {} },
                        { "setWeight": 100 }
                    ]
                }
            },
            "template": {
                "spec": {
                    "containers": [{ "name": "api", "image": "ghcr.io/org/checkout:v2.5.0" }]
                }
            }
        },
        "status": {
            "phase": "Paused",
            "message": "CanaryPauseStep",
            "readyReplicas": 6,
            "updatedReplicas": 2,
            "currentStepIndex": 3,
            "stableImage": "ghcr.io/org/checkout:v2.4.1",
            "canary": {
                "weights": {
                    "canary": { "weight": 10 }
                }
            },
            "pauseConditions": [{ "reason": "CanaryPauseStep" }]
        }
    });

    let ro = parse_argo_rollout(&cid, &raw).expect("canary rollout");
    assert_eq!(ro.key.uid.as_str(), "ro-uid-1");
    assert_eq!(ro.namespace, "payments");
    assert_eq!(ro.name, "checkout-api");
    assert_eq!(ro.strategy, ArgoRolloutStrategy::Canary);
    assert_eq!(ro.phase, "Paused");
    assert!(ro.paused);
    assert_eq!(ro.replicas_desired, 6);
    assert_eq!(ro.replicas_ready, 6);
    assert_eq!(ro.replicas_updated, 2);
    assert_eq!(ro.current_step_index, Some(3));
    assert_eq!(ro.total_steps, 5);
    assert_eq!(ro.canary_weight, Some(10));
    assert_eq!(
        ro.stable_image.as_deref(),
        Some("ghcr.io/org/checkout:v2.4.1")
    );
    assert_eq!(
        ro.canary_image.as_deref(),
        Some("ghcr.io/org/checkout:v2.5.0")
    );
    assert_eq!(ro.health, HealthLevel::Warning);

    assert!(ro.steps[0].completed && !ro.steps[0].current);
    assert_eq!(ro.steps[0].kind, "setWeight");
    assert_eq!(ro.steps[0].detail, "10%");
    assert!(ro.steps[1].completed);
    assert_eq!(ro.steps[1].detail, "5m");
    assert!(ro.steps[2].completed);
    assert_eq!(ro.steps[2].kind, "analysis");
    assert_eq!(ro.steps[2].detail, "success-rate");
    assert!(!ro.steps[3].completed && ro.steps[3].current && ro.steps[3].paused);
    assert_eq!(ro.steps[3].detail, "manual");
    assert!(!ro.steps[4].completed && !ro.steps[4].current && !ro.steps[4].paused);
}

#[test]
fn parses_blue_green_rollout_and_rejects_non_rollouts() {
    let cid = ClusterId::from("staging");
    let raw = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Rollout",
        "metadata": { "name": "web", "namespace": "app" },
        "spec": {
            "replicas": 4,
            "strategy": {
                "blueGreen": {
                    "activeService": "web-active",
                    "previewService": "web-preview",
                    "autoPromotionEnabled": false
                }
            }
        },
        "status": {
            "phase": "Healthy",
            "readyReplicas": 4,
            "updatedReplicas": 4
        }
    });

    let ro = parse_argo_rollout(&cid, &raw).expect("blue-green rollout");
    assert_eq!(ro.strategy, ArgoRolloutStrategy::BlueGreen);
    assert_eq!(ro.active_service.as_deref(), Some("web-active"));
    assert_eq!(ro.preview_service.as_deref(), Some("web-preview"));
    assert_eq!(ro.auto_promotion_enabled, Some(false));
    assert_eq!(ro.health, HealthLevel::Healthy);
    assert!(!ro.paused);
    assert!(ro.steps.is_empty());

    let deployment = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "web" }
    });
    assert!(parse_argo_rollout(&cid, &deployment).is_none());
}

#[test]
fn builds_all_five_argo_rollout_action_patches() {
    let (main, status) =
        argo_rollout_action_patch(ArgoRolloutAction::PromoteStep, "2026-12-22T00:00:00Z");
    assert_eq!(main, json!({ "spec": { "paused": false } }));
    assert_eq!(
        status,
        Some(json!({ "status": { "pauseConditions": null } }))
    );

    let (main, status) =
        argo_rollout_action_patch(ArgoRolloutAction::PromoteFull, "2026-12-22T00:00:00Z");
    assert_eq!(main, json!({ "spec": { "paused": false } }));
    assert_eq!(
        status,
        Some(json!({ "status": { "promoteFull": true, "pauseConditions": null } }))
    );

    let (main, status) =
        argo_rollout_action_patch(ArgoRolloutAction::Abort, "2026-12-22T00:00:00Z");
    assert_eq!(main, json!({}));
    assert_eq!(status, Some(json!({ "status": { "abort": true } })));

    let (main, status) =
        argo_rollout_action_patch(ArgoRolloutAction::Retry, "2026-12-22T00:00:00Z");
    assert_eq!(main, json!({}));
    assert_eq!(status, Some(json!({ "status": { "abort": false } })));

    let (main, status) =
        argo_rollout_action_patch(ArgoRolloutAction::Restart, "2026-12-22T12:34:56Z");
    assert_eq!(
        main,
        json!({ "spec": { "restartAt": "2026-12-22T12:34:56Z" } })
    );
    assert!(status.is_none());
}

#[test]
fn parses_analysis_template_cluster_template_run_and_experiment() {
    let cid = ClusterId::from("prod");
    let tmpl = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "ClusterAnalysisTemplate",
        "metadata": { "name": "http-success" },
        "spec": {
            "metrics": [
                { "name": "prom", "provider": { "prometheus": { "address": "http://prom" } } },
                { "name": "dd", "provider": { "datadog": {} } },
                { "name": "probe", "provider": { "web": {} } }
            ]
        }
    });
    let parsed_tmpl = parse_argo_analysis(&cid, &tmpl).expect("cluster template");
    assert_eq!(parsed_tmpl.kind, "ClusterAnalysisTemplate");
    assert!(parsed_tmpl.namespace.is_none());
    assert_eq!(parsed_tmpl.metric_count, 3);
    assert_eq!(parsed_tmpl.providers, vec!["datadog", "prometheus", "web"]);
    assert_eq!(parsed_tmpl.phase, "Template");
    assert_eq!(parsed_tmpl.health, HealthLevel::Healthy);

    let run = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AnalysisRun",
        "metadata": { "name": "checkout-abc", "namespace": "payments" },
        "spec": {
            "metrics": [
                { "name": "error-rate", "provider": { "prometheus": {} } },
                { "name": "smoke", "provider": { "job": {} } }
            ]
        },
        "status": {
            "phase": "Failed",
            "metricResults": [
                { "name": "error-rate", "phase": "Successful", "successful": 3, "failed": 0 },
                { "name": "smoke", "phase": "Failed", "successful": 0, "failed": 1, "error": 1 }
            ]
        }
    });
    let parsed_run = parse_argo_analysis(&cid, &run).expect("analysis run");
    assert_eq!(parsed_run.namespace.as_deref(), Some("payments"));
    assert_eq!(parsed_run.pass_count, 3);
    assert_eq!(parsed_run.fail_count, 2);
    assert_eq!(parsed_run.providers, vec!["job", "prometheus"]);
    assert_eq!(parsed_run.health, HealthLevel::Error);

    let exp = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Experiment",
        "metadata": { "name": "exp-1", "namespace": "payments" },
        "spec": { "templates": [{ "name": "baseline" }, { "name": "canary" }] },
        "status": { "phase": "Running", "message": "waiting for duration" }
    });
    let parsed_exp = parse_argo_experiment(&cid, &exp).expect("experiment");
    assert_eq!(parsed_exp.template_count, 2);
    assert_eq!(parsed_exp.phase, "Running");
    assert_eq!(parsed_exp.health, HealthLevel::Pending);
    assert_eq!(parsed_exp.message.as_deref(), Some("waiting for duration"));
}

#[test]
fn argo_settings_strictly_redacts_secrets_and_handles_base64_and_string_data() {
    let secret_b64 = json!({
        "metadata": {
            "name": "repo-platform",
            "namespace": "argocd",
            "labels": { "argocd.argoproj.io/secret-type": "repository" }
        },
        "data": {
            "url": BASE64_STANDARD.encode("https://github.com/org/platform.git"),
            "type": BASE64_STANDARD.encode("git"),
            "project": BASE64_STANDARD.encode("core"),
            "enableOCI": BASE64_STANDARD.encode("true"),
            "insecure": "!!!not-valid-base64!!!",
            "password": BASE64_STANDARD.encode("SUPER_SECRET_PASSWORD"),
            "sshPrivateKey": BASE64_STANDARD.encode("-----BEGIN OPENSSH PRIVATE KEY-----"),
            "tlsClientCertKey": BASE64_STANDARD.encode("TLS_KEY_MATERIAL"),
            "githubAppPrivateKey": BASE64_STANDARD.encode("GH_APP_KEY")
        }
    });
    let secret_creds = json!({
        "metadata": {
            "name": "creds-oci",
            "namespace": "argocd",
            "labels": { "argocd.argoproj.io/secret-type": "repo-creds" }
        },
        "stringData": {
            "url": "oci://ghcr.io/org",
            "type": "helm",
            "enableOCI": "true",
            "insecure": "true",
            "password": "ANOTHER_SECRET_TOKEN"
        }
    });
    let secret_cluster = json!({
        "metadata": {
            "name": "cluster-eu",
            "namespace": "argocd",
            "labels": { "argocd.argoproj.io/secret-type": "cluster" }
        },
        "data": {
            "name": BASE64_STANDARD.encode("prod-eu"),
            "server": BASE64_STANDARD.encode("https://eu.k8s.example.com"),
            "namespaces": BASE64_STANDARD.encode("payments, checkout, "),
            "config": BASE64_STANDARD.encode("{\"bearerToken\":\"TOP_SECRET_BEARER\"}")
        }
    });
    let cm_main = json!({
        "metadata": { "name": "argocd-cm" },
        "data": {
            "url": "https://argocd.example.com",
            "dex.config": "connectors:\n  - config:\n      clientSecret: MY_OAUTH_SECRET",
            "admin.password": "hash123",
            "accounts.alice": "apiKey, login"
        }
    });
    let cm_rbac = json!({
        "metadata": { "name": "argocd-rbac-cm" },
        "data": {
            "policy.default": "role:readonly"
        }
    });
    let cm_gpg = json!({
        "metadata": { "name": "argocd-gpg-keys-cm" },
        "data": {
            "4AEE18F83AFDEB23": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nRAW_KEY_DATA"
        }
    });

    let snap = parse_argo_settings_snapshot(
        "argocd",
        &[secret_b64, secret_creds, secret_cluster],
        &[cm_main, cm_rbac, cm_gpg],
    );
    let serialized = serde_json::to_string(&snap).expect("serialize snapshot");
    for forbidden in [
        "SUPER_SECRET_PASSWORD",
        "OPENSSH PRIVATE KEY",
        "TLS_KEY_MATERIAL",
        "GH_APP_KEY",
        "ANOTHER_SECRET_TOKEN",
        "TOP_SECRET_BEARER",
        "MY_OAUTH_SECRET",
        "hash123",
        "RAW_KEY_DATA",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "snapshot leaked sensitive value: {forbidden}"
        );
    }

    assert_eq!(snap.repositories.len(), 2);
    assert_eq!(
        snap.repositories[1].url,
        "https://github.com/org/platform.git"
    );
    assert!(snap.repositories[1].enable_oci);
    assert!(!snap.repositories[1].insecure);
    assert!(!snap.repositories[1].is_creds_template);
    assert!(snap.repositories[0].is_creds_template);
    assert_eq!(snap.repositories[0].url, "oci://ghcr.io/org");
    assert!(snap.repositories[0].insecure);

    assert_eq!(snap.clusters.len(), 1);
    assert_eq!(snap.clusters[0].name, "prod-eu");
    assert_eq!(snap.clusters[0].namespaces, vec!["payments", "checkout"]);

    assert_eq!(snap.gpg_key_ids, vec!["4AEE18F83AFDEB23"]);
    let dex_entry = snap
        .config_entries
        .iter()
        .find(|e| e.key == "dex.config")
        .unwrap();
    assert_eq!(dex_entry.value_summary, "<redacted>");
    let rbac = snap
        .rbac_entries
        .iter()
        .find(|e| e.key == "policy.default")
        .unwrap();
    assert_eq!(rbac.value_summary, "role:readonly");
}

#[test]
fn builds_argo_cd_dashboard_report_with_appset_counts_and_project_counts() {
    let cid = ClusterId::from("prod");
    let apps = vec![
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": {
                "name": "svc-a",
                "namespace": "gitops",
                "ownerReferences": [{ "kind": "ApplicationSet", "name": "fleet-set" }]
            },
            "spec": { "project": "platform", "source": { "repoURL": "https://example.com/a" } },
            "status": { "sync": { "status": "Synced" }, "health": { "status": "Healthy" } }
        }),
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": {
                "name": "svc-b",
                "namespace": "gitops",
                "ownerReferences": [{ "kind": "ApplicationSet", "name": "fleet-set" }]
            },
            "spec": { "project": "platform", "source": { "repoURL": "https://example.com/b" } },
            "status": { "sync": { "status": "OutOfSync" }, "health": { "status": "Degraded" } }
        }),
    ];
    let app_sets = vec![json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "ApplicationSet",
        "metadata": { "name": "fleet-set", "namespace": "gitops" },
        "spec": { "generators": [{ "list": { "elements": [] } }] }
    })];
    let projects = vec![json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": { "name": "platform", "namespace": "gitops" },
        "spec": { "sourceRepos": ["*"], "destinations": [{ "server": "*", "namespace": "*" }] }
    })];
    let rollouts = vec![json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Rollout",
        "metadata": { "name": "api", "namespace": "apps" },
        "spec": { "strategy": { "canary": { "steps": [{ "setWeight": 20 }] } } },
        "status": { "phase": "Paused", "pauseConditions": [{ "reason": "Manual" }] }
    })];

    let report = build_argo_cd_dashboard_report(
        &cid,
        None,
        &apps,
        &app_sets,
        &projects,
        &rollouts,
        &[],
        &[],
        &[],
        &[],
    );
    assert_eq!(report.install_namespace, "gitops");
    assert!(report.rollouts_installed);
    assert_eq!(report.app_sets[0].generated_app_count, 2);
    assert_eq!(report.projects[0].app_count, 2);
    assert_eq!(report.kpis.apps_total, 2);
    assert_eq!(report.kpis.apps_synced, 1);
    assert_eq!(report.kpis.apps_out_of_sync, 1);
    assert_eq!(report.kpis.apps_healthy, 1);
    assert_eq!(report.kpis.apps_degraded, 1);
    assert_eq!(report.kpis.rollouts_total, 1);
    assert_eq!(report.kpis.rollouts_paused, 1);

    // Empty inputs fall back to "argocd"
    let empty = build_argo_cd_dashboard_report(&cid, None, &[], &[], &[], &[], &[], &[], &[], &[]);
    assert_eq!(empty.install_namespace, "argocd");
    assert!(!empty.rollouts_installed);
}

#[test]
fn parses_flux_sources_and_notifications_across_versions() {
    let cid = ClusterId::from("eu");
    let git_repo = json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1beta2",
        "kind": "GitRepository",
        "metadata": { "name": "infra", "namespace": "flux-system" },
        "spec": { "url": "https://github.com/org/infra", "ref": { "branch": "main" } },
        "status": {
            "artifact": { "revision": "main@sha1:abc" },
            "conditions": [{ "type": "Ready", "status": "True" }]
        }
    });
    let oci = json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1beta2",
        "kind": "OCIRepository",
        "metadata": { "name": "charts", "namespace": "flux-system" },
        "spec": { "url": "oci://ghcr.io/org/charts", "ref": { "tag": "1.2.3" } },
        "status": { "conditions": [{ "type": "Ready", "status": "False", "message": "pull failed" }] }
    });
    let bucket = json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1beta2",
        "kind": "Bucket",
        "metadata": { "name": "manifests", "namespace": "flux-system" },
        "spec": { "endpoint": "s3.amazonaws.com", "bucketName": "k8s-cfg", "provider": "aws", "suspend": true }
    });
    let helm_chart = json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1",
        "kind": "HelmChart",
        "metadata": { "name": "redis", "namespace": "flux-system" },
        "spec": {
            "chart": "redis",
            "version": "19.x",
            "sourceRef": { "kind": "HelmRepository", "name": "bitnami" }
        },
        "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
    });
    let alert = json!({
        "apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
        "kind": "Alert",
        "metadata": { "name": "prod-alerts", "namespace": "flux-system" },
        "spec": { "providerRef": { "name": "slack" }, "eventSeverity": "error" },
        "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
    });
    let provider = json!({
        "apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
        "kind": "Provider",
        "metadata": { "name": "slack", "namespace": "flux-system" },
        "spec": { "type": "slack", "channel": "#ops" }
    });
    let receiver = json!({
        "apiVersion": "notification.toolkit.fluxcd.io/v1",
        "kind": "Receiver",
        "metadata": { "name": "gh-hook", "namespace": "flux-system" },
        "spec": { "type": "github", "resources": [{ "kind": "GitRepository", "name": "infra" }] },
        "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
    });

    let g = parse_flux_source(&cid, &git_repo).expect("git");
    assert_eq!(g.revision.as_deref(), Some("main@sha1:abc"));
    assert_eq!(g.health, HealthLevel::Healthy);
    assert_eq!(g.api_version, "source.toolkit.fluxcd.io/v1beta2");

    let o = parse_flux_source(&cid, &oci).expect("oci");
    assert_eq!(o.reference, "1.2.3");
    assert_eq!(o.health, HealthLevel::Error);
    assert_eq!(o.message.as_deref(), Some("pull failed"));

    let b = parse_flux_source(&cid, &bucket).expect("bucket");
    assert_eq!(b.url, "s3.amazonaws.com/k8s-cfg");
    assert!(b.suspended);
    assert_eq!(b.status, "Suspended");

    let hc = parse_flux_source(&cid, &helm_chart).expect("helmchart");
    assert_eq!(hc.url, "HelmRepository/bitnami");
    assert_eq!(hc.reference, "redis@19.x");

    let a = parse_flux_notification(&cid, &alert).expect("alert");
    assert_eq!(a.detail, "slack (error)");
    let p = parse_flux_notification(&cid, &provider).expect("provider");
    assert_eq!(p.detail, "slack #ops");
    assert!(p.ready && p.status == "Configured");
    let r = parse_flux_notification(&cid, &receiver).expect("receiver");
    assert_eq!(r.detail, "github (1 resource(s))");
}

#[test]
fn builds_flux_lineage_with_depends_on_cross_ns_and_extracts_source_ref() {
    let cid = ClusterId::from("prod");
    let sources_raw = vec![json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1",
        "kind": "GitRepository",
        "metadata": { "name": "flux-system", "namespace": "flux-system" },
        "spec": { "url": "https://github.com/org/gitops", "ref": { "branch": "main" } },
        "status": {
            "artifact": { "revision": "main@a1b2c3" },
            "conditions": [{ "type": "Ready", "status": "True" }]
        }
    })];
    let ks_raw = vec![
        json!({
            "apiVersion": "kustomize.toolkit.fluxcd.io/v1beta2",
            "kind": "Kustomization",
            "metadata": { "name": "infra", "namespace": "flux-system" },
            "spec": {
                "path": "./infra",
                "sourceRef": { "kind": "GitRepository", "name": "flux-system" }
            },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
        }),
        json!({
            "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
            "kind": "Kustomization",
            "metadata": { "name": "apps", "namespace": "team-a" },
            "spec": {
                "path": "./apps",
                "sourceRef": {
                    "kind": "GitRepository",
                    "name": "flux-system",
                    "namespace": "flux-system"
                },
                "dependsOn": [{ "name": "infra", "namespace": "flux-system" }]
            },
            "status": { "conditions": [{ "type": "Ready", "status": "False" }] }
        }),
    ];
    let hr_raw = vec![json!({
        "apiVersion": "helm.toolkit.fluxcd.io/v2beta2",
        "kind": "HelmRelease",
        "metadata": { "name": "redis", "namespace": "team-a" },
        "spec": {
            "chart": {
                "spec": {
                    "chart": "redis",
                    "sourceRef": {
                        "kind": "HelmRepository",
                        "name": "bitnami",
                        "namespace": "flux-system"
                    }
                }
            }
        },
        "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
    })];

    assert_eq!(
        extract_flux_source_ref(&ks_raw[1]),
        Some((
            "GitRepository".to_owned(),
            Some("flux-system".to_owned()),
            "flux-system".to_owned()
        ))
    );
    assert_eq!(
        extract_flux_source_ref(&hr_raw[0]),
        Some((
            "HelmRepository".to_owned(),
            Some("flux-system".to_owned()),
            "bitnami".to_owned()
        ))
    );

    let sources: Vec<_> = sources_raw
        .iter()
        .filter_map(|s| parse_flux_source(&cid, s))
        .collect();
    let graph = build_flux_lineage_graph(&cid, &sources, &ks_raw, &hr_raw);
    assert!(graph.edges.iter().any(|e| {
        e.from_id == "GitRepository/flux-system/flux-system"
            && e.to_id == "Kustomization/team-a/apps"
            && e.relation == "source"
    }));
    assert!(graph.edges.iter().any(|e| {
        e.from_id == "Kustomization/flux-system/infra"
            && e.to_id == "Kustomization/team-a/apps"
            && e.relation == "depends_on"
    }));
    assert!(graph.edges.iter().any(|e| {
        e.from_id == "HelmRepository/flux-system/bitnami"
            && e.to_id == "HelmRelease/team-a/redis"
            && e.relation == "source"
    }));

    let events_raw = vec![
        json!({
            "type": "Normal",
            "reason": "ReconciliationSucceeded",
            "involvedObject": { "kind": "Kustomization", "name": "infra", "namespace": "flux-system" },
            "message": "applied 5 objects",
            "lastTimestamp": "2026-12-22T12:00:00Z"
        }),
        json!({
            "type": "Warning",
            "reason": "FailedScheduling",
            "involvedObject": { "kind": "Pod", "name": "random-pod", "namespace": "default" },
            "message": "unrelated event",
            "lastTimestamp": "2026-12-22T12:01:00Z"
        }),
    ];
    let report =
        build_flux_dashboard_report(&cid, None, &sources_raw, &ks_raw, &hr_raw, &[], &events_raw);
    assert_eq!(report.kpis.sources_ready, 1);
    assert_eq!(report.kpis.kustomizations_total, 2);
    assert_eq!(report.kpis.kustomizations_ready, 1);
    assert_eq!(report.kpis.kustomizations_failed, 1);
    assert_eq!(report.kpis.helm_releases_ready, 1);
    assert_eq!(report.recent_events.len(), 1);
    assert_eq!(report.recent_events[0].involved_name, "infra");

    let force_patch = flux_force_at_patch("2026-12-22T12:05:00Z");
    assert_eq!(
        force_patch["metadata"]["annotations"]["reconcile.fluxcd.io/requestedAt"],
        "2026-12-22T12:05:00Z"
    );
    assert_eq!(
        force_patch["metadata"]["annotations"]["reconcile.fluxcd.io/forceAt"],
        "2026-12-22T12:05:00Z"
    );
}

#[test]
fn argo_multi_source_surfaces_count_and_chart_without_breaking_revision() {
    let cid = ClusterId::from("prod");
    let app = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": { "name": "umbrella", "namespace": "argocd" },
        "spec": {
            "sources": [
                { "repoURL": "https://charts.example.com", "chart": "my-chart", "targetRevision": "1.0.0" },
                { "repoURL": "https://github.com/org/values.git", "targetRevision": "main" }
            ]
        },
        "status": {
            "sync": { "status": "Synced", "revisions": ["1.0.0", "deadbeef"] },
            "health": { "status": "Healthy" }
        }
    });
    let detail = parse_argocd_application(&cid, &app).expect("multi-source app");
    assert_eq!(detail.summary.source_url, "https://charts.example.com");
    assert_eq!(detail.summary.revision, "1.0.0");
    assert_eq!(detail.target_revision, "1.0.0");
    assert_eq!(
        detail.summary.message.as_deref(),
        Some("2 sources (chart: my-chart)")
    );
    assert_eq!(
        parse_gitops_object(&cid, &app)
            .expect("gitops obj")
            .message
            .as_deref(),
        Some("2 sources (chart: my-chart)")
    );
}

#[test]
fn flux_resume_patch_sets_requested_at_and_clears_suspend_annotations() {
    let suspend_patch = clustivo_helm::flux_suspend_patch_at(true, "2026-12-23T10:00:00Z");
    assert_eq!(suspend_patch["spec"]["suspend"], true);
    assert_eq!(
        suspend_patch["metadata"]["annotations"]["clustivo.io/suspendedAt"],
        "2026-12-23T10:00:00Z"
    );

    let resume_patch = clustivo_helm::flux_suspend_patch(false);
    assert_eq!(resume_patch["spec"]["suspend"], false);
    let requested = resume_patch["metadata"]["annotations"]["reconcile.fluxcd.io/requestedAt"]
        .as_str()
        .expect("resume patch must set reconcile.fluxcd.io/requestedAt");
    assert!(requested.ends_with('Z') && requested.len() >= 20);
    assert!(resume_patch["metadata"]["annotations"]["clustivo.io/suspendedAt"].is_null());
}

#[test]
fn flux_full_report_wires_inventory_controllers_deep_dive_and_downstream_impact() {
    use clustivo_helm::{FluxExtendedInputs, build_flux_dashboard_report_full};
    use clustivo_types::{
        ClusterSnapshot, FluxLineageTier, ObjectKey, ResourceKindRef, ResourceRecord, ResourceUid,
    };

    let cid = ClusterId::from("prod-flux");
    let mut snap = ClusterSnapshot {
        cluster_id: cid.clone(),
        ..ClusterSnapshot::default()
    };
    let dep_rec = ResourceRecord {
        key: ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("payments".to_owned()),
            name: "checkout".to_owned(),
            uid: ResourceUid::from("uid-checkout"),
        },
        status_phase: "OOMKilled".to_owned(),
        health: HealthLevel::Error,
        ready_ratio: Some((1, 3)),
        ..ResourceRecord::default()
    };
    let ctrl_dep = ResourceRecord {
        key: ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef::deployment(),
            namespace: Some("flux-system".to_owned()),
            name: "source-controller".to_owned(),
            uid: ResourceUid::from("uid-src-ctrl"),
        },
        status_phase: "Running".to_owned(),
        health: HealthLevel::Healthy,
        ready_ratio: Some((1, 1)),
        ..ResourceRecord::default()
    };
    snap.resources_by_kind.insert(
        ResourceKindRef::deployment().canonical_key(),
        std::sync::Arc::new(vec![dep_rec, ctrl_dep]),
    );

    let sources = vec![json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1",
        "kind": "GitRepository",
        "metadata": { "name": "fleet", "namespace": "flux-system" },
        "spec": { "url": "https://github.com/org/fleet.git", "ref": { "branch": "main" } },
        "status": {
            "artifact": { "revision": "main@sha1:abc", "size": 4096, "digest": "sha256:123456" },
            "conditions": [{ "type": "Ready", "status": "False", "reason": "GitOperationFailed" }]
        }
    })];
    let kustoms = vec![json!({
        "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
        "kind": "Kustomization",
        "metadata": { "name": "payments", "namespace": "flux-system" },
        "spec": {
            "interval": "5m",
            "path": "./payments",
            "sourceRef": { "kind": "GitRepository", "name": "fleet" }
        },
        "status": {
            "lastAppliedRevision": "main@sha1:old",
            "lastAttemptedRevision": "main@sha1:new",
            "inventory": {
                "entries": [{ "id": "payments_checkout_apps_Deployment", "v": "v1" }]
            },
            "conditions": [{ "type": "Ready", "status": "True", "reason": "ReconciliationSucceeded" }]
        }
    })];
    let hrs = vec![json!({
        "apiVersion": "helm.toolkit.fluxcd.io/v2",
        "kind": "HelmRelease",
        "metadata": { "name": "redis", "namespace": "payments" },
        "spec": {
            "values": { "auth": { "password": "secret-value" }, "replicas": 3 },
            "valuesFrom": [{ "kind": "Secret", "name": "redis-secret", "valuesKey": "values.yaml" }]
        },
        "status": {
            "history": [{ "version": 2, "chartName": "redis", "chartVersion": "19.5.0", "status": "deployed" }],
            "conditions": [{ "type": "Ready", "status": "True" }]
        }
    })];
    let rsets = vec![json!({
        "apiVersion": "fluxcd.controlplane.io/v1",
        "kind": "ResourceSet",
        "metadata": { "name": "tenants", "namespace": "flux-system" },
        "spec": { "inputs": [{ "id": "a" }, { "id": "b" }] },
        "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
    })];
    let img_auto = vec![json!({
        "apiVersion": "image.toolkit.fluxcd.io/v1",
        "kind": "ImagePolicy",
        "metadata": { "name": "app-policy", "namespace": "flux-system" },
        "spec": { "imageRepositoryRef": { "name": "app-repo" } },
        "status": { "latestRef": { "tag": "v2.4.1" }, "conditions": [{ "type": "Ready", "status": "True" }] }
    })];

    let report = build_flux_dashboard_report_full(
        &cid,
        None,
        &sources,
        &kustoms,
        &hrs,
        &[],
        &[],
        FluxExtendedInputs {
            resource_sets_raw: &rsets,
            image_automations_raw: &img_auto,
            snapshot: Some(&snap),
            ..FluxExtendedInputs::default()
        },
    );

    assert_eq!(report.controllers.len(), 1);
    assert_eq!(report.controllers[0].name, "source-controller");
    assert_eq!(report.controllers[0].source, "Deployment");
    assert_eq!(report.sources[0].artifact_size_bytes, Some(4096));

    assert_eq!(report.resource_sets.len(), 1);
    assert_eq!(report.resource_sets[0].input_count, 2);
    assert_eq!(report.image_automations.len(), 1);
    assert_eq!(
        report.image_automations[0].latest_tag.as_deref(),
        Some("v2.4.1")
    );

    let ks_deep = report
        .reconciler_details
        .get("Kustomization/flux-system/payments")
        .expect("ks deep dive");
    assert!(ks_deep.has_revision_drift);
    assert_eq!(ks_deep.inventory.len(), 1);
    assert_eq!(ks_deep.inventory[0].kstatus, "Failed");
    assert_eq!(ks_deep.inventory[0].ready_summary.as_deref(), Some("1/3"));

    let hr_deep = report
        .reconciler_details
        .get("HelmRelease/payments/redis")
        .expect("hr deep dive");
    assert_eq!(hr_deep.history.len(), 1);
    assert_eq!(hr_deep.values_from.len(), 1);
    let inline = hr_deep
        .inline_values_redacted
        .as_deref()
        .expect("redacted values");
    assert!(inline.contains("[REDACTED]"));
    assert!(!inline.contains("secret-value"));

    let ks_node = report
        .lineage
        .nodes
        .iter()
        .find(|n| n.id == "Kustomization/flux-system/payments")
        .expect("ks lineage node");
    assert!(ks_node.downstream_impacted);
    let wl_node = report
        .lineage
        .nodes
        .iter()
        .find(|n| n.tier == FluxLineageTier::Workload && n.name == "checkout")
        .expect("workload lineage node");
    assert!(wl_node.downstream_impacted);
}

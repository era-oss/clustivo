//! Comprehensive unit/integration tests for `clustivo-helm`.

use std::io::Write;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clustivo_helm::{
    ArgoSyncResourceTarget, DecodedHelmRelease, GitOpsAppDetail, HelmChartOptions, HelmCli,
    HelmCliError, HelmCliScope, LocalManifestSource, SchemaFieldType, SemVer, VersionSkewLevel,
    argocd_refresh_patch, argocd_sync_patch, argocd_terminate_patch, build_gitops_fleet_matrix,
    build_install_args, build_kustomize_args, build_rollback_args, build_show_args,
    build_template_args, build_uninstall_args, build_upgrade_args, decode_helm_configmap_data,
    decode_helm_configmap_data_with_schema, decode_helm_secret_data,
    decode_helm_secret_data_with_limit, decode_helm_secret_data_with_schema,
    decode_helm_storage_object, decode_helm_storage_object_with_schema,
    detect_local_manifest_source, detect_version_skew, diff_helm_revisions, diff_hunks,
    extract_helm_release_schema, extract_schema_json_from_show_all, extract_values_form_schema,
    extract_values_form_schema_from_str, flux_reconcile_patch, flux_suspend_patch,
    format_unified_diff, lookup_fleet_cell, parse_argocd_app_project, parse_argocd_application,
    parse_argocd_application_set, parse_cli_warnings, parse_flux_git_repository,
    parse_flux_helm_release, parse_flux_kustomization, parse_gitops_object,
    parse_helm_storage_name, parse_rfc3339_epoch_ms, parse_semver, validate_values_against_schema,
};
use clustivo_types::{
    ArgoSyncOptions, ClusterId, ErrorKind, GitOpsAppSummary, GitOpsTool, HelmDiffLineKind,
    HelmStorageDriver,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

#[allow(clippy::expect_used)]
fn encode_helm_release_payload(release_json: &Value, double_base64: bool) -> String {
    let raw = serde_json::to_vec(release_json).expect("serialize release JSON");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&raw).expect("write gzip");
    let compressed = gz.finish().expect("finish gzip");
    let inner = BASE64_STANDARD.encode(compressed);
    if double_base64 {
        BASE64_STANDARD.encode(inner.as_bytes())
    } else {
        inner
    }
}

fn sample_release_json(revision: u32, replicas: u32, image_tag: &str, status: &str) -> Value {
    json!({
        "name": "payments-api",
        "namespace": "payments",
        "version": revision,
        "info": {
            "first_deployed": "2026-01-10T12:00:00Z",
            "last_deployed": "2026-02-15T08:30:45.250Z",
            "description": format!("Upgrade rev {revision}"),
            "status": status,
            "notes": "Access the service at https://payments.internal"
        },
        "chart": {
            "metadata": {
                "name": "payments-api",
                "version": format!("1.2.{revision}"),
                "appVersion": image_tag
            },
            "values": {
                "replicaCount": 1,
                "image": {
                    "repository": "ghcr.io/clustivo/payments",
                    "tag": "v1.0.0"
                },
                "deprecatedFlag": true
            }
        },
        "config": {
            "replicaCount": replicas,
            "image": {
                "tag": image_tag
            },
            "deprecatedFlag": null
        },
        "manifest": format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: payments-api\nspec:\n  replicas: {replicas}\n  template:\n    spec:\n      containers:\n      - name: app\n        image: ghcr.io/clustivo/payments:{image_tag}\n"
        ),
        "hooks": [
            {
                "name": "payments-migrate",
                "kind": "Job",
                "path": "payments-api/templates/migrate.yaml",
                "events": ["pre-upgrade", "post-install"],
                "weight": -5
            }
        ]
    })
}

#[test]
fn parses_helm_storage_object_names() {
    assert_eq!(
        parse_helm_storage_name("sh.helm.release.v1.payments-api.v3"),
        Some(("payments-api".to_owned(), 3))
    );
    assert_eq!(
        parse_helm_storage_name("sh.helm.release.v1.my.dotted.release.v12"),
        Some(("my.dotted.release".to_owned(), 12))
    );
    assert_eq!(parse_helm_storage_name("unrelated-secret"), None);
    assert_eq!(parse_helm_storage_name("sh.helm.release.v1..v1"), None);
    assert_eq!(parse_helm_storage_name("sh.helm.release.v1.app.vabc"), None);
}

#[test]
fn decodes_helm_v3_secret_round_trip() {
    let cid = ClusterId::from("prod-eks");
    let payload =
        encode_helm_release_payload(&sample_release_json(2, 3, "v1.2.0", "deployed"), true);
    let detail = decode_helm_secret_data(&cid, payload.as_bytes()).expect("decode secret");

    assert_eq!(detail.summary.cluster_id, cid);
    assert_eq!(detail.summary.name, "payments-api");
    assert_eq!(detail.summary.namespace, "payments");
    assert_eq!(detail.summary.revision, 2);
    assert_eq!(detail.summary.status, "deployed");
    assert_eq!(detail.summary.chart_name, "payments-api");
    assert_eq!(detail.summary.chart_version, "1.2.2");
    assert_eq!(detail.summary.app_version, "v1.2.0");
    assert_eq!(detail.summary.storage_driver, HelmStorageDriver::Secret);
    assert_eq!(
        detail.summary.updated_epoch_ms,
        parse_rfc3339_epoch_ms("2026-02-15T08:30:45.250Z").unwrap()
    );
    assert_eq!(detail.description, "Upgrade rev 2");
    assert_eq!(
        detail.notes,
        "Access the service at https://payments.internal"
    );
    assert!(detail.user_values_yaml.contains("replicaCount: 3"));
    assert!(
        detail
            .computed_values_yaml
            .contains("repository: ghcr.io/clustivo/payments")
    );
    assert!(detail.computed_values_yaml.contains("tag: v1.2.0"));
    assert!(
        !detail.computed_values_yaml.contains("deprecatedFlag"),
        "null override must prune key from computed values"
    );
    assert!(detail.manifest_yaml.contains("replicas: 3"));
    assert_eq!(detail.hooks.len(), 1);
    assert_eq!(detail.hooks[0].name, "payments-migrate");
    assert_eq!(detail.hooks[0].weight, -5);
    assert_eq!(detail.hooks[0].events, vec!["pre-upgrade", "post-install"]);
}

#[test]
fn decodes_helm_v3_configmap_and_storage_object() {
    let cid = ClusterId::from("dev-k3d");
    let single_b64 =
        encode_helm_release_payload(&sample_release_json(1, 2, "v1.1.0", "superseded"), false);
    let cm_detail =
        decode_helm_configmap_data(&cid, single_b64.as_bytes(), HelmStorageDriver::ConfigMap)
            .expect("decode configmap");
    assert_eq!(
        cm_detail.summary.storage_driver,
        HelmStorageDriver::ConfigMap
    );
    assert_eq!(cm_detail.summary.revision, 1);

    let secret_obj = json!({
        "kind": "Secret",
        "metadata": {
            "name": "sh.helm.release.v1.payments-api.v4",
            "namespace": "payments"
        },
        "data": {
            "release": encode_helm_release_payload(
                &sample_release_json(4, 5, "v1.4.0", "deployed"),
                true
            )
        }
    });
    let from_obj = decode_helm_storage_object(&cid, &secret_obj).expect("decode secret obj");
    assert_eq!(from_obj.summary.revision, 4);
    assert_eq!(from_obj.summary.app_version, "v1.4.0");
}

#[test]
fn rejects_gzip_bomb_exceeding_size_limit() {
    let cid = ClusterId::from("test");
    let huge_notes = "A".repeat(128 * 1024);
    let raw_json = serde_json::to_vec(&json!({
        "name": "bomb",
        "namespace": "default",
        "version": 1,
        "info": { "status": "deployed", "notes": huge_notes }
    }))
    .unwrap();
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&raw_json).unwrap();
    let compressed = gz.finish().unwrap();
    let double = BASE64_STANDARD.encode(BASE64_STANDARD.encode(compressed).as_bytes());

    let err = decode_helm_secret_data_with_limit(&cid, double.as_bytes(), 16 * 1024)
        .expect_err("must reject gzip payload larger than limit");
    assert_eq!(err.kind, ErrorKind::Helm);
    assert!(
        err.message
            .contains("exceeds maximum decompressed size limit")
    );
}

#[test]
fn rejects_corrupt_base64_and_invalid_json() {
    let cid = ClusterId::from("test");
    let err = decode_helm_secret_data(&cid, b"!!!not-base64!!!").unwrap_err();
    assert_eq!(err.kind, ErrorKind::Helm);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"{not valid json").unwrap();
    let double = BASE64_STANDARD.encode(BASE64_STANDARD.encode(gz.finish().unwrap()).as_bytes());
    let err = decode_helm_secret_data(&cid, double.as_bytes()).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Helm);
    assert!(err.message.contains("JSON"));
}

#[test]
fn diffs_two_helm_revisions_with_hunk_stats() {
    let cid = ClusterId::from("staging");
    let r1 = decode_helm_secret_data(
        &cid,
        encode_helm_release_payload(&sample_release_json(1, 2, "v1.0.0", "superseded"), true)
            .as_bytes(),
    )
    .unwrap();
    let r2 = decode_helm_secret_data(
        &cid,
        encode_helm_release_payload(&sample_release_json(2, 4, "v1.2.0", "deployed"), true)
            .as_bytes(),
    )
    .unwrap();

    let diff = diff_helm_revisions(&r1, &r2);
    assert_eq!(diff.from_revision, 1);
    assert_eq!(diff.to_revision, 2);
    assert_eq!(diff.values_added, 2);
    assert_eq!(diff.values_removed, 2);
    assert_eq!(diff.manifest_added, 2);
    assert_eq!(diff.manifest_removed, 2);
    assert!(
        diff.manifest_diff
            .iter()
            .any(|l| l.kind == HelmDiffLineKind::Added && l.text.contains("replicas: 4"))
    );
    assert!(
        diff.manifest_diff
            .iter()
            .any(|l| l.kind == HelmDiffLineKind::Removed && l.text.contains("replicas: 2"))
    );

    let hunks = diff_hunks(&r1.manifest_yaml, &r2.manifest_yaml, 1);
    assert!(!hunks.is_empty());
    assert_eq!(hunks.iter().map(|h| h.added).sum::<usize>(), 2);
    assert_eq!(hunks.iter().map(|h| h.removed).sum::<usize>(), 2);

    let unified = format_unified_diff("rev1", "rev2", &r1.manifest_yaml, &r2.manifest_yaml, 1);
    assert!(unified.contains("--- rev1"));
    assert!(unified.contains("+++ rev2"));
    assert!(unified.contains("+  replicas: 4"));
}

#[test]
fn parses_rfc3339_with_offsets() {
    assert_eq!(parse_rfc3339_epoch_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_rfc3339_epoch_ms("1970-01-01T01:00:00+01:00"), Some(0));
    assert_eq!(
        parse_rfc3339_epoch_ms("1970-01-01T00:00:01.5Z"),
        Some(1_500)
    );
    assert_eq!(parse_rfc3339_epoch_ms("not-a-timestamp"), None);
}

#[test]
fn helm_cli_arg_builders_pin_scope_without_shell() {
    let scope = HelmCliScope {
        kubeconfig: Some(PathBuf::from("/etc/kube/config")),
        kube_context: Some("prod-eks".to_owned()),
        namespace: Some("payments".to_owned()),
        ..HelmCliScope::default()
    };
    let opts = HelmChartOptions {
        version: Some("2.1.0".to_owned()),
        values_yaml: Some("replicaCount: 3\n".to_owned()),
        set_values: vec![("image.tag".to_owned(), "v2$(whoami)".to_owned())],
        create_namespace: true,
        dry_run: true,
        wait: true,
        atomic: true,
        install_if_missing: true,
    };

    let install = build_install_args(&scope, "api", "repo/api", &opts);
    assert_eq!(install[0], "install");
    assert!(install.contains(&"--kubeconfig".to_owned()));
    assert!(install.contains(&"--kube-context".to_owned()));
    assert!(install.contains(&"prod-eks".to_owned()));
    assert!(install.contains(&"--namespace".to_owned()));
    assert!(install.contains(&"-f".to_owned()));
    assert!(install.contains(&"-".to_owned()));
    assert!(install.contains(&"image.tag=v2$(whoami)".to_owned()));
    assert_eq!(
        &install[install.len() - 3..],
        &["--".to_owned(), "api".to_owned(), "repo/api".to_owned()]
    );

    let upgrade = build_upgrade_args(&scope, "api", "repo/api", &opts);
    assert!(upgrade.contains(&"--install".to_owned()));
    assert_eq!(
        &upgrade[upgrade.len() - 3..],
        &["--".to_owned(), "api".to_owned(), "repo/api".to_owned()]
    );

    let rollback = build_rollback_args(&scope, "api", 2, true, true);
    assert_eq!(rollback[0], "rollback");
    assert!(rollback.contains(&"--dry-run".to_owned()));
    assert_eq!(
        &rollback[rollback.len() - 3..],
        &["--".to_owned(), "api".to_owned(), "2".to_owned()]
    );

    let uninstall = build_uninstall_args(&scope, "api", true, false);
    assert!(uninstall.contains(&"--keep-history".to_owned()));
    assert_eq!(
        &uninstall[uninstall.len() - 2..],
        &["--".to_owned(), "api".to_owned()]
    );

    let template = build_template_args(&scope, "api", "repo/api", &opts);
    assert!(template.contains(&"--dry-run=client".to_owned()));
    assert!(!template.contains(&"--wait".to_owned()));
    assert_eq!(
        &template[template.len() - 3..],
        &["--".to_owned(), "api".to_owned(), "repo/api".to_owned()]
    );
}

#[test]
fn helm_cli_returns_not_installed_for_missing_binary() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let err = rt.block_on(async {
        let cli = HelmCli::with_binary("/nonexistent/clustivo-missing-helm-binary");
        cli.version()
            .await
            .expect_err("expected NotInstalled error for missing binary")
    });
    assert!(matches!(err, HelmCliError::NotInstalled { .. }));
    let app_err: clustivo_types::AppError = err.into();
    assert_eq!(app_err.kind, ErrorKind::Helm);
}

#[test]
fn parses_argocd_and_flux_gitops_objects_and_patches() {
    let cid = ClusterId::from("prod-eks");

    let argo_app = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": { "name": "payments", "namespace": "argocd" },
        "spec": {
            "source": {
                "repoURL": "https://github.com/org/gitops.git",
                "targetRevision": "main"
            },
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "payments"
            }
        },
        "status": {
            "sync": { "status": "Synced", "revision": "abc123def" },
            "health": { "status": "Healthy" },
            "resources": [
                {
                    "group": "apps",
                    "version": "v1",
                    "kind": "Deployment",
                    "namespace": "payments",
                    "name": "payments-api",
                    "status": "Synced",
                    "health": { "status": "Healthy" }
                }
            ]
        }
    });
    let detail: GitOpsAppDetail = parse_argocd_application(&cid, &argo_app).expect("argo app");
    assert_eq!(detail.summary.tool, GitOpsTool::ArgoCd);
    assert_eq!(detail.summary.sync_status, "Synced");
    assert_eq!(detail.summary.health_status, "Healthy");
    assert_eq!(detail.summary.revision, "abc123def");
    assert_eq!(detail.managed_resources.len(), 1);
    assert_eq!(detail.managed_resources[0].kind, "Deployment");
    assert_eq!(
        parse_gitops_object(&cid, &argo_app).unwrap().name,
        "payments"
    );

    let flux_ks = json!({
        "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
        "kind": "Kustomization",
        "metadata": { "name": "apps", "namespace": "flux-system" },
        "spec": {
            "path": "./clusters/prod",
            "suspend": false,
            "targetNamespace": "default",
            "sourceRef": { "kind": "GitRepository", "name": "infra" }
        },
        "status": {
            "lastAppliedRevision": "main@sha1:999",
            "conditions": [
                { "type": "Ready", "status": "True", "message": "Applied revision: main@sha1:999" }
            ],
            "inventory": {
                "entries": [
                    { "id": "default_web_apps_Deployment", "v": "v1" }
                ]
            }
        }
    });
    let ks_detail = parse_flux_kustomization(&cid, &flux_ks).expect("flux kustomization");
    assert_eq!(ks_detail.summary.tool, GitOpsTool::FluxKustomization);
    assert_eq!(ks_detail.summary.sync_status, "Synced");
    assert_eq!(ks_detail.managed_resources.len(), 1);
    assert_eq!(ks_detail.managed_resources[0].name, "web");
    assert_eq!(ks_detail.managed_resources[0].group, "apps");

    let flux_hr = json!({
        "apiVersion": "helm.toolkit.fluxcd.io/v2",
        "kind": "HelmRelease",
        "metadata": { "name": "ingress-nginx", "namespace": "networking" },
        "spec": {
            "suspend": true,
            "chart": {
                "spec": {
                    "chart": "ingress-nginx",
                    "version": "4.11.0",
                    "sourceRef": { "name": "ingress-repo" }
                }
            }
        },
        "status": {
            "conditions": [
                { "type": "Ready", "status": "False", "message": "suspended" }
            ]
        }
    });
    let hr_detail = parse_flux_helm_release(&cid, &flux_hr).expect("flux helm release");
    assert_eq!(hr_detail.summary.tool, GitOpsTool::FluxHelmRelease);
    assert!(hr_detail.summary.suspended);
    assert_eq!(hr_detail.summary.sync_status, "Suspended");
    assert_eq!(hr_detail.summary.source_url, "ingress-repo/ingress-nginx");

    let flux_repo = json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1",
        "kind": "GitRepository",
        "metadata": { "name": "infra", "namespace": "flux-system" },
        "spec": {
            "url": "https://github.com/org/infra.git",
            "ref": { "branch": "main" }
        },
        "status": {
            "artifact": { "revision": "main@sha1:abc" },
            "conditions": [{ "type": "Ready", "status": "True", "message": "stored artifact" }]
        }
    });
    let repo_sum = parse_flux_git_repository(&cid, &flux_repo).expect("flux git repo");
    assert_eq!(repo_sum.reference, "main");
    assert_eq!(repo_sum.revision, "main@sha1:abc");
    assert_eq!(repo_sum.ready_status, "True");

    assert_eq!(
        argocd_refresh_patch(true)["metadata"]["annotations"]["argocd.argoproj.io/refresh"],
        "hard"
    );
    assert_eq!(
        flux_reconcile_patch("2026-01-01T00:00:00Z")["metadata"]["annotations"]["reconcile.fluxcd.io/requestedAt"],
        "2026-01-01T00:00:00Z"
    );
    assert_eq!(flux_suspend_patch(true)["spec"]["suspend"], true);
}

#[test]
fn parses_argocd_application_set_and_app_project() {
    let cid = ClusterId::from("mgmt-cluster");

    let appset = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "ApplicationSet",
        "metadata": { "name": "fleet-payments", "namespace": "argocd" },
        "spec": {
            "generators": [
                { "list": { "elements": [ { "env": "dev" }, { "env": "prod" } ] } },
                { "clusters": { "selector": { "matchLabels": { "tier": "prod" } } } },
                { "git": { "repoURL": "https://github.com/org/fleet.git" } },
                { "matrix": { "generators": [ {}, {} ] } }
            ],
            "template": {
                "metadata": { "name": "payments-{{env}}", "namespace": "argocd" },
                "spec": {
                    "project": "platform",
                    "source": {
                        "repoURL": "https://github.com/org/payments.git",
                        "targetRevision": "release-2.0"
                    },
                    "destination": {
                        "server": "https://prod.example.com",
                        "namespace": "payments"
                    }
                }
            }
        },
        "status": {
            "conditions": [
                {
                    "type": "ErrorOccurred",
                    "status": "False",
                    "message": "Successfully generated parameters",
                    "lastTransitionTime": "2026-03-01T10:00:00Z"
                }
            ]
        }
    });

    let summary = parse_argocd_application_set(&cid, &appset).expect("parse appset");
    assert_eq!(summary.name, "fleet-payments");
    assert_eq!(summary.template_project, "platform");
    assert_eq!(summary.template_target_revision, "release-2.0");
    assert_eq!(summary.template_destination_namespace, "payments");
    assert_eq!(summary.generators.len(), 4);
    assert_eq!(summary.generators[0].kind, "list");
    assert_eq!(summary.generators[0].detail, "2 element(s)");
    assert_eq!(summary.generators[1].kind, "clusters");
    assert_eq!(summary.generators[1].detail, "tier=prod");
    assert_eq!(summary.generators[2].kind, "git");
    assert_eq!(
        summary.generators[2].detail,
        "https://github.com/org/fleet.git"
    );
    assert_eq!(summary.generators[3].kind, "matrix");
    assert_eq!(summary.generators[3].detail, "2 nested generator(s)");
    assert_eq!(summary.conditions.len(), 1);
    assert_eq!(summary.conditions[0].condition_type, "ErrorOccurred");

    let project = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "AppProject",
        "metadata": { "name": "platform", "namespace": "argocd" },
        "spec": {
            "description": "Core platform services",
            "sourceRepos": ["https://github.com/org/*"],
            "destinations": [
                { "server": "https://kubernetes.default.svc", "namespace": "platform", "name": "in-cluster" }
            ],
            "clusterResourceWhitelist": [
                { "group": "", "kind": "Namespace" }
            ],
            "clusterResourceBlacklist": [
                { "group": "rbac.authorization.k8s.io", "kind": "ClusterRole" }
            ],
            "namespaceResourceWhitelist": [
                { "group": "apps", "kind": "Deployment" }
            ],
            "roles": [ { "name": "dev" }, { "name": "ops" } ]
        }
    });

    let proj = parse_argocd_app_project(&cid, &project).expect("parse app project");
    assert_eq!(proj.name, "platform");
    assert_eq!(proj.description, "Core platform services");
    assert_eq!(proj.source_repos, vec!["https://github.com/org/*"]);
    assert_eq!(proj.destinations.len(), 1);
    assert_eq!(proj.destinations[0].namespace, "platform");
    assert_eq!(proj.cluster_resource_whitelist.len(), 1);
    assert_eq!(proj.cluster_resource_whitelist[0].kind, "Namespace");
    assert_eq!(proj.cluster_resource_blacklist.len(), 1);
    assert_eq!(proj.namespace_resource_whitelist.len(), 1);
    assert_eq!(proj.roles_count, 2);
}

#[test]
fn builds_argocd_sync_patch_with_full_options_and_resource_subset() {
    let opts = ArgoSyncOptions {
        prune: true,
        dry_run: true,
        apply_only: true,
        force: true,
        revision: Some("v2.4.1".to_owned()),
    };
    let resources = vec![
        ArgoSyncResourceTarget {
            group: "apps".to_owned(),
            kind: "Deployment".to_owned(),
            name: "payments-api".to_owned(),
            namespace: Some("payments".to_owned()),
        },
        ArgoSyncResourceTarget {
            group: String::new(),
            kind: "Service".to_owned(),
            name: "payments-svc".to_owned(),
            namespace: None,
        },
    ];

    let patch = argocd_sync_patch(&opts, &resources);
    let sync = &patch["operation"]["sync"];
    assert_eq!(sync["prune"], true);
    assert_eq!(sync["dryRun"], true);
    assert_eq!(sync["revision"], "v2.4.1");
    assert_eq!(sync["syncOptions"], json!(["ApplyOnly=true"]));
    assert_eq!(sync["syncStrategy"]["apply"]["force"], true);
    assert_eq!(sync["resources"].as_array().unwrap().len(), 2);
    assert_eq!(sync["resources"][0]["kind"], "Deployment");
    assert_eq!(sync["resources"][0]["namespace"], "payments");
    assert!(sync["resources"][1].get("namespace").is_none());

    let default_patch = argocd_sync_patch(&ArgoSyncOptions::default(), &[]);
    assert_eq!(default_patch["operation"]["sync"]["prune"], false);
    assert_eq!(default_patch["operation"]["sync"]["dryRun"], false);
    assert!(default_patch["operation"]["sync"].get("revision").is_none());
    assert!(
        default_patch["operation"]["sync"]
            .get("syncOptions")
            .is_none()
    );
    assert!(
        default_patch["operation"]["sync"]
            .get("syncStrategy")
            .is_none()
    );
    assert!(
        default_patch["operation"]["sync"]
            .get("resources")
            .is_none()
    );

    assert!(argocd_terminate_patch()["operation"].is_null());
}

#[test]
fn builds_multi_cluster_gitops_fleet_matrix() {
    let apps = vec![
        GitOpsAppSummary {
            cluster_id: ClusterId::from("prod-eu"),
            tool: GitOpsTool::ArgoCd,
            namespace: "argocd".to_owned(),
            name: "payments".to_owned(),
            sync_status: "Synced".to_owned(),
            health_status: "Healthy".to_owned(),
            revision: "abc123".to_owned(),
            source_url: "https://git/payments".to_owned(),
            suspended: false,
            message: None,
        },
        GitOpsAppSummary {
            cluster_id: ClusterId::from("prod-us"),
            tool: GitOpsTool::FluxKustomization,
            namespace: "flux-system".to_owned(),
            name: "ingress".to_owned(),
            sync_status: "OutOfSync".to_owned(),
            health_status: "Degraded".to_owned(),
            revision: "main@111".to_owned(),
            source_url: "GitRepository/infra".to_owned(),
            suspended: false,
            message: Some("drift detected".to_owned()),
        },
        GitOpsAppSummary {
            cluster_id: ClusterId::from("prod-us"),
            tool: GitOpsTool::FluxHelmRelease,
            namespace: "flux-system".to_owned(),
            name: "payments".to_owned(),
            sync_status: "Suspended".to_owned(),
            health_status: "Unknown".to_owned(),
            revision: "1.4.0".to_owned(),
            source_url: "repo/payments".to_owned(),
            suspended: true,
            message: None,
        },
    ];

    let matrix = build_gitops_fleet_matrix(&apps);
    assert_eq!(
        matrix.clusters,
        vec![ClusterId::from("prod-eu"), ClusterId::from("prod-us")]
    );
    assert_eq!(matrix.apps, vec!["ingress", "payments"]);
    assert_eq!(matrix.cells.len(), 3);

    let eu_payments =
        lookup_fleet_cell(&matrix, "payments", &ClusterId::from("prod-eu")).expect("eu cell");
    assert_eq!(eu_payments.tool, GitOpsTool::ArgoCd);
    assert_eq!(eu_payments.sync_status, "Synced");

    let us_payments =
        lookup_fleet_cell(&matrix, "payments", &ClusterId::from("prod-us")).expect("us cell");
    assert_eq!(us_payments.tool, GitOpsTool::FluxHelmRelease);
    assert!(us_payments.suspended);

    assert!(lookup_fleet_cell(&matrix, "ingress", &ClusterId::from("prod-eu")).is_none());
}

#[test]
fn extracts_helm_values_schema_and_validates_values() {
    let schema_json = r##"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Payments API Chart",
        "description": "Configuration options",
        "type": "object",
        "required": ["replicaCount", "image"],
        "definitions": {
            "envMode": {
                "type": "string",
                "enum": ["dev", "staging", "prod"],
                "default": "dev"
            }
        },
        "properties": {
            "replicaCount": {
                "type": "integer",
                "description": "Number of pods",
                "default": 2,
                "minimum": 1,
                "maximum": 20
            },
            "cpuWeight": {
                "type": ["number", "null"],
                "exclusiveMinimum": 0.0
            },
            "enabled": {
                "type": "boolean",
                "default": true
            },
            "mode": {
                "$ref": "#/definitions/envMode"
            },
            "image": {
                "type": "object",
                "required": ["repository"],
                "properties": {
                    "repository": { "type": "string", "minLength": 3 },
                    "tag": { "type": "string", "default": "latest" }
                }
            },
            "hosts": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "type": "string", "format": "hostname" }
            }
        }
    }"##;

    let form = extract_values_form_schema_from_str(schema_json).expect("extract schema");
    assert_eq!(form.title.as_deref(), Some("Payments API Chart"));
    assert_eq!(form.fields.len(), 6);

    let find = |k: &str| form.fields.iter().find(|f| f.key == k).expect("field");
    assert_eq!(find("replicaCount").field_type, SchemaFieldType::Integer);
    assert!(find("replicaCount").required);
    assert_eq!(find("replicaCount").constraints.minimum, Some(1.0));
    assert_eq!(find("replicaCount").constraints.maximum, Some(20.0));
    assert_eq!(find("cpuWeight").field_type, SchemaFieldType::Number);
    assert_eq!(find("enabled").field_type, SchemaFieldType::Boolean);
    assert_eq!(find("mode").field_type, SchemaFieldType::Enum);
    assert_eq!(find("mode").constraints.enum_values.len(), 3);
    assert_eq!(find("image").field_type, SchemaFieldType::Object);
    assert_eq!(find("image").children.len(), 2);
    assert_eq!(find("hosts").field_type, SchemaFieldType::Array);
    assert!(find("hosts").constraints.unique_items);
    assert_eq!(
        find("hosts")
            .item_schema
            .as_ref()
            .unwrap()
            .constraints
            .format
            .as_deref(),
        Some("hostname")
    );

    let valid = json!({
        "replicaCount": 3,
        "cpuWeight": 1.5,
        "enabled": true,
        "mode": "prod",
        "image": { "repository": "ghcr.io/org/api", "tag": "v1.0" },
        "hosts": ["a.example.com", "b.example.com"]
    });
    assert!(validate_values_against_schema(&form, &valid).is_empty());

    let invalid = json!({
        "replicaCount": 0,
        "cpuWeight": 0.0,
        "mode": "unknown",
        "image": { "repository": "x" },
        "hosts": ["dup.example.com", "dup.example.com"]
    });
    let errs = validate_values_against_schema(&form, &invalid);
    assert!(errs.len() >= 5, "expected multiple errors, got: {errs:?}");
}

#[test]
fn detects_cli_version_skew_for_kubectl_and_helm() {
    assert_eq!(
        parse_semver("v1.31.2+k3s1"),
        Some(SemVer {
            major: 1,
            minor: 31,
            patch: 2
        })
    );
    assert_eq!(
        parse_semver(r#"{"clientVersion":{"gitVersion":"v1.30.4"}}"#),
        Some(SemVer {
            major: 1,
            minor: 30,
            patch: 4
        })
    );
    assert_eq!(
        parse_semver("v3.16.3+g7877b45"),
        Some(SemVer {
            major: 3,
            minor: 16,
            patch: 3
        })
    );

    let kubectl_ok = detect_version_skew("kubectl", "v1.32.0", "v1.31.4");
    assert_eq!(kubectl_ok.level, VersionSkewLevel::Compatible);
    assert_eq!(kubectl_ok.minor_delta, Some(1));

    let kubectl_warn = detect_version_skew("kubectl", "v1.29.0", "v1.31.4");
    assert_eq!(kubectl_warn.level, VersionSkewLevel::MinorSkewWarning);
    assert_eq!(kubectl_warn.minor_delta, Some(-2));

    let kubectl_bad = detect_version_skew("kubectl", "v1.27.0", "v1.31.4");
    assert_eq!(kubectl_bad.level, VersionSkewLevel::UnsupportedSkew);

    let helm_ok = detect_version_skew("helm", "v3.16.4", "v1.31.0");
    assert_eq!(helm_ok.level, VersionSkewLevel::Compatible);

    let helm_warn = detect_version_skew("helm", "v3.16.4", "v1.32.0");
    assert_eq!(helm_warn.level, VersionSkewLevel::MinorSkewWarning);

    let helm_bad = detect_version_skew("helm", "v3.12.0", "v1.32.0");
    assert_eq!(helm_bad.level, VersionSkewLevel::UnsupportedSkew);

    let helm_v2 = detect_version_skew("helm", "v2.17.0", "v1.31.0");
    assert_eq!(helm_v2.level, VersionSkewLevel::UnsupportedSkew);

    let unknown = detect_version_skew("kubectl", "unknown", "v1.31.0");
    assert_eq!(unknown.level, VersionSkewLevel::Unknown);
}

#[test]
fn show_args_warnings_and_local_manifest_detection() {
    assert_eq!(
        build_show_args("readme", "bitnami/nginx", Some("18.1.0")),
        vec![
            "show",
            "readme",
            "--version",
            "18.1.0",
            "--",
            "bitnami/nginx"
        ]
    );
    assert_eq!(
        build_kustomize_args(std::path::Path::new("/tmp/overlay")),
        vec!["kustomize", "--", "/tmp/overlay"]
    );
    assert_eq!(
        build_kustomize_args(std::path::Path::new("--enable-helm")),
        vec!["kustomize", "--", "--enable-helm"]
    );

    let warnings = parse_cli_warnings(
        "INFO ok\nlevel=INFO msg=\"all good\"\nWARNING: Kubernetes configuration file is group-readable\nlevel=WARN msg=\"deprecated flag\"\nwarning: deprecated API\n",
    );
    assert_eq!(warnings.len(), 3);

    let show_all = "name: demo\nversion: 1.0.0\n---\n{\"$schema\":\"https://json-schema.org/draft-07/schema#\",\"properties\":{\"replicas\":{\"type\":\"integer\"}}}\n---\n# Demo README\n";
    let extracted = extract_schema_json_from_show_all(show_all).expect("extracted schema");
    assert!(extracted.get("properties").is_some());

    // Local dir detection & plain YAML render
    let base = std::env::temp_dir().join(format!("clustivo-helm-test-{}", std::process::id()));
    if base.exists() {
        std::fs::remove_dir_all(&base).expect("clean stale temp dir");
    }
    let chart_dir = base.join("chart");
    let kust_dir = base.join("kust");
    let yaml_dir = base.join("plain");
    std::fs::create_dir_all(&chart_dir).unwrap();
    std::fs::create_dir_all(&kust_dir).unwrap();
    std::fs::create_dir_all(&yaml_dir).unwrap();
    std::fs::write(chart_dir.join("Chart.yaml"), "name: demo\nversion: 0.1.0\n").unwrap();
    std::fs::write(
        chart_dir.join("values.schema.json"),
        r#"{"type":"object","properties":{"replicas":{"type":"integer"}}}"#,
    )
    .unwrap();
    std::fs::write(kust_dir.join("kustomization.yaml"), "resources: []\n").unwrap();
    std::fs::write(yaml_dir.join("01-ns.yaml"), "kind: Namespace\n").unwrap();
    std::fs::write(yaml_dir.join("02-cm.yml"), "kind: ConfigMap\n").unwrap();

    assert!(matches!(
        detect_local_manifest_source(&chart_dir).unwrap(),
        LocalManifestSource::HelmChart(_)
    ));
    assert!(matches!(
        detect_local_manifest_source(&kust_dir).unwrap(),
        LocalManifestSource::KustomizeDir(_)
    ));
    assert!(matches!(
        detect_local_manifest_source(&yaml_dir).unwrap(),
        LocalManifestSource::PlainYamlDir(_)
    ));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let cli = HelmCli::new();
        let schema = cli
            .show_schema(&chart_dir.display().to_string(), None)
            .await
            .expect("local schema")
            .expect("schema present");
        assert!(schema.get("properties").is_some());

        let rendered = cli
            .render_local_directory(
                &yaml_dir,
                "plain-release",
                &HelmCliScope::default(),
                &HelmChartOptions::default(),
            )
            .await
            .expect("render plain yaml dir");
        assert!(rendered.rendered_yaml.contains("kind: Namespace"));
        assert!(rendered.rendered_yaml.contains("---"));
        assert!(rendered.rendered_yaml.contains("kind: ConfigMap"));

        // DR-28: render_local_directory validates & canonicalizes dir (rejecting empty/missing
        // and safely rendering a directory whose basename starts with `--`).
        assert!(
            cli.render_local_directory(
                std::path::Path::new(""),
                "plain-release",
                &HelmCliScope::default(),
                &HelmChartOptions::default(),
            )
            .await
            .is_err()
        );
        let dash_dir = base.join("--enable-helm");
        std::fs::create_dir_all(&dash_dir).unwrap();
        std::fs::write(dash_dir.join("01-cm.yaml"), "kind: ConfigMap\n").unwrap();
        let dash_rendered = cli
            .render_local_directory(
                &dash_dir,
                "dash-release",
                &HelmCliScope::default(),
                &HelmChartOptions::default(),
            )
            .await
            .expect("canonicalized leading-dash dir should render safely");
        assert!(dash_rendered.rendered_yaml.contains("kind: ConfigMap"));

        // DR-43: show_schema rejects oversized values.schema.json (> 1 MiB) and symlinks.
        let big_chart = base.join("big-schema-chart");
        std::fs::create_dir_all(&big_chart).unwrap();
        std::fs::write(big_chart.join("Chart.yaml"), "name: big\nversion: 0.1.0\n").unwrap();
        let big_schema_path = big_chart.join("values.schema.json");
        let big_file = std::fs::File::create(&big_schema_path).unwrap();
        big_file.set_len(1024 * 1024 + 1).unwrap();
        drop(big_file);
        let big_err = cli
            .show_schema(&big_chart.display().to_string(), None)
            .await
            .expect_err("oversized values.schema.json must be rejected");
        assert!(matches!(big_err, HelmCliError::Io { .. }));

        #[cfg(unix)]
        {
            let sym_chart = base.join("sym-schema-chart");
            std::fs::create_dir_all(&sym_chart).unwrap();
            std::fs::write(sym_chart.join("Chart.yaml"), "name: sym\nversion: 0.1.0\n").unwrap();
            let outside_schema = base.join("outside.schema.json");
            std::fs::write(&outside_schema, r#"{"type":"object"}"#).unwrap();
            std::os::unix::fs::symlink(&outside_schema, sym_chart.join("values.schema.json"))
                .unwrap();
            let sym_err = cli
                .show_schema(&sym_chart.display().to_string(), None)
                .await
                .expect_err("symlinked values.schema.json must be rejected");
            assert!(matches!(sym_err, HelmCliError::Io { .. }));

            let sym_chart_dir = base.join("sym-chart-dir");
            std::os::unix::fs::symlink(&chart_dir, &sym_chart_dir).unwrap();
            let sym_dir_err = cli
                .show_schema(&sym_chart_dir.display().to_string(), None)
                .await
                .expect_err("symlinked chart dir must be rejected by show_schema");
            assert!(matches!(sym_dir_err, HelmCliError::Io { .. }));
        }
    });

    std::fs::remove_dir_all(&base).expect("cleanup temp dir");
}

#[test]
fn helm_cli_rejects_flag_injection_in_release_chart_repo_and_query() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    rt.block_on(async {
        let cli = HelmCli::with_binary("/nonexistent/should-never-be-spawned-helm");
        let scope = HelmCliScope::default();
        let opts = HelmChartOptions::default();

        // Leading-dash flag injection in release, chart, repo name/url, query, scope, version.
        assert!(
            cli.install(&scope, "--post-renderer=/tmp/evil", "bitnami/nginx", &opts)
                .await
                .is_err()
        );
        assert!(
            cli.install(&scope, "rel", "--post-renderer=/tmp/evil", &opts)
                .await
                .is_err()
        );
        assert!(
            cli.upgrade(&scope, "rel", "-f/etc/passwd", &opts)
                .await
                .is_err()
        );
        assert!(
            cli.template_dry_run(&scope, "rel", "--post-renderer=/bin/sh", &opts)
                .await
                .is_err()
        );
        assert!(cli.rollback(&scope, "-n", 1, true, false).await.is_err());
        assert!(cli.uninstall(&scope, "--all", false, true).await.is_err());
        assert!(
            cli.repo_add("-evil", "https://charts.example.com", false)
                .await
                .is_err()
        );
        assert!(
            cli.repo_add("good", "--insecure-skip-tls-verify", false)
                .await
                .is_err()
        );
        assert!(
            cli.repo_update(Some("--fail-on-repo-update-fail"))
                .await
                .is_err()
        );
        assert!(cli.search_repo("--devel", false).await.is_err());
        assert!(
            cli.show_readme("--ca-file=/etc/passwd", None)
                .await
                .is_err()
        );
        assert!(
            cli.show_values("bitnami/nginx", Some("--devel"))
                .await
                .is_err()
        );
        assert!(cli.show_chart("", None).await.is_err());

        // NUL/CR/LF and empty args rejected in positional and scope/version args.
        assert!(cli.search_repo("nginx\n--devel", false).await.is_err());
        assert!(cli.search_repo("", false).await.is_err());
        let bad_scope = HelmCliScope {
            kubeconfig: None,
            kube_context: Some("--evil-ctx".to_owned()),
            namespace: None,
            ..HelmCliScope::default()
        };
        assert!(
            cli.install(&bad_scope, "rel", "bitnami/nginx", &opts)
                .await
                .is_err()
        );
        let bad_ns_scope = HelmCliScope {
            kubeconfig: None,
            kube_context: None,
            namespace: Some("prod\r\n--evil".to_owned()),
            ..HelmCliScope::default()
        };
        assert!(
            cli.uninstall(&bad_ns_scope, "rel", false, true)
                .await
                .is_err()
        );
        let bad_as_scope = HelmCliScope {
            kube_as_user: Some("--admin".to_owned()),
            ..HelmCliScope::default()
        };
        assert!(
            cli.install(&bad_as_scope, "rel", "bitnami/nginx", &opts)
                .await
                .is_err()
        );
        let bad_group_scope = HelmCliScope {
            kube_as_groups: vec!["ok".to_owned(), "bad\n--flag".to_owned()],
            ..HelmCliScope::default()
        };
        assert!(
            cli.install(&bad_group_scope, "rel", "bitnami/nginx", &opts)
                .await
                .is_err()
        );
        let bad_uid_scope = HelmCliScope {
            kube_as_uid: Some("-uid".to_owned()),
            ..HelmCliScope::default()
        };
        assert!(
            cli.install(&bad_uid_scope, "rel", "bitnami/nginx", &opts)
                .await
                .is_err()
        );
        let bad_opts = HelmChartOptions {
            version: Some("-1.0.0".to_owned()),
            ..HelmChartOptions::default()
        };
        assert!(
            cli.upgrade(&scope, "rel", "bitnami/nginx", &bad_opts)
                .await
                .is_err()
        );
    });

    // Verify repo_add places flags before `--` and positional args after `--`.
    let repo_add =
        clustivo_helm::build_repo_add_args("bitnami", "https://charts.bitnami.com/bitnami", true);
    assert_eq!(
        repo_add,
        vec![
            "repo",
            "add",
            "--force-update",
            "--",
            "bitnami",
            "https://charts.bitnami.com/bitnami"
        ]
    );
}

#[cfg(unix)]
#[test]
fn read_plain_yaml_directory_rejects_symlinks() {
    use std::os::unix::fs::symlink;

    let base =
        std::env::temp_dir().join(format!("clustivo-helm-symlink-test-{}", std::process::id()));
    if base.exists() {
        std::fs::remove_dir_all(&base).expect("clean stale temp dir");
    }
    let yaml_dir = base.join("manifests");
    std::fs::create_dir_all(&yaml_dir).expect("mkdir");
    let secret_outside = base.join("outside-secret.yaml");
    std::fs::write(&secret_outside, "kind: Secret\ndata:\n  pw: c2VjcmV0\n").expect("write");
    std::fs::write(yaml_dir.join("01-cm.yaml"), "kind: ConfigMap\n").expect("write");
    symlink(&secret_outside, yaml_dir.join("02-escape.yaml")).expect("symlink");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let err = rt.block_on(async {
        HelmCli::new()
            .render_local_directory(
                &yaml_dir,
                "rel",
                &HelmCliScope::default(),
                &HelmChartOptions::default(),
            )
            .await
            .unwrap_err()
    });
    let msg = err.to_string();
    assert!(
        msg.contains("symlink"),
        "expected symlink rejection error, got: {msg}"
    );

    std::fs::remove_dir_all(&base).expect("cleanup");
}

#[cfg(unix)]
#[test]
fn helm_cli_enforces_timeout_and_output_limit() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let base =
        std::env::temp_dir().join(format!("clustivo-helm-limits-test-{}", std::process::id()));
    if base.exists() {
        std::fs::remove_dir_all(&base).expect("clean stale temp dir");
    }
    std::fs::create_dir_all(&base).expect("mkdir");

    let write_script = |name: &str, body: &str| {
        let path = base.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write script");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).expect("chmod");
        path
    };

    let slow_script = write_script("slow-helm", "sleep 10");
    let loud_script = write_script("loud-helm", "head -c 8192 /dev/zero | tr '\\0' 'A'");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let slow_cli = HelmCli::with_binary(&slow_script).with_timeout(Duration::from_millis(150));
        let timeout_err = slow_cli.version().await.unwrap_err();
        assert!(
            timeout_err.to_string().contains("timed out"),
            "expected timeout error, got: {timeout_err}"
        );

        let loud_cli = HelmCli::with_binary(&loud_script).with_max_output_bytes(512);
        let cap_err = loud_cli.version().await.unwrap_err();
        assert!(
            cap_err
                .to_string()
                .contains("exceeded maximum capture limit"),
            "expected output limit error, got: {cap_err}"
        );
    });

    std::fs::remove_dir_all(&base).expect("cleanup");
}

fn count_schema_nodes(fields: &[clustivo_helm::SchemaFieldDescriptor]) -> usize {
    fields
        .iter()
        .map(|f| {
            1 + count_schema_nodes(&f.children)
                + f.item_schema
                    .as_deref()
                    .map_or(0, |item| 1 + count_schema_nodes(&item.children))
        })
        .sum()
}

#[test]
fn schema_extractor_handles_cyclic_refs_nullable_and_regex_pattern() {
    use std::time::Instant;

    let cyclic_4branch = json!({
        "$defs": {
            "node": {
                "type": "object",
                "properties": {
                    "a": { "$ref": "#/$defs/node" },
                    "b": { "$ref": "#/$defs/node" },
                    "c": { "$ref": "#/$defs/node" },
                    "d": { "$ref": "#/$defs/node" }
                }
            }
        },
        "type": "object",
        "properties": {
            "root": { "$ref": "#/$defs/node" }
        }
    });
    let started = Instant::now();
    let form = clustivo_helm::extract_values_form_schema(&cyclic_4branch).expect("cyclic schema");
    let elapsed = started.elapsed();
    let total_nodes = count_schema_nodes(&form.fields);
    assert!(
        elapsed.as_millis() < 500,
        "cyclic schema took too long: {elapsed:?}"
    );
    assert!(
        total_nodes <= 20,
        "expected <= 20 nodes for cyclic schema, got {total_nodes}"
    );

    // Root self-reference `"$ref": "#"`
    let root_self_ref = json!({
        "$ref": "#"
    });
    let self_form =
        clustivo_helm::extract_values_form_schema(&root_self_ref).expect("root self ref");
    assert!(self_form.fields.is_empty());

    let prop_root_ref = json!({
        "type": "object",
        "properties": {
            "selfNode": { "$ref": "#" }
        }
    });
    let prop_self_form =
        clustivo_helm::extract_values_form_schema(&prop_root_ref).expect("prop root ref");
    assert_eq!(count_schema_nodes(&prop_self_form.fields), 1);

    // Nullable union type + pattern validation
    let schema = json!({
        "type": "object",
        "properties": {
            "optionalHost": {
                "type": ["string", "null"],
                "pattern": "^[a-z0-9.-]+$"
            },
            "tag": {
                "type": "string",
                "pattern": "^v[0-9]+\\.[0-9]+\\.[0-9]+$"
            }
        }
    });
    let parsed = clustivo_helm::extract_values_form_schema(&schema).expect("nullable/pattern");
    assert!(
        validate_values_against_schema(&parsed, &json!({ "optionalHost": null, "tag": "v1.2.3" }))
            .is_empty()
    );
    let errs = validate_values_against_schema(
        &parsed,
        &json!({ "optionalHost": "INVALID_HOST!", "tag": "latest" }),
    );
    assert_eq!(errs.len(), 2, "expected 2 pattern errors, got: {errs:?}");
    assert!(errs.iter().all(|e| e.contains("does not match pattern")));
}

#[test]
fn decoder_handles_uncompressed_json_explicit_nulls_and_strict_storage_names() {
    let cid = ClusterId::from("legacy-cluster");

    // 1. Uncompressed Helm v3 JSON release (single base64 for ConfigMap, double for Secret)
    let raw_json = serde_json::to_vec(&json!({
        "name": "uncompressed-app",
        "namespace": "default",
        "version": 1,
        "info": {
            "status": "deployed",
            "description": null,
            "notes": null,
            "first_deployed": null,
            "last_deployed": null
        },
        "chart": {
            "metadata": {
                "name": "demo",
                "version": "1.0.0",
                "appVersion": null
            }
        },
        "manifest": null,
        "hooks": [
            {
                "name": "pre-hook",
                "kind": "Job",
                "path": "templates/hook.yaml",
                "events": null,
                "weight": null
            }
        ]
    }))
    .unwrap();
    let single_b64 = BASE64_STANDARD.encode(&raw_json);
    let double_b64 = BASE64_STANDARD.encode(single_b64.as_bytes());

    let detail =
        decode_helm_secret_data(&cid, double_b64.as_bytes()).expect("decode uncompressed secret");
    assert_eq!(detail.summary.name, "uncompressed-app");
    assert_eq!(detail.summary.app_version, "");
    assert_eq!(detail.manifest_yaml, "");
    assert_eq!(detail.notes, "");
    assert_eq!(detail.hooks.len(), 1);
    assert!(detail.hooks[0].events.is_empty());

    // Enforce max_bytes on uncompressed payloads too
    let too_big = decode_helm_secret_data_with_limit(&cid, double_b64.as_bytes(), 32)
        .expect_err("uncompressed payload exceeding limit must fail");
    assert!(too_big.message.contains("exceeds maximum"));

    // 2. Strict revision parsing in parse_helm_storage_name
    assert_eq!(parse_helm_storage_name("sh.helm.release.v1.app.v+1"), None);
    assert_eq!(parse_helm_storage_name("sh.helm.release.v1.app.v0"), None);
    assert_eq!(parse_helm_storage_name("sh.helm.release.v1.app.v-1"), None);
    assert_eq!(
        parse_helm_storage_name("sh.helm.release.v1.app.v1"),
        Some(("app".to_owned(), 1))
    );
}

#[test]
fn gitops_handles_flux_v2_chart_ref_argo_multisource_and_underscore_inventory() {
    let cid = ClusterId::from("prod-eu");

    // Flux v2 HelmRelease with spec.chartRef
    let flux_hr_v2 = json!({
        "apiVersion": "helm.toolkit.fluxcd.io/v2",
        "kind": "HelmRelease",
        "metadata": { "name": "podinfo", "namespace": "apps" },
        "spec": {
            "chartRef": {
                "kind": "OCIRepository",
                "name": "podinfo-oci",
                "namespace": "flux-system"
            }
        },
        "status": {
            "lastAppliedRevision": "6.7.0",
            "lastAttemptedRevision": "6.7.0",
            "conditions": [{ "type": "Ready", "status": "True" }]
        }
    });
    let hr = parse_flux_helm_release(&cid, &flux_hr_v2).expect("flux v2 chartRef");
    assert_eq!(
        hr.summary.source_url,
        "OCIRepository/flux-system/podinfo-oci"
    );
    assert_eq!(hr.summary.revision, "6.7.0");
    assert_eq!(hr.target_revision, "6.7.0");

    // Argo CD multi-source Application + automated.enabled == false
    let argo_multi = json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": { "name": "platform-stack", "namespace": "argocd" },
        "spec": {
            "sources": [
                {
                    "repoURL": "https://charts.example.com",
                    "chart": "platform",
                    "targetRevision": "2.4.0"
                },
                {
                    "repoURL": "https://github.com/org/values.git",
                    "targetRevision": "main"
                }
            ],
            "syncPolicy": {
                "automated": {
                    "enabled": false
                }
            },
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": "platform"
            }
        },
        "status": {
            "sync": {
                "status": "Synced",
                "revisions": ["2.4.0", "deadbeef"]
            },
            "health": { "status": "Healthy" }
        }
    });
    let argo = parse_argocd_application(&cid, &argo_multi).expect("argo multi-source");
    assert_eq!(argo.summary.source_url, "https://charts.example.com");
    assert_eq!(argo.summary.revision, "2.4.0");
    assert_eq!(argo.target_revision, "2.4.0");
    assert!(argo.summary.suspended);

    // Flux inventory with underscores in resource name + core group
    let flux_ks = json!({
        "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
        "kind": "Kustomization",
        "metadata": { "name": "rbac-sync", "namespace": "flux-system" },
        "spec": {
            "sourceRef": { "kind": "GitRepository", "name": "infra" }
        },
        "status": {
            "conditions": [{ "type": "Ready", "status": "True" }],
            "inventory": {
                "entries": [
                    { "id": "default_my_role_rbac.authorization.k8s.io_Role", "v": "v1" },
                    { "id": "default_my_cm__ConfigMap", "v": "v1" }
                ]
            }
        }
    });
    let ks = parse_flux_kustomization(&cid, &flux_ks).expect("flux inventory");
    assert_eq!(ks.managed_resources.len(), 2);
    assert_eq!(ks.managed_resources[0].namespace, "default");
    assert_eq!(ks.managed_resources[0].name, "my_role");
    assert_eq!(ks.managed_resources[0].group, "rbac.authorization.k8s.io");
    assert_eq!(ks.managed_resources[0].kind, "Role");
    assert_eq!(ks.managed_resources[1].name, "my_cm");
    assert_eq!(ks.managed_resources[1].group, "");
    assert_eq!(ks.managed_resources[1].kind, "ConfigMap");
}

#[test]
fn helm_v4_cli_warnings_skew_and_hardened_show_all_schema_extraction() {
    // Helm v4 slog warnings
    let v4_stderr = "time=2026-12-19T00:00:00Z level=WARN msg=\"--dry-run is deprecated\"\nlevel=INFO msg=\"done\"\nlevel=warn msg=\"custom\"\n";
    let parsed_warnings = parse_cli_warnings(v4_stderr);
    assert_eq!(parsed_warnings.len(), 2);
    assert!(parsed_warnings[0].contains("level=WARN"));
    assert!(parsed_warnings[1].contains("level=warn"));

    // Helm v4 version skew detection
    let skew_bad = detect_version_skew("helm", "v4.3.2+g8346aaa", "v1.20.0");
    assert_eq!(skew_bad.level, VersionSkewLevel::UnsupportedSkew);
    assert!(skew_bad.minor_delta.is_some());

    let skew_ok = detect_version_skew("helm", "v4.3.2+g8346aaa", "v1.35.0");
    assert_eq!(skew_ok.level, VersionSkewLevel::Compatible);

    let skew_warn = detect_version_skew("helm", "v4.3.2+g8346aaa", "v1.33.0");
    assert_eq!(skew_warn.level, VersionSkewLevel::MinorSkewWarning);

    // Hardened extract_schema_json_from_show_all: README snippet must NOT hijack real schema
    let show_all_with_readme_snippet = r#"name: demo
version: 1.0.0
---
# Demo Chart README

Example JSON snippet:
```json
{ "properties": { "fake": { "type": "string" } } }
```
---
{
  "$schema": "https://json-schema.org/draft-07/schema#",
  "type": "object",
  "properties": {
    "replicas": { "type": "integer", "description": "line1\n---\nline2" }
  }
}
"#;
    let schema = extract_schema_json_from_show_all(show_all_with_readme_snippet)
        .expect("must extract real schema");
    assert!(schema.pointer("/properties/replicas").is_some());
    assert!(schema.pointer("/properties/fake").is_none());

    // README snippet alone without a real schema must return None
    let readme_only = "name: demo\n---\n# README\n{ \"properties\": {} }\n";
    assert!(extract_schema_json_from_show_all(readme_only).is_none());
}

#[cfg(unix)]
#[test]
fn helm_cli_handles_empty_repo_list_null_json_and_v4_atomic_flag() {
    use std::os::unix::fs::PermissionsExt;

    let base = std::env::temp_dir().join(format!(
        "clustivo-helm-v4-compat-test-{}",
        std::process::id()
    ));
    if base.exists() {
        std::fs::remove_dir_all(&base).expect("clean stale temp dir");
    }
    std::fs::create_dir_all(&base).expect("mkdir");

    let write_script = |name: &str, body: &str| {
        let path = base.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write script");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).expect("chmod");
        path
    };

    let empty_v3 = write_script(
        "helm-empty-v3",
        "echo 'Error: no repositories to show' >&2\nexit 1",
    );
    let null_json = write_script("helm-null-json", "echo 'null'");
    let helm_v4 = write_script(
        "helm-v4-mock",
        r#"if [ "$1" = "version" ]; then echo "v4.3.2+g8346aaa"; else echo "$*"; fi"#,
    );
    let helm_v3 = write_script(
        "helm-v3-mock",
        r#"if [ "$1" = "version" ]; then echo "v3.16.4+g1234"; else echo "$*"; fi"#,
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let repos = HelmCli::with_binary(&empty_v3)
            .repo_list()
            .await
            .expect("empty v3 repo list must succeed");
        assert!(repos.is_empty());

        let null_repos = HelmCli::with_binary(&null_json)
            .repo_list()
            .await
            .expect("null JSON repo list must succeed");
        assert!(null_repos.is_empty());

        let null_search = HelmCli::with_binary(&null_json)
            .search_repo("nginx", false)
            .await
            .expect("null JSON search must succeed");
        assert!(null_search.is_empty());

        let opts = HelmChartOptions {
            atomic: true,
            dry_run: true,
            ..HelmChartOptions::default()
        };
        let v4_out = HelmCli::with_binary(&helm_v4)
            .install(&HelmCliScope::default(), "rel", "repo/chart", &opts)
            .await
            .expect("v4 install");
        assert!(
            v4_out.stdout.contains("--rollback-on-failure"),
            "expected --rollback-on-failure on Helm v4, got: {}",
            v4_out.stdout
        );
        assert!(
            v4_out.stdout.contains("--dry-run=client"),
            "expected --dry-run=client on Helm v4, got: {}",
            v4_out.stdout
        );

        let v3_out = HelmCli::with_binary(&helm_v3)
            .upgrade(&HelmCliScope::default(), "rel", "repo/chart", &opts)
            .await
            .expect("v3 upgrade");
        assert!(
            v3_out.stdout.contains("--atomic"),
            "expected --atomic on Helm v3, got: {}",
            v3_out.stdout
        );
    });

    std::fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn decodes_helm_v3_secret_and_configmap_chart_schema_variants() {
    let cid = ClusterId::from("prod-eks");
    let schema_obj = json!({
        "$schema": "https://json-schema.org/draft-07/schema#",
        "type": "object",
        "required": ["replicaCount"],
        "properties": {
            "replicaCount": {
                "type": "integer",
                "minimum": 1,
                "maximum": 20
            },
            "image": {
                "type": "object",
                "properties": {
                    "tag": { "type": "string" }
                }
            }
        }
    });
    let schema_b64 = BASE64_STANDARD.encode(serde_json::to_vec(&schema_obj).expect("schema json"));

    // 1. Secret release with Go []byte base64-encoded `chart.schema`
    let mut secret_release = sample_release_json(3, 2, "v1.3.0", "deployed");
    secret_release["chart"]["schema"] = Value::String(schema_b64);
    let secret_payload = encode_helm_release_payload(&secret_release, true);

    let decoded_secret: DecodedHelmRelease =
        decode_helm_secret_data_with_schema(&cid, secret_payload.as_bytes())
            .expect("decode secret with schema");
    assert_eq!(decoded_secret.detail.summary.revision, 3);
    assert_eq!(decoded_secret.values_schema_json, Some(schema_obj.clone()));

    // Verify extracted schema plugs directly into values form schema extractor.
    let form = extract_values_form_schema(
        decoded_secret
            .values_schema_json
            .as_ref()
            .expect("schema present"),
    )
    .expect("extract form schema");
    assert!(form.fields.iter().any(|f| f.path == "replicaCount"));

    let secret_obj = json!({
        "kind": "Secret",
        "metadata": {
            "name": "sh.helm.release.v1.payments-api.v3",
            "namespace": "payments"
        },
        "data": { "release": secret_payload }
    });
    let obj_decoded = decode_helm_storage_object_with_schema(&cid, &secret_obj)
        .expect("decode storage obj with schema");
    assert_eq!(obj_decoded.values_schema_json, Some(schema_obj.clone()));
    assert_eq!(
        extract_helm_release_schema(&secret_obj).expect("extract schema"),
        Some(schema_obj.clone())
    );

    // 2. ConfigMap release with direct JSON object `chart.schema`
    let mut cm_release = sample_release_json(2, 1, "v1.2.0", "deployed");
    cm_release["chart"]["schema"] = schema_obj.clone();
    let cm_payload = encode_helm_release_payload(&cm_release, false);
    let cm_decoded = decode_helm_configmap_data_with_schema(
        &cid,
        cm_payload.as_bytes(),
        HelmStorageDriver::ConfigMap,
    )
    .expect("decode configmap with object schema");
    assert_eq!(
        cm_decoded.detail.summary.storage_driver,
        HelmStorageDriver::ConfigMap
    );
    assert_eq!(cm_decoded.values_schema_json, Some(schema_obj.clone()));

    // 3. ConfigMap storage object with raw JSON string `chart.schema`
    let mut cm_str_release = sample_release_json(4, 1, "v1.4.0", "deployed");
    cm_str_release["chart"]["schema"] =
        Value::String(serde_json::to_string(&schema_obj).expect("schema string"));
    let cm_obj = json!({
        "kind": "ConfigMap",
        "metadata": {
            "name": "sh.helm.release.v1.payments-api.v4",
            "namespace": "payments"
        },
        "data": {
            "release": encode_helm_release_payload(&cm_str_release, false)
        }
    });
    let cm_obj_decoded =
        decode_helm_storage_object_with_schema(&cid, &cm_obj).expect("decode cm obj with schema");
    assert_eq!(cm_obj_decoded.values_schema_json, Some(schema_obj));

    // 4. Secret & ConfigMap releases WITHOUT `chart.schema` return `values_schema_json: None`
    let no_schema_secret = json!({
        "kind": "Secret",
        "metadata": {
            "name": "sh.helm.release.v1.payments-api.v1",
            "namespace": "payments"
        },
        "data": {
            "release": encode_helm_release_payload(
                &sample_release_json(1, 1, "v1.0.0", "superseded"),
                true
            )
        }
    });
    let decoded_none =
        decode_helm_storage_object_with_schema(&cid, &no_schema_secret).expect("decode no schema");
    assert_eq!(decoded_none.values_schema_json, None);
    assert_eq!(
        extract_helm_release_schema(&no_schema_secret).expect("extract none schema"),
        None
    );

    let no_schema_cm = json!({
        "kind": "ConfigMap",
        "metadata": {
            "name": "sh.helm.release.v1.payments-api.v1",
            "namespace": "payments"
        },
        "data": {
            "release": encode_helm_release_payload(
                &sample_release_json(1, 1, "v1.0.0", "superseded"),
                false
            )
        }
    });
    assert_eq!(
        extract_helm_release_schema(&no_schema_cm).expect("extract none cm schema"),
        None
    );
}

#[test]
fn helm_cli_scope_emits_impersonation_flags_and_escapes_set_values() {
    let scope = HelmCliScope {
        kubeconfig: Some(PathBuf::from("/etc/kube/config")),
        kube_context: Some("prod".to_owned()),
        namespace: Some("app".to_owned()),
        kube_as_user: Some("alice@example.com".to_owned()),
        kube_as_groups: vec!["devs".to_owned(), "sre".to_owned()],
        kube_as_uid: Some("uid-42".to_owned()),
    };
    let opts = HelmChartOptions {
        set_values: vec![
            ("msg".to_owned(), r"a,b{c}d\e".to_owned()),
            ("plain".to_owned(), "ok-1.2.3".to_owned()),
        ],
        ..HelmChartOptions::default()
    };

    let args = build_install_args(&scope, "rel", "repo/chart", &opts);
    let pos = |flag: &str| args.iter().position(|a| a == flag).unwrap();
    assert_eq!(args[pos("--kube-as") + 1], "alice@example.com");
    assert_eq!(args[pos("--kube-as-uid") + 1], "uid-42");
    let groups: Vec<&str> = args
        .windows(2)
        .filter_map(|w| (w[0] == "--kube-as-group").then_some(w[1].as_str()))
        .collect();
    assert_eq!(groups, vec!["devs", "sre"]);
    assert!(args.contains(&r"msg=a\,b\{c\}d\\e".to_owned()));
    assert!(args.contains(&"plain=ok-1.2.3".to_owned()));
}

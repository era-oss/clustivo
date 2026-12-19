//! Comprehensive unit/integration tests for `clustivo-helm`.

use std::io::Write;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clustivo_helm::{
    GitOpsAppDetail, HelmChartOptions, HelmCli, HelmCliError, HelmCliScope, argocd_refresh_patch,
    build_install_args, build_rollback_args, build_template_args, build_uninstall_args,
    build_upgrade_args, decode_helm_configmap_data, decode_helm_secret_data,
    decode_helm_secret_data_with_limit, decode_helm_storage_object, diff_helm_revisions,
    diff_hunks, flux_reconcile_patch, flux_suspend_patch, format_unified_diff,
    parse_argocd_application, parse_flux_git_repository, parse_flux_helm_release,
    parse_flux_kustomization, parse_gitops_object, parse_helm_storage_name, parse_rfc3339_epoch_ms,
};
use clustivo_types::{ClusterId, ErrorKind, GitOpsTool, HelmDiffLineKind, HelmStorageDriver};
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

    let upgrade = build_upgrade_args(&scope, "api", "repo/api", &opts);
    assert!(upgrade.contains(&"--install".to_owned()));

    let rollback = build_rollback_args(&scope, "api", 2, true, true);
    assert_eq!(rollback[0], "rollback");
    assert_eq!(rollback[2], "2");
    assert!(rollback.contains(&"--dry-run".to_owned()));

    let uninstall = build_uninstall_args(&scope, "api", true, false);
    assert!(uninstall.contains(&"--keep-history".to_owned()));

    let template = build_template_args(&scope, "api", "repo/api", &opts);
    assert!(template.contains(&"--dry-run".to_owned()));
    assert!(!template.contains(&"--wait".to_owned()));
}

#[test]
fn helm_cli_returns_not_installed_for_missing_binary() {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    let cli = HelmCli::with_binary("/nonexistent/clustivo-missing-helm-binary");
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = pin!(cli.version());
    let poll = fut.as_mut().poll(&mut cx);
    let err = match poll {
        Poll::Ready(Err(e)) => e,
        Poll::Ready(Ok(v)) => panic!("expected NotInstalled error, got Ok({v})"),
        Poll::Pending => panic!("missing binary spawn should fail immediately"),
    };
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

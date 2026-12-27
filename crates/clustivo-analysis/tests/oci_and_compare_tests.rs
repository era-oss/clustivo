//! Integration tests for pure `clustivo-analysis` P0 engines:
//! - `oci_layers` (`P0-2`): whiteouts (`.wh.*` & `.wh..wh..opq`), duplicate bloat, efficiency score,
//!   malformed/deep paths, root-user detection.
//! - `env_compare` (`P0-3`): Dev/Staging/Prod image skew, replica/resource drift, missing/extra
//!   workloads, Secret **key-only** diff security invariant, Markdown/CSV rendering.

use std::collections::BTreeMap;
use std::sync::Arc;

use clustivo_analysis::env_compare::{
    build_environment_compare_matrix, render_compare_matrix_csv, render_compare_matrix_markdown,
};
use clustivo_analysis::oci_layers::{MAX_PATH_DEPTH, analyze_oci_image_layers};
use clustivo_types::{
    ClusterId, ClusterSnapshot, CompareEnvironmentTarget, EnvironmentDriftStatus, HealthLevel,
    ImageFsChangeKind, ImageFsNode, MultiClusterCompareSpec, ObjectKey, OciImageParsedData,
    OciLayerRaw, OciLayerTarEntry, ResourceKindRef, ResourceRecord, ResourceUid,
};
use serde_json::json;

fn regular_file(path: &str, size: u64, sha: &str) -> OciLayerTarEntry {
    OciLayerTarEntry {
        path: path.to_owned(),
        size_bytes: size,
        is_dir: false,
        is_symlink: false,
        link_target: None,
        mode: 0o644,
        content_sha256: sha.to_owned(),
    }
}

fn dir_entry(path: &str) -> OciLayerTarEntry {
    OciLayerTarEntry {
        path: path.to_owned(),
        size_bytes: 0,
        is_dir: true,
        is_symlink: false,
        link_target: None,
        mode: 0o755,
        content_sha256: String::new(),
    }
}

fn find_node<'a>(nodes: &'a [ImageFsNode], target_path: &str) -> Option<&'a ImageFsNode> {
    for node in nodes {
        if node.path == target_path {
            return Some(node);
        }
        if let Some(found) = find_node(&node.children, target_path) {
            return Some(found);
        }
    }
    None
}

#[test]
fn oci_explicit_whiteout_removes_file_and_dir_subtree_and_tracks_waste() {
    let parsed = OciImageParsedData {
        image_ref: "ghcr.io/acme/api:1.2.3".to_owned(),
        manifest_digest: "sha256:manifest".to_owned(),
        os: "linux".to_owned(),
        architecture: "amd64".to_owned(),
        default_user: "1000:1000".to_owned(),
        layers: vec![
            OciLayerRaw {
                index: 0,
                digest: "sha256:l0".to_owned(),
                created_by: "ADD base".to_owned(),
                compressed_bytes: 500,
                entries: vec![
                    dir_entry("usr/bin"),
                    regular_file("usr/bin/curl", 1_000, "sha-curl"),
                    regular_file("usr/bin/app", 2_000, "sha-app"),
                    dir_entry("tmp/cache"),
                    regular_file("tmp/cache/a.deb", 3_000, "sha-deb-a"),
                    regular_file("tmp/cache/b.deb", 4_000, "sha-deb-b"),
                ],
                ..OciLayerRaw::default()
            },
            OciLayerRaw {
                index: 1,
                digest: "sha256:l1".to_owned(),
                created_by: "RUN rm curl && rm -rf /tmp/cache".to_owned(),
                compressed_bytes: 50,
                entries: vec![
                    regular_file("usr/bin/.wh.curl", 0, ""),
                    regular_file("tmp/.wh.cache", 0, ""),
                ],
                ..OciLayerRaw::default()
            },
        ],
        ..OciImageParsedData::default()
    };

    let report = analyze_oci_image_layers(&parsed, 1_700_000_000_000);
    assert!(!report.is_running_as_root);
    assert_eq!(report.total_uncompressed_bytes, 10_000);
    assert_eq!(report.whiteout_bytes, 8_000);
    assert_eq!(report.overwritten_bytes, 0);
    assert_eq!(report.duplicate_wasted_bytes, 0);
    assert_eq!(report.wasted_bytes, 8_000);
    assert_eq!(report.final_fs_bytes, 2_000);
    assert!((report.efficiency_score_pct - 20.0).abs() < 1e-6);

    assert!(find_node(&report.root_tree, "/usr/bin/app").is_some());
    assert!(find_node(&report.root_tree, "/usr/bin/curl").is_none());
    assert!(find_node(&report.root_tree, "/tmp/cache").is_none());
    assert!(find_node(&report.root_tree, "/tmp/cache/a.deb").is_none());

    assert_eq!(report.layers[1].files_removed, 3);
    assert!(
        report.layer_diff_entries[1]
            .iter()
            .any(|n| n.path == "/usr/bin/curl" && n.change_in_layer == ImageFsChangeKind::Removed)
    );
}

#[test]
fn oci_opaque_whiteout_clears_only_prior_layer_entries_and_preserves_new_ones() {
    let parsed = OciImageParsedData {
        image_ref: "ghcr.io/acme/web:2.0".to_owned(),
        default_user: "root".to_owned(),
        layers: vec![
            OciLayerRaw {
                index: 0,
                digest: "sha256:l0".to_owned(),
                entries: vec![
                    dir_entry("etc/conf.d"),
                    regular_file("etc/conf.d/old-1.conf", 1_000, "sha-o1"),
                    regular_file("etc/conf.d/old-2.conf", 2_000, "sha-o2"),
                    regular_file("etc/keep.conf", 500, "sha-keep"),
                ],
                ..OciLayerRaw::default()
            },
            OciLayerRaw {
                index: 1,
                digest: "sha256:l1".to_owned(),
                entries: vec![
                    regular_file("etc/conf.d/.wh..wh..opq", 0, ""),
                    // Same-layer sibling inside the opaque dir MUST remain!
                    regular_file("etc/conf.d/new.conf", 1_500, "sha-new"),
                ],
                ..OciLayerRaw::default()
            },
        ],
        ..OciImageParsedData::default()
    };

    let report = analyze_oci_image_layers(&parsed, 1_700_000_000_000);
    assert!(report.is_running_as_root);
    assert_eq!(report.whiteout_bytes, 3_000);
    assert_eq!(report.final_fs_bytes, 2_000);
    assert!(find_node(&report.root_tree, "/etc/conf.d").is_some());
    assert!(find_node(&report.root_tree, "/etc/conf.d/old-1.conf").is_none());
    assert!(find_node(&report.root_tree, "/etc/conf.d/old-2.conf").is_none());
    assert!(find_node(&report.root_tree, "/etc/conf.d/new.conf").is_some());
    assert!(find_node(&report.root_tree, "/etc/keep.conf").is_some());
}

#[test]
fn oci_detects_overwrites_duplicate_bloat_and_clamps_efficiency_score() {
    let parsed = OciImageParsedData {
        image_ref: "ghcr.io/acme/bloat:dev".to_owned(),
        default_user: String::new(), // empty user => runs as root
        layers: vec![
            OciLayerRaw {
                index: 0,
                digest: "sha256:l0".to_owned(),
                entries: vec![
                    regular_file("app/config.json", 1_000, "sha-cfg-v1"),
                    regular_file("usr/lib/libfoo.so", 4_000, "sha-dup-foo"),
                    regular_file("opt/vendor/libfoo.so", 4_000, "sha-dup-foo"),
                ],
                ..OciLayerRaw::default()
            },
            OciLayerRaw {
                index: 1,
                digest: "sha256:l1".to_owned(),
                entries: vec![
                    regular_file("app/config.json", 1_000, "sha-cfg-v2"),
                    regular_file("tmp/libfoo.so", 4_000, "sha-dup-foo"),
                ],
                ..OciLayerRaw::default()
            },
        ],
        ..OciImageParsedData::default()
    };

    let report = analyze_oci_image_layers(&parsed, 1_700_000_000_000);
    assert!(report.is_running_as_root);
    assert_eq!(report.overwritten_bytes, 1_000);
    // 3 identical copies of 4_000 bytes => 2 redundant copies => 8_000 wasted bytes.
    assert_eq!(report.duplicate_wasted_bytes, 8_000);
    assert_eq!(report.duplicate_files.len(), 1);
    assert_eq!(report.duplicate_files[0].paths.len(), 3);
    assert_eq!(report.duplicate_files[0].wasted_bytes, 8_000);
    assert_eq!(report.wasted_bytes, 9_000);
    assert_eq!(report.total_uncompressed_bytes, 14_000);
    assert!((0.0..=100.0).contains(&report.efficiency_score_pct));
    let expected_eff = (1.0 - 9_000.0 / 14_000.0) * 100.0;
    assert!((report.efficiency_score_pct - expected_eff).abs() < 1e-6);
}

#[test]
fn oci_handles_empty_and_malformed_deep_paths_without_panicking() {
    let deep_path = vec!["dir"; MAX_PATH_DEPTH + 10].join("/");
    let parsed = OciImageParsedData {
        image_ref: "scratch:empty".to_owned(),
        default_user: "65532".to_owned(),
        layers: vec![OciLayerRaw {
            index: 0,
            digest: "sha256:l0".to_owned(),
            entries: vec![
                regular_file("", 0, ""),
                regular_file(".", 0, ""),
                regular_file("./", 0, ""),
                regular_file("/", 0, ""),
                regular_file("../etc/shadow", 100, "bad"),
                regular_file("foo/bar\0baz", 100, "bad"),
                regular_file(&deep_path, 100, "bad"),
                regular_file("./valid//nested/./file.txt", 256, "sha-ok"),
            ],
            ..OciLayerRaw::default()
        }],
        ..OciImageParsedData::default()
    };

    let report = analyze_oci_image_layers(&parsed, 1_700_000_000_000);
    assert!(!report.is_running_as_root);
    assert_eq!(report.final_fs_bytes, 256);
    assert_eq!(report.efficiency_score_pct, 100.0);
    assert!(find_node(&report.root_tree, "/valid/nested/file.txt").is_some());
    assert!(
        report
            .notices
            .iter()
            .any(|n| n.contains("malformed or excessively deep"))
    );

    // Completely empty image should report 100% efficiency.
    let empty_report = analyze_oci_image_layers(&OciImageParsedData::default(), 0);
    assert_eq!(empty_report.efficiency_score_pct, 100.0);
    assert_eq!(empty_report.final_fs_bytes, 0);
    assert!(empty_report.root_tree.is_empty());
}

fn make_deployment(
    cluster: &str,
    ns: &str,
    name: &str,
    image: &str,
    replicas: u32,
    cpu_req: &str,
    mem_req: &str,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster),
            kind: ResourceKindRef {
                group: "apps".to_owned(),
                version: "v1".to_owned(),
                kind: "Deployment".to_owned(),
                plural: "deployments".to_owned(),
                namespaced: true,
                ..ResourceKindRef::default()
            },
            namespace: Some(ns.to_owned()),
            name: name.to_owned(),
            uid: ResourceUid::from(format!("{cluster}-{ns}-{name}")),
        },
        health: HealthLevel::Healthy,
        ready_ratio: Some((replicas, replicas)),
        summary_json: Some(Arc::new(json!({
            "spec": {
                "replicas": replicas,
                "template": {
                    "spec": {
                        "containers": [{
                            "name": "app",
                            "image": image,
                            "resources": {
                                "requests": {
                                    "cpu": cpu_req,
                                    "memory": mem_req
                                }
                            }
                        }]
                    }
                }
            }
        }))),
        ..ResourceRecord::default()
    }
}

fn make_secret_with_values(
    cluster: &str,
    ns: &str,
    name: &str,
    data: serde_json::Value,
    string_data: Option<serde_json::Value>,
) -> ResourceRecord {
    let mut obj = json!({
        "type": "Opaque",
        "data": data,
    });
    if let Some(sd) = string_data
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("stringData".to_owned(), sd);
    }
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                ..ResourceKindRef::default()
            },
            namespace: Some(ns.to_owned()),
            name: name.to_owned(),
            uid: ResourceUid::from(format!("{cluster}-{ns}-sec-{name}")),
        },
        health: HealthLevel::Healthy,
        summary_json: Some(Arc::new(obj)),
        ..ResourceRecord::default()
    }
}

fn make_snapshot(cluster_id: &str, records: Vec<ResourceRecord>) -> ClusterSnapshot {
    let mut by_kind: BTreeMap<String, Vec<ResourceRecord>> = BTreeMap::new();
    for rec in records {
        let key = rec.key.kind.canonical_key();
        by_kind.entry(key).or_default().push(rec);
    }
    ClusterSnapshot {
        cluster_id: ClusterId::from(cluster_id),
        cluster_name: cluster_id.to_owned(),
        resources_by_kind: by_kind.into_iter().map(|(k, v)| (k, Arc::new(v))).collect(),
        ..ClusterSnapshot::default()
    }
}

#[test]
fn env_compare_detects_image_replica_resource_and_missing_drift_across_three_envs() {
    let dev_snap = make_snapshot(
        "dev",
        vec![
            make_deployment(
                "dev",
                "shop",
                "checkout",
                "ghcr.io/acme/checkout:v2.4.1",
                1,
                "100m",
                "256Mi",
            ),
            make_deployment(
                "dev",
                "shop",
                "worker",
                "ghcr.io/acme/worker:v1.0.0",
                2,
                "200m",
                "512Mi",
            ),
            make_deployment(
                "dev",
                "shop",
                "only-in-dev",
                "ghcr.io/acme/debug:v0.1.0",
                1,
                "50m",
                "128Mi",
            ),
        ],
    );
    let stg_snap = make_snapshot(
        "stg",
        vec![
            make_deployment(
                "stg",
                "shop",
                "checkout",
                "ghcr.io/acme/checkout:v2.4.0",
                2,
                "250m",
                "512Mi",
            ),
            make_deployment(
                "stg",
                "shop",
                "worker",
                "ghcr.io/acme/worker:v1.0.0",
                2,
                "200m",
                "512Mi",
            ),
        ],
    );
    let prod_snap = make_snapshot(
        "prod",
        vec![
            make_deployment(
                "prod",
                "shop",
                "checkout",
                "ghcr.io/acme/checkout:v2.3.9",
                5,
                "500m",
                "1Gi",
            ),
            make_deployment(
                "prod",
                "shop",
                "worker",
                "ghcr.io/acme/worker:v1.0.0",
                2,
                "200m",
                "512Mi",
            ),
            make_deployment(
                "prod",
                "shop",
                "only-in-prod",
                "ghcr.io/acme/audit:v1.0.0",
                1,
                "100m",
                "256Mi",
            ),
        ],
    );

    let t_dev = CompareEnvironmentTarget {
        cluster_id: ClusterId::from("dev"),
        label: "Dev".to_owned(),
        namespace: Some("shop".to_owned()),
    };
    let t_stg = CompareEnvironmentTarget {
        cluster_id: ClusterId::from("stg"),
        label: "Staging".to_owned(),
        namespace: Some("shop".to_owned()),
    };
    let t_prod = CompareEnvironmentTarget {
        cluster_id: ClusterId::from("prod"),
        label: "Prod".to_owned(),
        namespace: Some("shop".to_owned()),
    };

    let spec = MultiClusterCompareSpec {
        targets: vec![t_dev.clone(), t_stg.clone(), t_prod.clone()],
        kinds: Vec::new(),
        only_drifted: false,
        name_filter: None,
    };

    let matrix = build_environment_compare_matrix(
        &spec,
        &[(t_dev, &dev_snap), (t_stg, &stg_snap), (t_prod, &prod_snap)],
        1_700_000_000_000,
    );

    assert_eq!(matrix.total_resources, 4);
    assert_eq!(matrix.synced_count, 1);
    assert_eq!(matrix.drifted_count, 3);
    assert_eq!(matrix.image_skew_count, 1);
    assert_eq!(matrix.missing_count, 1);

    let checkout = matrix.rows.iter().find(|r| r.name == "checkout");
    assert!(checkout.is_some());
    if let Some(row) = checkout {
        assert_eq!(row.status, EnvironmentDriftStatus::ImageSkew);
        assert!(
            row.drift_tags
                .contains(&EnvironmentDriftStatus::ReplicaSkew)
        );
        assert!(
            row.drift_tags
                .contains(&EnvironmentDriftStatus::ResourceLimitsDrift)
        );
        assert!(!row.cells[0].differs_from_baseline);
        assert!(row.cells[1].differs_from_baseline);
        assert!(row.cells[2].differs_from_baseline);
    }

    let only_dev = matrix.rows.iter().find(|r| r.name == "only-in-dev");
    assert!(only_dev.is_some());
    if let Some(row) = only_dev {
        assert_eq!(row.status, EnvironmentDriftStatus::MissingInTarget);
        assert!(row.cells[0].present);
        assert!(!row.cells[1].present);
        assert!(!row.cells[2].present);
    }

    let only_prod = matrix.rows.iter().find(|r| r.name == "only-in-prod");
    assert!(only_prod.is_some());
    if let Some(row) = only_prod {
        assert_eq!(row.status, EnvironmentDriftStatus::ExtraInTarget);
        assert!(!row.cells[0].present);
        assert!(row.cells[2].present);
    }

    let worker = matrix.rows.iter().find(|r| r.name == "worker");
    assert!(worker.is_some());
    if let Some(row) = worker {
        assert_eq!(row.status, EnvironmentDriftStatus::Synced);
    }

    // `only_drifted: true` hides Synced rows while keeping aggregate counters accurate.
    let drifted_spec = MultiClusterCompareSpec {
        only_drifted: true,
        ..spec
    };
    let drifted_matrix = build_environment_compare_matrix(
        &drifted_spec,
        &[
            (matrix.targets[0].clone(), &dev_snap),
            (matrix.targets[1].clone(), &stg_snap),
            (matrix.targets[2].clone(), &prod_snap),
        ],
        1_700_000_000_000,
    );
    assert_eq!(drifted_matrix.total_resources, 4);
    assert_eq!(drifted_matrix.synced_count, 1);
    assert_eq!(drifted_matrix.rows.len(), 3);
}

#[test]
fn env_compare_secret_diff_is_strictly_key_only_and_never_leaks_secret_values() {
    let sentinel_dev_b64 = "U1VQRVJfU0VDUkVUX0RFVl9WQUxVRV8xMjM0NQ==";
    let sentinel_prod_b64 = "UFJPRF9MSVZFX1BBU1NXT1JEXzk5OTk5X1hZWg==";
    let sentinel_plain = "sk_live_ABSOLUTELY_MUST_NEVER_APPEAR_IN_MATRIX";

    let dev_snap = make_snapshot(
        "dev",
        vec![make_secret_with_values(
            "dev",
            "payments",
            "stripe-creds",
            json!({
                "API_KEY": sentinel_dev_b64,
                "WEBHOOK_SECRET": "ZGV2LXdlYmhvb2s=",
            }),
            Some(json!({
                "RAW_TOKEN": sentinel_plain,
            })),
        )],
    );
    // Prod has DIFFERENT values for API_KEY, is missing RAW_TOKEN, and has extra SIGNING_KEY.
    let prod_snap = make_snapshot(
        "prod",
        vec![make_secret_with_values(
            "prod",
            "payments",
            "stripe-creds",
            json!({
                "API_KEY": sentinel_prod_b64,
                "WEBHOOK_SECRET": "cHJvZC13ZWJob29r",
                "SIGNING_KEY": "cHJvZC1zaWduaW5nLWtleQ==",
            }),
            None,
        )],
    );

    // Same keys with DIFFERENT values across environments MUST report Synced (never compare values!).
    let dev_same_keys = make_snapshot(
        "dev",
        vec![make_secret_with_values(
            "dev",
            "payments",
            "same-keys-diff-val",
            json!({ "DB_PASS": "ZGV2LXBhc3MtMTEx" }),
            None,
        )],
    );
    let prod_same_keys = make_snapshot(
        "prod",
        vec![make_secret_with_values(
            "prod",
            "payments",
            "same-keys-diff-val",
            json!({ "DB_PASS": "cHJvZC1wYXNzLTIyMg==" }),
            None,
        )],
    );

    let t_dev = CompareEnvironmentTarget {
        cluster_id: ClusterId::from("dev"),
        label: "Dev".to_owned(),
        namespace: Some("payments".to_owned()),
    };
    let t_prod = CompareEnvironmentTarget {
        cluster_id: ClusterId::from("prod"),
        label: "Prod".to_owned(),
        namespace: Some("payments".to_owned()),
    };

    let spec = MultiClusterCompareSpec {
        targets: vec![t_dev.clone(), t_prod.clone()],
        kinds: vec!["Secret".to_owned()],
        only_drifted: false,
        name_filter: None,
    };

    let matrix = build_environment_compare_matrix(
        &spec,
        &[(t_dev.clone(), &dev_snap), (t_prod.clone(), &prod_snap)],
        1_700_000_000_000,
    );

    assert_eq!(matrix.secret_key_skew_count, 1);
    let row = &matrix.rows[0];
    assert_eq!(row.status, EnvironmentDriftStatus::SecretKeySkew);
    assert_eq!(
        row.cells[0].data_keys,
        vec!["API_KEY", "RAW_TOKEN", "WEBHOOK_SECRET"]
    );
    assert_eq!(
        row.cells[1].data_keys,
        vec!["API_KEY", "SIGNING_KEY", "WEBHOOK_SECRET"]
    );
    assert_eq!(
        row.missing_keys_by_target.get(&0),
        Some(&vec!["SIGNING_KEY".to_owned()])
    );
    assert_eq!(
        row.missing_keys_by_target.get(&1),
        Some(&vec!["RAW_TOKEN".to_owned()])
    );

    // Serialize matrix JSON, Markdown, and CSV — ZERO secret values may appear anywhere!
    let json_out = match serde_json::to_string(&matrix) {
        Ok(s) => s,
        Err(err) => panic!("failed to serialize matrix: {err}"),
    };
    let md_out = render_compare_matrix_markdown(&matrix);
    let csv_out = render_compare_matrix_csv(&matrix);

    for leaked in [
        sentinel_dev_b64,
        sentinel_prod_b64,
        sentinel_plain,
        "ZGV2LXdlYmhvb2s=",
        "cHJvZC13ZWJob29r",
        "cHJvZC1zaWduaW5nLWtleQ==",
    ] {
        assert!(!json_out.contains(leaked), "Secret value leaked in JSON");
        assert!(!md_out.contains(leaked), "Secret value leaked in Markdown");
        assert!(!csv_out.contains(leaked), "Secret value leaked in CSV");
    }

    // Confirm same-keys-different-values stays Synced.
    let same_keys_matrix = build_environment_compare_matrix(
        &spec,
        &[(t_dev, &dev_same_keys), (t_prod, &prod_same_keys)],
        1_700_000_000_000,
    );
    assert_eq!(same_keys_matrix.synced_count, 1);
    assert_eq!(same_keys_matrix.secret_key_skew_count, 0);
    assert_eq!(
        same_keys_matrix.rows[0].status,
        EnvironmentDriftStatus::Synced
    );
    let same_json = match serde_json::to_string(&same_keys_matrix) {
        Ok(s) => s,
        Err(err) => panic!("failed to serialize matrix: {err}"),
    };
    assert!(!same_json.contains("ZGV2LXBhc3MtMTEx"));
    assert!(!same_json.contains("cHJvZC1wYXNzLTIyMg=="));
}

#[test]
fn env_compare_supports_projected_secret_datakeys_and_csv_formula_neutralization() {
    let make_projected_secret = |cluster: &str, keys: &[&str]| ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                ..ResourceKindRef::default()
            },
            namespace: Some("app".to_owned()),
            name: "oauth".to_owned(),
            uid: ResourceUid::from(format!("{cluster}-oauth")),
        },
        health: HealthLevel::Healthy,
        summary_json: Some(Arc::new(json!({
            "type": "Opaque",
            "dataKeys": keys
        }))),
        ..ResourceRecord::default()
    };

    let dev_snap = make_snapshot(
        "dev",
        vec![make_projected_secret(
            "dev",
            &["CLIENT_ID", "CLIENT_SECRET"],
        )],
    );
    let prod_snap = make_snapshot("prod", vec![make_projected_secret("prod", &["CLIENT_ID"])]);
    let t_dev = CompareEnvironmentTarget {
        cluster_id: ClusterId::from("dev"),
        label: "=DEV".to_owned(),
        namespace: Some("app".to_owned()),
    };
    let t_prod = CompareEnvironmentTarget {
        cluster_id: ClusterId::from("prod"),
        label: "Prod".to_owned(),
        namespace: Some("app".to_owned()),
    };
    let spec = MultiClusterCompareSpec {
        targets: vec![t_dev.clone(), t_prod.clone()],
        kinds: vec!["Secret".to_owned()],
        only_drifted: false,
        name_filter: None,
    };

    let matrix = build_environment_compare_matrix(
        &spec,
        &[(t_dev, &dev_snap), (t_prod, &prod_snap)],
        1_700_000_000_000,
    );
    assert_eq!(matrix.secret_key_skew_count, 1);
    assert_eq!(
        matrix.rows[0].missing_keys_by_target.get(&1),
        Some(&vec!["CLIENT_SECRET".to_owned()])
    );
    let csv = render_compare_matrix_csv(&matrix);
    assert!(
        csv.contains("'=DEV"),
        "formula prefix must be neutralized in CSV"
    );
}

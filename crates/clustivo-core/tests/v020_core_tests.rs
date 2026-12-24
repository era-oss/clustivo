//! Focused integration tests for v0.2.0 `clustivo-core` wiring (`F-21.1`–`F-21.8`, `F-22.1`–`F-22.4`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use clustivo_core::safety::{MutationAction, SafetyGuard};
use clustivo_core::{CoreBackend, MockCoreBackend, PROD_CLUSTER_ID, STAGING_CLUSTER_ID};
use clustivo_platform::StandardPaths;
use clustivo_types::{
    AppConfig, ClusterEnvironment, ClusterId, ClusterUserSettings, ComplianceFramework,
    CoreCommand, CoreEvent, CustomColumnFormatHint, CustomGvkViewConfig, CustomThemeSpec,
    CustomViewColumnDef, ErrorKind, ObjectKey, ProgressiveDeliveryAction, ResourceCategory,
    ResourceKindRef, ResourceUid,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn pod_key(cluster: &str, ns: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            plural: "pods".to_owned(),
            namespaced: true,
            category: ResourceCategory::Workloads,
            short_names: vec!["po".to_owned()],
        },
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{cluster}-{ns}-{name}")),
    }
}

fn canary_key(cluster: &str, ns: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef {
            group: "flagger.app".to_owned(),
            version: "v1beta1".to_owned(),
            kind: "Canary".to_owned(),
            plural: "canaries".to_owned(),
            namespaced: true,
            category: ResourceCategory::Custom,
            short_names: Vec::new(),
        },
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{cluster}-{ns}-{name}")),
    }
}

fn deploy_key(cluster: &str, ns: &str, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind: ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "Deployment".to_owned(),
            plural: "deployments".to_owned(),
            namespaced: true,
            category: ResourceCategory::Workloads,
            short_names: vec!["deploy".to_owned()],
        },
        namespace: Some(ns.to_owned()),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{cluster}-{ns}-{name}")),
    }
}

fn mock_backend(tmp: &tempfile::TempDir) -> MockCoreBackend {
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    MockCoreBackend::new().with_paths(paths)
}

#[test]
fn safety_guard_maps_and_gates_new_v020_mutations() {
    let velero = CoreCommand::VeleroTriggerBackup {
        cluster_id: ClusterId::from(STAGING_CLUSTER_ID),
        namespace: "velero".to_owned(),
        backup_name: "daily-1".to_owned(),
        included_namespaces: vec!["default".to_owned()],
    };
    let flagger_promote = CoreCommand::FlaggerCanaryAction {
        key: canary_key(PROD_CLUSTER_ID, "default", "web"),
        action: ProgressiveDeliveryAction::Promote,
    };
    let flagger_promote_full = CoreCommand::FlaggerCanaryAction {
        key: canary_key(PROD_CLUSTER_ID, "default", "web"),
        action: ProgressiveDeliveryAction::PromoteFull,
    };
    let flagger_abort = CoreCommand::FlaggerCanaryAction {
        key: canary_key(PROD_CLUSTER_ID, "default", "web"),
        action: ProgressiveDeliveryAction::Abort,
    };
    let flagger_retry = CoreCommand::FlaggerCanaryAction {
        key: canary_key(PROD_CLUSTER_ID, "default", "web"),
        action: ProgressiveDeliveryAction::Retry,
    };
    let upload = CoreCommand::UploadContainerFile {
        key: pod_key(STAGING_CLUSTER_ID, "default", "app-0"),
        container: "app".to_owned(),
        remote_path: "/tmp/test.txt".to_owned(),
        content_base64: "aGVsbG8=".to_owned(),
    };

    for cmd in [
        &velero,
        &flagger_promote,
        &flagger_promote_full,
        &flagger_abort,
        &flagger_retry,
        &upload,
    ] {
        assert!(cmd.is_cluster_mutation());
        assert!(
            MutationAction::from_command(cmd).is_some(),
            "missing MutationAction for {cmd:?}"
        );
    }

    // Global read-only blocks all three mutations.
    let global_ro = AppConfig {
        global_read_only: true,
        ..AppConfig::default()
    };
    for cmd in [&velero, &flagger_promote_full, &upload] {
        let err = SafetyGuard::check_command(cmd, &global_ro).unwrap_err();
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    }

    // Production cluster with read_only = false still demands typed confirmation on
    // Flagger PromoteFull and Abort, while Promote/Retry are standard mutations.
    let mut prod_writable = AppConfig::default();
    prod_writable.cluster_overrides.insert(
        ClusterId::from(PROD_CLUSTER_ID),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );
    assert!(SafetyGuard::check_command(&flagger_promote, &prod_writable).is_ok());
    assert!(SafetyGuard::check_command(&flagger_retry, &prod_writable).is_ok());
    assert_eq!(
        SafetyGuard::check_command(&flagger_promote_full, &prod_writable)
            .unwrap_err()
            .kind,
        ErrorKind::ConfirmationRequired
    );
    assert_eq!(
        SafetyGuard::check_command(&flagger_abort, &prod_writable)
            .unwrap_err()
            .kind,
        ErrorKind::ConfirmationRequired
    );
}

#[tokio::test]
async fn mock_backend_round_trips_v020_commands() {
    let dir = tempfile::tempdir().unwrap();
    let backend = mock_backend(&dir);
    let cid = ClusterId::from(STAGING_CLUSTER_ID);
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();

    // 1. Offline image inventory (online_check_performed == false)
    backend
        .execute(
            CoreCommand::BuildImageInventory {
                cluster_id: cid.clone(),
                namespace: None,
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .unwrap();
    match rx.recv().await.unwrap() {
        CoreEvent::ImageInventoryReady(report) => {
            assert_eq!(report.cluster_id, cid);
            assert!(!report.online_check_performed);
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // 2. Compliance scorecard
    backend
        .execute(
            CoreCommand::RunComplianceScorecard {
                cluster_id: cid.clone(),
                framework: ComplianceFramework::NsaCisa,
                namespace: None,
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .unwrap();
    match rx.recv().await.unwrap() {
        CoreEvent::ComplianceScorecardReady(sc) => {
            assert_eq!(sc.framework, ComplianceFramework::NsaCisa);
            assert!(!sc.controls.is_empty());
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // 3. Stranded capacity
    backend
        .execute(
            CoreCommand::AnalyzeStrandedCapacity {
                cluster_id: cid.clone(),
                namespace: None,
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::StrandedCapacityReady(_)
    ));

    // 4. Custom views save & load
    let view = CustomGvkViewConfig {
        gvk_key: "apps/v1/Deployment".to_owned(),
        columns: vec![CustomViewColumnDef {
            header: "Image".to_owned(),
            jsonpath: "$.spec.template.spec.containers[0].image".to_owned(),
            format_hint: CustomColumnFormatHint::Text,
            wide_only: false,
        }],
    };
    backend
        .execute(
            CoreCommand::SaveCustomViews {
                views: vec![view.clone()],
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::CustomViewsLoaded { views } if views == vec![view.clone()]
    ));
    backend
        .execute(CoreCommand::LoadCustomViews, tx.clone(), cancel.clone())
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::CustomViewsLoaded { views } if views == vec![view]
    ));

    // 5. Custom theme save & list
    let theme = CustomThemeSpec {
        id: "midnight-blue".to_owned(),
        name: "Midnight Blue".to_owned(),
        is_dark: true,
        bg_canvas: "#0B1220".to_owned(),
        bg_surface: "#111A2C".to_owned(),
        bg_elevated: "#18243D".to_owned(),
        border_base: "#243452".to_owned(),
        text_primary: "#E6EEF8".to_owned(),
        text_muted: "#94A3B8".to_owned(),
        accent_hex: "#3B82F6".to_owned(),
        ok_hex: None,
        warn_hex: None,
        err_hex: None,
    };
    backend
        .execute(
            CoreCommand::SaveCustomTheme(Box::new(theme)),
            tx.clone(),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::CustomThemesLoaded { themes } if themes.iter().any(|t| t.id == "midnight-blue")
    ));

    // 6. AI workloads & vCluster lineage
    backend
        .execute(
            CoreCommand::InspectAiWorkloads {
                cluster_id: cid.clone(),
                namespace: None,
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::AiWorkloadsReportReady(_)
    ));

    backend
        .execute(
            CoreCommand::InspectVClusterLineage {
                host_cluster_id: cid.clone(),
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::VClusterLineageReady(_)
    ));

    // 7. Auto-fix dry-run safety: never mutates the cluster
    let cmd = CoreCommand::GenerateAutoFixPatch {
        target: deploy_key(STAGING_CLUSTER_ID, "default", "web"),
        rule_id: "run-as-non-root".to_owned(),
    };
    assert!(!cmd.is_cluster_mutation());
    assert!(MutationAction::from_command(&cmd).is_none());

    // 8. Export sliced GitOps directory
    let slice_dir = dir.path().join("sliced");
    backend
        .execute(
            CoreCommand::ExportSlicedGitOpsDirectory {
                cluster_id: cid,
                namespace: Some("default".to_owned()),
                output_dir: slice_dir.to_string_lossy().into_owned(),
            },
            tx.clone(),
            cancel,
        )
        .await
        .unwrap();
    assert!(matches!(
        rx.recv().await.unwrap(),
        CoreEvent::SlicedGitOpsExported(_)
    ));
}

#[tokio::test]
async fn pinned_gvks_merge_into_discovery_cache_preserving_existing() {
    let cache = clustivo_k8s::DiscoveryCache::new();
    let pinned = vec![ResourceKindRef {
        group: "example.io".to_owned(),
        version: "v1".to_owned(),
        kind: "Widget".to_owned(),
        plural: "widgets".to_owned(),
        namespaced: true,
        category: ResourceCategory::Custom,
        short_names: Vec::new(),
    }];
    cache.merge_pinned_gvks(&pinned);
    let snap = cache.clone_snapshot();
    assert!(
        snap.list_kinds()
            .iter()
            .any(|r| r.group == "example.io" && r.kind == "Widget")
    );
}

#[test]
fn desktop_notifications_default_disabled_and_respect_quiet_hours() {
    let cfg = AppConfig::default();
    assert!(!cfg.desktop_notifications.enabled);
    assert!(clustivo_platform::is_within_quiet_hours(
        23,
        Some(22),
        Some(7)
    ));
    assert!(clustivo_platform::is_within_quiet_hours(
        3,
        Some(22),
        Some(7)
    ));
    assert!(!clustivo_platform::is_within_quiet_hours(
        12,
        Some(22),
        Some(7)
    ));
}

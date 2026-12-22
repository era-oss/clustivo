//! Lens 2026 Sprints 2–3 Layer 2 tests: `SafetyGuard` enforcement, ecosystem module detection,
//! rich mock fixtures, end-to-end mutation flows, and Secret redaction invariants.

use clustivo_core::{
    ConfirmationLevel, CoreBackend, DEV_CLUSTER_ID, MockCoreBackend, MutationAction,
    PROD_CLUSTER_ID, STAGING_CLUSTER_ID, SafetyGuard,
};
use clustivo_types::{
    AppConfig, ArgoRolloutAction, ClusterEnvironment, ClusterId, ClusterUserSettings, CoreCommand,
    CoreEvent, ErrorKind, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn kref(group: &str, version: &str, kind: &str, plural: &str, namespaced: bool) -> ResourceKindRef {
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced,
        short_names: Vec::new(),
        category: ResourceCategory::Custom,
    }
}

fn key(cluster: &str, kind: ResourceKindRef, ns: Option<&str>, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: ClusterId::from(cluster),
        kind,
        namespace: ns.map(str::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::from(format!("{cluster}-{name}")),
    }
}

fn six_mutations(cluster: &str, ns: &str) -> Vec<CoreCommand> {
    vec![
        CoreCommand::PauseKedaScaledObject {
            key: key(
                cluster,
                kref("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
                Some(ns),
                "payments-worker-scaler",
            ),
            paused: true,
        },
        CoreCommand::ArgoRolloutMutate {
            key: key(
                cluster,
                kref("argoproj.io", "v1alpha1", "Rollout", "rollouts", true),
                Some(ns),
                "checkout-api",
            ),
            action: ArgoRolloutAction::PromoteFull,
        },
        CoreCommand::ArgoCdHardRefresh {
            key: key(
                cluster,
                kref(
                    "argoproj.io",
                    "v1alpha1",
                    "Application",
                    "applications",
                    true,
                ),
                Some("argocd"),
                "checkout-web",
            ),
        },
        CoreCommand::ArgoCdTerminateOperation {
            key: key(
                cluster,
                kref(
                    "argoproj.io",
                    "v1alpha1",
                    "Application",
                    "applications",
                    true,
                ),
                Some("argocd"),
                "legacy-billing",
            ),
        },
        CoreCommand::FluxForceSync {
            key: key(
                cluster,
                kref(
                    "kustomize.toolkit.fluxcd.io",
                    "v1",
                    "Kustomization",
                    "kustomizations",
                    true,
                ),
                Some(ns),
                "apps",
            ),
        },
        CoreCommand::ExternalSecretForceRefresh {
            key: key(
                cluster,
                kref(
                    "external-secrets.io",
                    "v1",
                    "ExternalSecret",
                    "externalsecrets",
                    true,
                ),
                Some(ns),
                "payments-db-creds",
            ),
        },
    ]
}

async fn run_cmd(
    backend: &MockCoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, clustivo_types::AppError> {
    let (tx, mut rx) = mpsc::channel(64);
    let res = backend.execute(cmd, tx, CancellationToken::new()).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    res.map(|()| events)
}

#[test]
fn safety_guard_blocks_all_six_mutations_in_global_and_cluster_read_only() {
    let global_ro = AppConfig {
        global_read_only: true,
        ..AppConfig::default()
    };
    for cmd in six_mutations(STAGING_CLUSTER_ID, "default") {
        let err = SafetyGuard::check_command(&cmd, &global_ro)
            .expect_err("global RO must block mutation");
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    }

    let mut cluster_ro = AppConfig::default();
    cluster_ro.cluster_overrides.insert(
        ClusterId::from(STAGING_CLUSTER_ID),
        ClusterUserSettings {
            environment: ClusterEnvironment::Staging,
            read_only: true,
            ..ClusterUserSettings::default()
        },
    );
    for cmd in six_mutations(STAGING_CLUSTER_ID, "default") {
        let err = SafetyGuard::check_command(&cmd, &cluster_ro)
            .expect_err("per-cluster RO must block mutation");
        assert_eq!(err.kind, ErrorKind::ReadOnlyBlocked);
    }
}

#[test]
fn safety_guard_enforces_production_confirmation_tiers_accurately() {
    let mut prod_writable = AppConfig::default();
    prod_writable.cluster_overrides.insert(
        ClusterId::from(PROD_CLUSTER_ID),
        ClusterUserSettings {
            environment: ClusterEnvironment::Production,
            read_only: false,
            ..ClusterUserSettings::default()
        },
    );

    let rollout_key = key(
        PROD_CLUSTER_ID,
        kref("argoproj.io", "v1alpha1", "Rollout", "rollouts", true),
        Some("payments"),
        "checkout-api",
    );
    let app_key = key(
        PROD_CLUSTER_ID,
        kref(
            "argoproj.io",
            "v1alpha1",
            "Application",
            "applications",
            true,
        ),
        Some("argocd"),
        "legacy-billing",
    );

    // High-risk on Production
    for cmd in [
        CoreCommand::ArgoRolloutMutate {
            key: rollout_key.clone(),
            action: ArgoRolloutAction::PromoteFull,
        },
        CoreCommand::ArgoRolloutMutate {
            key: rollout_key.clone(),
            action: ArgoRolloutAction::Abort,
        },
        CoreCommand::ArgoCdTerminateOperation {
            key: app_key.clone(),
        },
    ] {
        assert_eq!(
            MutationAction::from_command(&cmd),
            Some(MutationAction::ArgoRolloutHighRisk)
        );
        assert_eq!(
            SafetyGuard::classify_command(&cmd, &prod_writable),
            ConfirmationLevel::HighRiskConfirmationRequired
        );
        let err = SafetyGuard::check_command(&cmd, &prod_writable)
            .expect_err("prod high-risk action must require typed confirmation");
        assert_eq!(err.kind, ErrorKind::ConfirmationRequired);
    }

    // Typed confirmation succeeds only when matching resource name exactly
    let prod_id = ClusterId::from(PROD_CLUSTER_ID);
    assert_eq!(
        MutationAction::ArgoRolloutHighRisk.as_str(),
        "argo_rollout_high_risk"
    );
    assert_eq!(
        MutationAction::ExternalSecretForceSync.as_str(),
        "external_secret_force_sync"
    );
    assert!(
        SafetyGuard::check_mutation_action(
            MutationAction::ArgoRolloutHighRisk,
            &prod_id,
            Some("checkout-api"),
            Some("wrong-name"),
            &prod_writable
        )
        .is_err()
    );
    assert!(
        SafetyGuard::check_mutation_action(
            MutationAction::ArgoRolloutHighRisk,
            &prod_id,
            Some("checkout-api"),
            Some("checkout-api"),
            &prod_writable
        )
        .is_ok()
    );

    // StandardMutation on Production (allowed once RO is unlocked)
    let standard_cmds = [
        CoreCommand::ArgoRolloutMutate {
            key: rollout_key.clone(),
            action: ArgoRolloutAction::PromoteStep,
        },
        CoreCommand::ArgoRolloutMutate {
            key: rollout_key.clone(),
            action: ArgoRolloutAction::Retry,
        },
        CoreCommand::ArgoRolloutMutate {
            key: rollout_key,
            action: ArgoRolloutAction::Restart,
        },
        CoreCommand::ArgoCdHardRefresh { key: app_key },
        CoreCommand::PauseKedaScaledObject {
            key: key(
                PROD_CLUSTER_ID,
                kref("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
                Some("payments"),
                "payments-worker-scaler",
            ),
            paused: true,
        },
        CoreCommand::FluxForceSync {
            key: key(
                PROD_CLUSTER_ID,
                kref(
                    "kustomize.toolkit.fluxcd.io",
                    "v1",
                    "Kustomization",
                    "kustomizations",
                    true,
                ),
                Some("payments"),
                "apps",
            ),
        },
        CoreCommand::ExternalSecretForceRefresh {
            key: key(
                PROD_CLUSTER_ID,
                kref(
                    "external-secrets.io",
                    "v1",
                    "ExternalSecret",
                    "externalsecrets",
                    true,
                ),
                Some("payments"),
                "payments-db-creds",
            ),
        },
    ];
    for cmd in standard_cmds {
        assert_eq!(
            SafetyGuard::classify_command(&cmd, &prod_writable),
            ConfirmationLevel::StandardMutation
        );
        SafetyGuard::check_command(&cmd, &prod_writable)
            .expect("standard mutation should pass when prod RO is off");
    }
}

#[tokio::test]
async fn mock_ecosystem_detection_distinguishes_full_prod_from_minimal_dev() {
    let backend = MockCoreBackend::new();

    let prod_events = run_cmd(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: ClusterId::from(PROD_CLUSTER_ID),
        },
    )
    .await
    .expect("connect prod");
    let prod_mods = prod_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::EcosystemModulesDetected { modules, .. } => Some(*modules),
            _ => None,
        })
        .expect("prod must emit EcosystemModulesDetected");
    assert!(prod_mods.argo_cd);
    assert!(prod_mods.argo_rollouts);
    assert!(prod_mods.flux_cd);
    assert!(prod_mods.external_secrets);
    assert!(prod_mods.dra_or_gpu);
    assert!(prod_mods.keda);
    assert!(prod_mods.karpenter);
    assert!(prod_mods.vpa);

    let dev_events = run_cmd(
        &backend,
        CoreCommand::ConnectCluster {
            cluster_id: ClusterId::from(DEV_CLUSTER_ID),
        },
    )
    .await
    .expect("connect dev");
    let dev_mods = dev_events
        .iter()
        .find_map(|e| match e {
            CoreEvent::EcosystemModulesDetected { modules, .. } => Some(*modules),
            _ => None,
        })
        .expect("dev must emit EcosystemModulesDetected");
    assert!(!dev_mods.argo_cd);
    assert!(!dev_mods.argo_rollouts);
    assert!(!dev_mods.flux_cd);
    assert!(!dev_mods.external_secrets);
    assert!(!dev_mods.dra_or_gpu);
    assert!(!dev_mods.keda);
    assert!(!dev_mods.karpenter);
    assert!(!dev_mods.vpa);
}

#[tokio::test]
async fn mock_inspect_all_five_dashboards_and_verify_zero_plaintext_secret_leaks() {
    let backend = MockCoreBackend::new();
    let prod = ClusterId::from(PROD_CLUSTER_ID);

    // 1. Auto Scaling
    let evs = run_cmd(
        &backend,
        CoreCommand::InspectAutoScaling {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await
    .expect("inspect autoscaling");
    let auto = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::AutoScalingReportReady(r) => Some(r),
            _ => None,
        })
        .expect("AutoScalingReportReady");
    assert!(auto.keda_installed);
    assert!(auto.karpenter_installed);
    assert!(auto.vpa_count >= 1);
    assert!(auto.kpis.hpas_total >= 2);
    assert!(auto.kpis.hpas_at_max >= 1);
    assert!(auto.kpis.node_pools_total >= 2);
    assert!(auto.kpis.node_claims_total >= 2);
    assert!(auto.kpis.pending_pods_total >= 1);

    // 2. Device Resources (DRA & GPUs)
    let evs = run_cmd(
        &backend,
        CoreCommand::InspectDeviceResources {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await
    .expect("inspect device resources");
    let dra = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::DeviceResourcesReportReady(r) => Some(r),
            _ => None,
        })
        .expect("DeviceResourcesReportReady");
    assert!(dra.total_gpu_allocatable >= 12); // 8 NVIDIA + 4 AMD
    assert!(!dra.slices.is_empty());
    assert!(dra.claims.len() >= 3);
    assert!(!dra.templates.is_empty());
    assert!(!dra.classes.is_empty());
    assert!(dra.pending_claims_count >= 1);
    assert!(dra.orphaned_claims_count >= 1);

    // 3. Argo CD (+ Rollouts + Redacted Settings)
    let evs = run_cmd(
        &backend,
        CoreCommand::InspectArgoCd {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await
    .expect("inspect argocd");
    let argo = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ArgoCdDashboardReady(r) => Some(r),
            _ => None,
        })
        .expect("ArgoCdDashboardReady");
    assert!(argo.rollouts_installed);
    assert!(argo.apps.len() >= 3);
    assert!(!argo.app_sets.is_empty());
    assert!(!argo.projects.is_empty());
    assert!(!argo.rollouts.is_empty());
    assert!(!argo.analyses.is_empty());
    assert!(!argo.experiments.is_empty());
    assert!(!argo.settings.repositories.is_empty());
    assert!(!argo.settings.clusters.is_empty());
    let argo_json = serde_json::to_string(argo).expect("serialize argo report");
    assert!(!argo_json.contains("SUPER-SECRET-ARGO-REPO-TOKEN-DO-NOT-LEAK"));
    assert!(!argo_json.contains("PRIVATE-SSH-KEY-SENTINEL-DO-NOT-LEAK"));
    assert!(!argo_json.contains("ARGO-CLUSTER-BEARER-SENTINEL-DO-NOT-LEAK"));

    // 4. Flux CD
    let evs = run_cmd(
        &backend,
        CoreCommand::InspectFluxCd {
            cluster_id: prod.clone(),
            namespace: None,
        },
    )
    .await
    .expect("inspect flux");
    let flux = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::FluxCdDashboardReady(r) => Some(r),
            _ => None,
        })
        .expect("FluxCdDashboardReady");
    assert!(flux.sources.len() >= 2);
    assert!(flux.kustomizations.len() >= 2);
    assert!(!flux.helm_releases.is_empty());
    assert!(flux.notifications.len() >= 3);
    assert!(!flux.lineage.edges.is_empty());

    // 5. External Secrets (zero plaintext secrets)
    let evs = run_cmd(
        &backend,
        CoreCommand::InspectExternalSecrets {
            cluster_id: prod,
            namespace: None,
        },
    )
    .await
    .expect("inspect eso");
    let eso = evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ExternalSecretsDashboardReady(r) => Some(r),
            _ => None,
        })
        .expect("ExternalSecretsDashboardReady");
    assert!(eso.external_secrets.len() >= 2);
    assert!(eso.stores.len() >= 2);
    assert!(!eso.cluster_external_secrets.is_empty());
    assert!(!eso.push_secrets.is_empty());
    assert!(eso.generators.len() >= 3);
    let eso_json = serde_json::to_string(eso).expect("serialize eso report");
    assert!(!eso_json.contains("SUPER-SECRET"));
}

#[tokio::test]
async fn mock_mutations_update_state_and_reemit_reports() {
    let backend = MockCoreBackend::new();

    // KEDA pause & resume toggle on writable staging cluster
    let so_key = key(
        STAGING_CLUSTER_ID,
        kref("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
        Some("default"),
        "payments-worker-scaler",
    );
    let pause_evs = run_cmd(
        &backend,
        CoreCommand::PauseKedaScaledObject {
            key: so_key.clone(),
            paused: true,
        },
    )
    .await
    .expect("pause KEDA");
    assert!(pause_evs.iter().any(
        |e| matches!(e, CoreEvent::MutationCompleted { action, .. } if action == "keda_pause")
    ));
    let after_pause = pause_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::AutoScalingReportReady(r) => Some(r),
            _ => None,
        })
        .expect("refreshed autoscaling report after pause");
    assert!(
        after_pause
            .needs_attention
            .iter()
            .any(|item| item.name == "payments-worker-scaler"
                && item.reason.to_ascii_lowercase().contains("paused")),
        "paused KEDA scaler should appear as paused in refreshed report: {:?}",
        after_pause.needs_attention
    );

    let resume_evs = run_cmd(
        &backend,
        CoreCommand::PauseKedaScaledObject {
            key: so_key,
            paused: false,
        },
    )
    .await
    .expect("resume KEDA");
    assert!(
        resume_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::AutoScalingReportReady(_)))
    );

    // Argo Rollout PromoteStep -> Abort -> Retry -> Restart -> PromoteFull on staging
    let rollout_key = key(
        STAGING_CLUSTER_ID,
        kref("argoproj.io", "v1alpha1", "Rollout", "rollouts", true),
        Some("default"),
        "checkout-api",
    );
    for (action, expected_phase) in [
        (ArgoRolloutAction::PromoteStep, "Progressing"),
        (ArgoRolloutAction::Abort, "Degraded"),
        (ArgoRolloutAction::Retry, "Progressing"),
        (ArgoRolloutAction::Restart, "Progressing"),
        (ArgoRolloutAction::PromoteFull, "Healthy"),
    ] {
        let evs = run_cmd(
            &backend,
            CoreCommand::ArgoRolloutMutate {
                key: rollout_key.clone(),
                action,
            },
        )
        .await
        .expect("rollout mutate");
        let argo = evs
            .iter()
            .find_map(|e| match e {
                CoreEvent::ArgoCdDashboardReady(r) => Some(r),
                _ => None,
            })
            .expect("refreshed argo dashboard");
        let ro = argo
            .rollouts
            .iter()
            .find(|r| r.name == "checkout-api")
            .expect("checkout-api rollout");
        assert_eq!(ro.phase, expected_phase, "action={action:?}");
    }

    // Argo CD hard refresh & terminate operation
    let app_key = key(
        STAGING_CLUSTER_ID,
        kref(
            "argoproj.io",
            "v1alpha1",
            "Application",
            "applications",
            true,
        ),
        Some("argocd"),
        "legacy-billing",
    );
    let hr_evs = run_cmd(
        &backend,
        CoreCommand::ArgoCdHardRefresh {
            key: app_key.clone(),
        },
    )
    .await
    .expect("hard refresh");
    assert!(
        hr_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::ArgoCdDashboardReady(_)))
    );

    let term_evs = run_cmd(
        &backend,
        CoreCommand::ArgoCdTerminateOperation { key: app_key },
    )
    .await
    .expect("terminate op");
    assert!(term_evs.iter().any(|e| matches!(e, CoreEvent::MutationCompleted { action, .. } if action == "argocd_terminate_operation")));

    // Flux ForceSync (cross-namespace sourceRef!)
    let ks_key = key(
        STAGING_CLUSTER_ID,
        kref(
            "kustomize.toolkit.fluxcd.io",
            "v1",
            "Kustomization",
            "kustomizations",
            true,
        ),
        Some("default"),
        "apps",
    );
    let flux_evs = run_cmd(&backend, CoreCommand::FluxForceSync { key: ks_key })
        .await
        .expect("flux force sync");
    let flux_summary = flux_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::MutationCompleted { action, summary } if action == "flux_force_sync" => {
                Some(summary.as_str())
            }
            _ => None,
        })
        .expect("flux_force_sync MutationCompleted");
    assert!(flux_summary.contains("flux-system/flux-system"));
    assert!(
        flux_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::FluxCdDashboardReady(_)))
    );

    // ExternalSecret force refresh
    let es_key = key(
        STAGING_CLUSTER_ID,
        kref(
            "external-secrets.io",
            "v1",
            "ExternalSecret",
            "externalsecrets",
            true,
        ),
        Some("default"),
        "payments-db-creds",
    );
    let eso_evs = run_cmd(
        &backend,
        CoreCommand::ExternalSecretForceRefresh { key: es_key },
    )
    .await
    .expect("eso force refresh");
    assert!(eso_evs.iter().any(|e| matches!(e, CoreEvent::MutationCompleted { action, .. } if action == "external_secret_force_sync")));
    assert!(
        eso_evs
            .iter()
            .any(|e| matches!(e, CoreEvent::ExternalSecretsDashboardReady(_)))
    );
}

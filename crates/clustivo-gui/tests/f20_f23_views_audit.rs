//! Sharded headless Rune layout audit for all 11 dedicated `F-20` & `F-23` views.
//!
//! Mounts every new view (`Orphans`, `PolicyReports`, `AttackPaths`, `PvcDisk`, `Pipelines`,
//! `RuntimeSecurity`, `Federation`, `GitOpsPr`, `TemplatesPreview`, `TeamSync`, `LocalClusters`)
//! at both `1280x800` and narrow `960x620` across English and Vietnamese with seeded realistic
//! DTO data, asserting zero horizontal overflow, clean bounds, and zero leaked debug/secret text.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{ActiveView, GuiState};
use clustivo_gui::view_gui;
use clustivo_types::{
    AttackPathChain, AttackPathReport, AttackPathRiskTag, CapiClusterSummary, CapiInventoryReport,
    CapiMachineRow, ClusterId, FalcoWebhookReceiverState, FederatedMemberCluster,
    FederationBindingRow, FederationControllerKind, FederationReport, HealthLevel, IdpDeepLinkCard,
    Language, LocalClusterActionKind, LocalClusterActionResult, LocalClusterProvider,
    LocalClusterProviderStatus, LocalManifestSourceKind, MetricsSourceKind, ObjectKey,
    OptimizationCategory, OptimizationPlan, OptimizationProposal, OrphanDeleteResult,
    OrphanSweepReport, OrphanedResourceEntry, PipelineEngineKind, PipelineHubReport,
    PipelineRunSummary, PipelineStepSpan, PolicyReportFinding, PolicyReportResult,
    PolicyReportSummary, PvcDiskUsageRow, RenderedTemplateDoc, ResourceKindRef, ResourceUid,
    RuntimeAlertCategory, RuntimeSecurityAlert, RuntimeSecurityReport, RuntimeSecuritySource,
    SanitizerSeverity, SecuritySeverity, TeamSyncBackendKind, TeamSyncSpaceSummary,
    TeamSyncStatusReport, TemplateDiagnostic, TemplatePreviewReport, TetragonPolicySummary,
};
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn f20/f23 audit thread");
    handle.join().expect("f20/f23 audit thread panicked");
}

fn assert_keys_within_viewport_x(
    rt: &Runtime<GuiState>,
    viewport: (f32, f32),
    keys: &[&str],
    label: &str,
) {
    let elements = rt.elements();
    let (vw, _vh) = viewport;
    let tol = 2.0_f32;
    for key in keys {
        let el = elements
            .iter()
            .find(|e| e.key.as_deref() == Some(*key))
            .unwrap_or_else(|| panic!("[{label}] expected key `{key}` to be mounted"));
        let [x, _y, w, h] = el.rect;
        assert!(
            w > 0.0 && h > 0.0,
            "[{label}] key `{key}` has degenerate rect {:?}",
            el.rect
        );
        assert!(
            x >= -tol && (x + w) <= vw + tol,
            "[{label}] key `{key}` overflows viewport width {vw}: rect={:?}",
            el.rect
        );
    }
}

fn assert_no_debug_or_secret_leaks(rt: &Runtime<GuiState>, label: &str) {
    for el in rt.elements() {
        if let Some(txt) = &el.text {
            assert!(
                !txt.contains("ActiveView::") && !txt.contains("Some("),
                "[{label}] debug text leaked: {txt}"
            );
            assert!(
                !txt.contains("supersecretpassphrase") && !txt.contains("ghp_1234567890abcdef"),
                "[{label}] secret leaked into rendered UI: {txt}"
            );
        }
    }
}

fn kind_ref(kind: &str) -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: kind.to_owned(),
        plural: format!("{}s", kind.to_ascii_lowercase()),
        namespaced: true,
        short_names: Vec::new(),
        category: clustivo_types::ResourceCategory::Workloads,
    }
}

fn obj_key(cid: ClusterId, kind: ResourceKindRef, ns: Option<&str>, name: &str) -> ObjectKey {
    ObjectKey {
        cluster_id: cid,
        kind,
        namespace: ns.map(str::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::new(format!("uid-{name}")),
    }
}

fn active_cluster_id(state: &GuiState) -> ClusterId {
    state
        .active_cluster
        .clone()
        .unwrap_or_else(|| ClusterId::from("mock-prod"))
}

fn run_matrix(
    view: ActiveView,
    name: &str,
    keys: &[&str],
    seed: impl Fn(&mut GuiState, ClusterId) + Send + 'static,
) {
    run_on_large_stack({
        let keys: Vec<&'static str> = keys
            .iter()
            .map(|k| Box::leak((*k).to_owned().into_boxed_str()) as &'static str)
            .collect();
        let name = name.to_owned();
        move || {
            for lang in [Language::En, Language::Vi] {
                for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
                    let label = format!("{name}/{lang:?}/{}x{}", viewport.0, viewport.1);
                    let mut state = build_mock_preview_state("workloads");
                    state.config.language = lang;
                    state.active_view = view;
                    let cid = active_cluster_id(&state);
                    seed(&mut state, cid);

                    let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);

                    assert_keys_within_viewport_x(&rt, viewport, &keys, &label);
                    assert_no_debug_or_secret_leaks(&rt, &label);
                }
            }
        }
    });
}

#[test]
fn shard_1_orphans_and_policy_reports() {
    run_matrix(
        ActiveView::Orphans,
        "orphans",
        &[
            "view-orphans",
            "orphans-sweep-btn",
            "orphans-kpi-strip",
            "orphans-kind-filter-bar",
            "orphans-backup-banner",
            "orphans-confirm-bar",
            "orphan-row-0",
            "orphan-row-1",
        ],
        |state, cid| {
            let cm_key = obj_key(
                cid.clone(),
                kind_ref("ConfigMap"),
                Some("payments"),
                "unused-legacy-config",
            );
            let pvc_key = obj_key(
                cid.clone(),
                kind_ref("PersistentVolumeClaim"),
                Some("staging"),
                "old-cache-pvc",
            );
            let mut counts = BTreeMap::new();
            counts.insert("ConfigMap".to_owned(), 1);
            counts.insert("PersistentVolumeClaim".to_owned(), 1);
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.orphan_report = Some(OrphanSweepReport {
                cluster_id: cid,
                entries: vec![
                    OrphanedResourceEntry {
                        key: cm_key.clone(),
                        category: "Config".to_owned(),
                        reason: "Unreferenced by any Pod, Deployment, or StatefulSet".to_owned(),
                        reclaimable_storage_bytes: None,
                        age_ms: Some(86_400_000 * 14),
                        suppressed_by_annotation: false,
                    },
                    OrphanedResourceEntry {
                        key: pvc_key,
                        category: "Storage".to_owned(),
                        reason: "Protected by kor/used=true annotation".to_owned(),
                        reclaimable_storage_bytes: Some(20 * 1024 * 1024 * 1024),
                        age_ms: Some(86_400_000 * 30),
                        suppressed_by_annotation: true,
                    },
                ],
                counts_by_kind: counts,
                total_reclaimable_bytes: 20 * 1024 * 1024 * 1024,
                scanned_at_epoch_ms: 1_735_000_000_000,
            });
            cs.last_orphan_delete = Some(OrphanDeleteResult {
                backup_bundle_path: "/tmp/clustivo-orphan-backup.tar.gz".to_owned(),
                deleted_keys: Vec::new(),
                failed: Vec::new(),
            });
            state.orphan_selected_keys = vec![cm_key];
        },
    );

    run_matrix(
        ActiveView::PolicyReports,
        "policy_reports",
        &[
            "view-policy-reports",
            "policy-reports-refresh-btn",
            "policy-reports-kpi-strip",
            "policy-reports-source-bar",
            "policy-reports-severity-bar",
            "policy-finding-row-0",
            "policy-finding-jump-0",
        ],
        |state, cid| {
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.policy_reports = Some(PolicyReportSummary {
                cluster_id: cid.clone(),
                pass_count: 42,
                fail_count: 3,
                warn_count: 5,
                error_count: 1,
                skip_count: 2,
                detected_sources: vec![
                    "kyverno".to_owned(),
                    "gatekeeper".to_owned(),
                    "mutating-admission".to_owned(),
                ],
                findings: vec![PolicyReportFinding {
                    report_name: "cpolr-baseline".to_owned(),
                    policy: "disallow-privileged-containers".to_owned(),
                    rule: "require-non-privileged".to_owned(),
                    source: "kyverno".to_owned(),
                    category: "MutatingAdmissionPolicy".to_owned(),
                    severity: SecuritySeverity::High,
                    result: PolicyReportResult::Fail,
                    message: "Container api-server runs with privileged: true".to_owned(),
                    target: Some(obj_key(
                        cid,
                        ResourceKindRef::pod(),
                        Some("payments"),
                        "api-server-7d9c",
                    )),
                    timestamp_epoch_ms: Some(1_735_000_000_000),
                }],
                scanned_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );
}

#[test]
fn shard_2_attack_paths_and_pvc_disk() {
    run_matrix(
        ActiveView::AttackPaths,
        "attack_paths",
        &[
            "view-attack-paths",
            "attack-paths-refresh-btn",
            "attack-paths-summary-card",
            "attack-paths-topology-jump-btn",
            "attack-path-chain-0",
            "attack-path-hops-0",
        ],
        |state, cid| {
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.attack_paths = Some(AttackPathReport {
                cluster_id: cid.clone(),
                chains: vec![AttackPathChain {
                    id: "chain-1".to_owned(),
                    severity: SecuritySeverity::Critical,
                    score: 94,
                    hops: vec![
                        obj_key(
                            cid.clone(),
                            kind_ref("Ingress"),
                            Some("edge"),
                            "public-gw",
                        ),
                        obj_key(
                            cid.clone(),
                            ResourceKindRef::pod(),
                            Some("payments"),
                            "checkout-api",
                        ),
                        obj_key(
                            cid.clone(),
                            kind_ref("ServiceAccount"),
                            Some("payments"),
                            "checkout-sa",
                        ),
                        obj_key(
                            cid,
                            kind_ref("Secret"),
                            Some("kube-system"),
                            "cluster-admin-token",
                        ),
                    ],
                    risk_tags: vec![
                        AttackPathRiskTag::PublicEntrypoint,
                        AttackPathRiskTag::PrivilegedSa,
                        AttackPathRiskTag::SecretReadAccess,
                        AttackPathRiskTag::ActiveRuntimeAlert,
                    ],
                    summary: "Public ingress exposes a workload bound to an overprivileged SA with active runtime shell alert.".to_owned(),
                    remediation: "Scope RBAC RoleBinding to payments namespace and disable automountServiceAccountToken.".to_owned(),
                }],
                tags_by_object: BTreeMap::new(),
                scanned_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );

    run_matrix(
        ActiveView::PvcDisk,
        "pvc_disk",
        &[
            "view-pvc-disk",
            "pvc-disk-refresh-btn",
            "pvc-disk-kpi-strip",
            "pvc-disk-row-0",
            "pvc-disk-resize-btn-0",
        ],
        |state, cid| {
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.pvc_disk_usage = vec![PvcDiskUsageRow {
                pvc_key: obj_key(
                    cid,
                    kind_ref("PersistentVolumeClaim"),
                    Some("data"),
                    "postgres-primary-data",
                ),
                pod_name: Some("postgres-0".to_owned()),
                node_name: Some("worker-node-1".to_owned()),
                storage_class: Some("gp3-encrypted".to_owned()),
                volume_attributes_class: Some("vac-high-iops".to_owned()),
                allow_expansion: true,
                capacity_bytes: 100 * 1024 * 1024 * 1024,
                used_bytes: Some(92 * 1024 * 1024 * 1024),
                available_bytes: Some(8 * 1024 * 1024 * 1024),
                used_percent: Some(92.0),
                inodes_used_percent: Some(41.5),
                source: MetricsSourceKind::KubeletStats,
                note: Some("Kubelet proxy RBAC fallback active on node worker-node-2".to_owned()),
            }];
        },
    );
}

#[test]
fn shard_3_pipelines_and_runtime_security() {
    run_matrix(
        ActiveView::Pipelines,
        "pipelines",
        &[
            "view-pipelines",
            "pipelines-refresh-btn",
            "pipelines-engines-strip",
            "pipeline-run-0",
            "pipeline-step-logs-btn-0",
            "pipelines-idp-section",
            "pipelines-idp-card-0",
        ],
        |state, cid| {
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.pipelines = Some(PipelineHubReport {
                cluster_id: cid.clone(),
                detected_engines: vec![
                    PipelineEngineKind::Tekton,
                    PipelineEngineKind::ArgoWorkflows,
                ],
                runs: vec![PipelineRunSummary {
                    engine: PipelineEngineKind::Tekton,
                    key: obj_key(
                        cid.clone(),
                        kind_ref("PipelineRun"),
                        Some("ci"),
                        "build-api-v2",
                    ),
                    pipeline_name: "build-and-sign".to_owned(),
                    phase: "Succeeded".to_owned(),
                    health: HealthLevel::Healthy,
                    progress_label: "2/2 steps".to_owned(),
                    started_at_epoch_ms: 1_734_999_900_000,
                    duration_ms: 95_000,
                    git_revision: Some("a1b2c3d".to_owned()),
                    steps: vec![PipelineStepSpan {
                        task_name: "compile".to_owned(),
                        step_name: "cargo-build".to_owned(),
                        phase: "Succeeded".to_owned(),
                        started_at_epoch_ms: 1_734_999_900_000,
                        finished_at_epoch_ms: Some(1_734_999_960_000),
                        duration_ms: 60_000,
                        exit_code: Some(0),
                        pod_name: Some("build-api-v2-compile-pod".to_owned()),
                        container_name: Some("step-cargo-build".to_owned()),
                        depends_on: Vec::new(),
                    }],
                }],
                idp_cards: vec![
                    IdpDeepLinkCard {
                        workload_key: obj_key(
                            cid.clone(),
                            kind_ref("Deployment"),
                            Some("payments"),
                            "checkout-api",
                        ),
                        provider_label: "Backstage".to_owned(),
                        component_id: Some("component:default/checkout-api".to_owned()),
                        git_revision: Some("a1b2c3d".to_owned()),
                        https_url:
                            "https://backstage.example.com/catalog/default/component/checkout-api"
                                .to_owned(),
                    },
                    IdpDeepLinkCard {
                        workload_key: obj_key(
                            cid,
                            kind_ref("Deployment"),
                            Some("payments"),
                            "insecure-ignored",
                        ),
                        provider_label: "Insecure".to_owned(),
                        component_id: None,
                        git_revision: None,
                        https_url: "http://insecure.example.com/should-not-render".to_owned(),
                    },
                ],
                scanned_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );

    run_matrix(
        ActiveView::RuntimeSecurity,
        "runtime_security",
        &[
            "view-runtime-security",
            "runtime-sec-refresh-btn",
            "runtime-sec-webhook-card",
            "runtime-sec-controls-bar",
            "runtime-sec-stream-toggle-btn",
            "runtime-sec-webhook-toggle-btn",
            "runtime-sec-alert-0",
            "runtime-sec-policies-card",
            "runtime-sec-policy-0",
        ],
        |state, cid| {
            state.falco_webhook_state = FalcoWebhookReceiverState {
                running: true,
                bind_address: "127.0.0.1".to_owned(),
                port: 8765,
                received_events: 14,
                last_error: None,
            };
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.runtime_security = Some(RuntimeSecurityReport {
                cluster_id: cid.clone(),
                detected_sources: vec![
                    RuntimeSecuritySource::FalcosidekickWebhook,
                    RuntimeSecuritySource::TetragonCrd,
                ],
                tracing_policies: vec![TetragonPolicySummary {
                    key: obj_key(
                        cid.clone(),
                        kind_ref("TracingPolicy"),
                        None,
                        "block-shell-in-prod",
                    ),
                    namespaced: false,
                    kprobe_count: 2,
                    tracepoint_count: 1,
                    enforces_sigkill: true,
                    hooks: vec!["security_bprm_check".to_owned()],
                }],
                alerts: vec![RuntimeSecurityAlert {
                    id: "alert-1".to_owned(),
                    cluster_id: cid,
                    source: RuntimeSecuritySource::FalcosidekickWebhook,
                    category: RuntimeAlertCategory::UnexpectedShell,
                    severity: SecuritySeverity::Critical,
                    rule_name: "Terminal shell in container".to_owned(),
                    message: "Shell spawned inside container checkout-api (user=root)".to_owned(),
                    namespace: Some("payments".to_owned()),
                    pod_name: Some("checkout-api-7f8a".to_owned()),
                    container_name: Some("api".to_owned()),
                    process_binary: Some("/bin/sh".to_owned()),
                    action_taken: Some("Sigkill".to_owned()),
                    timestamp_epoch_ms: 1_735_000_000_000,
                    occurrence_count: 3,
                }],
                webhook_state: state.falco_webhook_state.clone(),
                scanned_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );
}

#[test]
fn shard_4_federation_and_gitops_pr() {
    run_matrix(
        ActiveView::Federation,
        "federation",
        &[
            "view-federation",
            "federation-refresh-btn",
            "federation-summary-strip",
            "federation-members-card",
            "federation-member-0",
            "federation-bindings-card",
            "federation-binding-0",
        ],
        |state, cid| {
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.federation = Some(FederationReport {
                hub_cluster_id: cid.clone(),
                detected_controllers: vec![
                    FederationControllerKind::Karmada,
                    FederationControllerKind::OpenClusterManagement,
                    FederationControllerKind::RancherFleet,
                ],
                member_clusters: vec![FederatedMemberCluster {
                    controller: FederationControllerKind::Karmada,
                    key: obj_key(cid.clone(), kind_ref("Cluster"), None, "member-eu-west"),
                    member_name: "member-eu-west".to_owned(),
                    ready: true,
                    health: HealthLevel::Healthy,
                    sync_mode: Some("Push".to_owned()),
                    k8s_version: Some("v1.34.1".to_owned()),
                    summary: "All agents healthy and synchronized".to_owned(),
                }],
                bindings: vec![FederationBindingRow {
                    controller: FederationControllerKind::RancherFleet,
                    key: obj_key(
                        cid,
                        kind_ref("GitRepo"),
                        Some("fleet-default"),
                        "platform-addons",
                    ),
                    policy_or_repo_name: "platform-addons".to_owned(),
                    target_resource: "Helm/cert-manager".to_owned(),
                    placed_clusters: vec!["member-eu-west".to_owned(), "member-us-east".to_owned()],
                    ready_clusters: 2,
                    desired_clusters: 2,
                    health: HealthLevel::Healthy,
                    status_summary: "Synced revision main@9f8e7d6".to_owned(),
                }],
                scanned_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );

    run_matrix(
        ActiveView::GitOpsPr,
        "gitops_pr",
        &[
            "view-gitops-pr",
            "gitops-pr-generate-btn",
            "gitops-pr-form-card",
            "gitops-pr-repo-input",
            "gitops-pr-branch-input",
            "gitops-pr-dry-run-btn",
            "gitops-pr-create-btn",
            "gitops-pr-savings-strip",
            "gitops-pr-proposal-0",
        ],
        |state, cid| {
            state.widgets.gitops_pr_branch_edit = rune::TextEdit::new("main");
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.optimization_plan = Some(OptimizationPlan {
                cluster_id: cid.clone(),
                proposals: vec![OptimizationProposal {
                    id: "opt-1".to_owned(),
                    category: OptimizationCategory::Rightsizing,
                    target: obj_key(
                        cid,
                        kind_ref("Deployment"),
                        Some("payments"),
                        "checkout-api",
                    ),
                    title: "Rightsize checkout-api CPU request from 2000m to 500m".to_owned(),
                    rationale: "P99 CPU utilization stayed under 310m across the last 7 days.".to_owned(),
                    risk_level: "low".to_owned(),
                    estimated_monthly_savings_usd: Some(148.50),
                    suggested_file_path: "apps/payments/checkout-api.yaml".to_owned(),
                    before_yaml: "cpu: 2000m\n".to_owned(),
                    after_yaml: "cpu: 500m\n".to_owned(),
                    unified_diff: "--- a/apps/payments/checkout-api.yaml\n+++ b/apps/payments/checkout-api.yaml\n@@ -1 +1 @@\n-cpu: 2000m\n+cpu: 500m\n".to_owned(),
                }],
                total_estimated_monthly_savings_usd: 148.50,
                pr_title: "chore(k8s): rightsize payments/checkout-api".to_owned(),
                pr_body_markdown: "Estimated savings: $148.50/mo".to_owned(),
                generated_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );
}

#[test]
fn shard_5_templates_preview_and_team_sync() {
    run_matrix(
        ActiveView::TemplatesPreview,
        "templates_preview",
        &[
            "view-templates-preview",
            "templates-preview-render-btn",
            "templates-preview-form-card",
            "templates-preview-path-input",
            "templates-preview-values-input",
            "templates-preview-live-drift-btn",
            "templates-preview-summary-strip",
            "templates-preview-diagnostics-card",
            "template-diag-0",
            "template-doc-0",
        ],
        |state, cid| {
            let cs = state.clusters.entry(cid).or_default();
            cs.template_preview = Some(TemplatePreviewReport {
                source_kind: LocalManifestSourceKind::HelmChart,
                source_path: "./charts/checkout".to_owned(),
                documents: vec![RenderedTemplateDoc {
                    source_file: "templates/deployment.yaml".to_owned(),
                    api_version: "apps/v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    namespace: Some("payments".to_owned()),
                    name: "checkout-api".to_owned(),
                    rendered_yaml:
                        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n"
                            .to_owned(),
                }],
                drift_entries: Vec::new(),
                diagnostics: vec![TemplateDiagnostic {
                    rule_id: "TPL-001".to_owned(),
                    severity: SanitizerSeverity::Warn,
                    file_path: "templates/deployment.yaml".to_owned(),
                    line_no: Some(28),
                    message: "Missing resource memory limit on container api".to_owned(),
                    remediation: "Set resources.limits.memory to prevent noisy-neighbor eviction."
                        .to_owned(),
                }],
                cli_warnings: Vec::new(),
                rendered_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );

    run_matrix(
        ActiveView::TeamSync,
        "team_sync",
        &[
            "view-team-sync",
            "team-sync-refresh-btn",
            "team-sync-config-card",
            "team-sync-space-input",
            "team-sync-passphrase-input",
            "team-sync-save-btn",
            "team-sync-preview-btn",
            "team-sync-pull-btn",
            "team-sync-push-btn",
            "team-sync-status-card",
            "team-sync-accept-remote-btn",
            "team-sync-keep-local-btn",
            "team-sync-merge-btn",
            "team-sync-space-0",
        ],
        |state, _cid| {
            state.config.team_sync.backend = TeamSyncBackendKind::GitRepo {
                repo_path: "./sync-repo".to_owned(),
                remote_name: "origin".to_owned(),
                branch: "main".to_owned(),
                subdir: "spaces".to_owned(),
            };
            state.team_sync_status = Some(TeamSyncStatusReport {
                space_id: "platform-team".to_owned(),
                revision: 7,
                bundle_sha256: "abc123def456".to_owned(),
                action: "conflict".to_owned(),
                conflict_detected: true,
                changed_sections: vec!["workspaces".to_owned()],
                message: Some("Remote revision 7 diverges from local revision 6.".to_owned()),
            });
            state.team_sync_spaces = vec![TeamSyncSpaceSummary {
                space_id: "platform-team".to_owned(),
                space_name: "Platform Engineering".to_owned(),
                local_revision: 6,
                remote_revision: 7,
                remote_sha256: "abc123def456".to_owned(),
                updated_at_epoch_ms: 1_735_000_000_000,
                has_conflict: true,
                diff_summary: vec!["+1 workspace".to_owned(), "~2 promql snippets".to_owned()],
            }];
        },
    );
}

#[test]
fn shard_6_local_clusters_and_capi() {
    run_matrix(
        ActiveView::LocalClusters,
        "local_clusters",
        &[
            "view-local-clusters",
            "local-clusters-refresh-btn",
            "local-clusters-wizard-card",
            "local-cluster-name-input",
            "local-cluster-confirm-input",
            "local-clusters-last-result",
            "local-clusters-providers-card",
            "local-provider-0",
            "local-provider-1",
            "local-clusters-capi-card",
            "capi-cluster-0",
        ],
        |state, cid| {
            state.local_cluster_providers = vec![
                LocalClusterProviderStatus {
                    provider: LocalClusterProvider::K3d,
                    available: true,
                    binary_path: Some("/usr/local/bin/k3d".to_owned()),
                    version: Some("v5.7.4".to_owned()),
                    existing_clusters: vec!["dev-local".to_owned()],
                    sleep_statuses: Vec::new(),
                    devpod_workspaces: Vec::new(),
                },
                LocalClusterProviderStatus {
                    provider: LocalClusterProvider::Kind,
                    available: true,
                    binary_path: Some("/usr/local/bin/kind".to_owned()),
                    version: Some("v0.25.0".to_owned()),
                    existing_clusters: Vec::new(),
                    sleep_statuses: Vec::new(),
                    devpod_workspaces: Vec::new(),
                },
                LocalClusterProviderStatus {
                    provider: LocalClusterProvider::Minikube,
                    available: false,
                    binary_path: None,
                    version: None,
                    existing_clusters: Vec::new(),
                    sleep_statuses: Vec::new(),
                    devpod_workspaces: Vec::new(),
                },
                LocalClusterProviderStatus {
                    provider: LocalClusterProvider::VCluster,
                    available: true,
                    binary_path: Some("/usr/local/bin/vcluster".to_owned()),
                    version: Some("v0.21.0".to_owned()),
                    existing_clusters: vec!["pr-123".to_owned()],
                    sleep_statuses: Vec::new(),
                    devpod_workspaces: Vec::new(),
                },
            ];
            state.last_local_cluster_result = Some(LocalClusterActionResult {
                provider: LocalClusterProvider::K3d,
                action: LocalClusterActionKind::Create,
                cluster_name: "dev-local".to_owned(),
                exit_code: 0,
                summary: "Cluster dev-local ready with 1 worker".to_owned(),
                imported_kubeconfig_path: None,
                stdout: String::new(),
                stderr: String::new(),
            });
            let cs = state.clusters.entry(cid.clone()).or_default();
            cs.capi_inventory = Some(CapiInventoryReport {
                cluster_id: cid.clone(),
                detected: true,
                clusters: vec![CapiClusterSummary {
                    key: obj_key(
                        cid.clone(),
                        kind_ref("Cluster"),
                        Some("capi-clusters"),
                        "workload-eu-1",
                    ),
                    phase: "Provisioned".to_owned(),
                    control_plane_ready: true,
                    infrastructure_ready: true,
                    k8s_version: Some("v1.34.0".to_owned()),
                    desired_machines: 3,
                    ready_machines: 3,
                    machine_deployments: vec!["md-workers".to_owned()],
                    machines: vec![CapiMachineRow {
                        key: obj_key(
                            cid,
                            kind_ref("Machine"),
                            Some("capi-clusters"),
                            "workload-eu-1-cp-0",
                        ),
                        cluster_name: "workload-eu-1".to_owned(),
                        phase: "Running".to_owned(),
                        version: Some("v1.34.0".to_owned()),
                        node_name: Some("ip-10-0-1-12".to_owned()),
                        failure_message: None,
                    }],
                    health: HealthLevel::Healthy,
                }],
                scanned_at_epoch_ms: 1_735_000_000_000,
            });
        },
    );
}

#[test]
fn shard_7_sidebar_crds_collapsed_by_default_and_expand_on_toggle_or_search() {
    use clustivo_types::ResourceCategory;

    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads");
        let cid = state.active_cluster.clone().expect("active cluster");
        let cert_crd = ResourceKindRef {
            group: "cert-manager.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Certificate".to_owned(),
            plural: "certificates".to_owned(),
            namespaced: true,
            category: ResourceCategory::Custom,
            short_names: vec!["cert".to_owned()],
        };
        let argo_crd = ResourceKindRef {
            group: "argoproj.io".to_owned(),
            version: "v1alpha1".to_owned(),
            kind: "Application".to_owned(),
            plural: "applications".to_owned(),
            namespaced: true,
            category: ResourceCategory::Custom,
            short_names: vec!["app".to_owned()],
        };
        let cs = state.clusters.entry(cid).or_default();
        cs.discovered_kinds.push(cert_crd);
        cs.discovered_kinds.push(argo_crd);

        // 1. Default state: CRDs section AND all CRD domains are collapsed.
        assert!(!state.crds_section_expanded);
        assert!(state.expanded_crd_domains.is_empty());
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().iter().filter_map(|e| e.key.clone()).collect();
        assert!(keys.iter().any(|k| k == "sidebar-crds-header"));
        assert!(keys.iter().any(|k| k == "sidebar-crd-search"));
        assert!(
            !keys.iter().any(|k| k.starts_with("crd-domain-")),
            "CRD domains must stay collapsed by default"
        );
        assert!(
            !keys.iter().any(|k| k.starts_with("nav-crd-")),
            "individual CRDs must stay collapsed by default"
        );

        // 2. Expanding the CRDs section shows collapsed domain headers only (no CRDs yet).
        rt.update(|s, _tx| {
            s.crds_section_expanded = true;
        });
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().iter().filter_map(|e| e.key.clone()).collect();
        assert!(keys.iter().any(|k| k == "crd-domain-cert-manager.io"));
        assert!(keys.iter().any(|k| k == "crd-domain-argoproj.io"));
        assert!(
            !keys.iter().any(|k| k.starts_with("nav-crd-")),
            "domains must still be collapsed until explicitly expanded"
        );

        // 3. Expanding a single CRD domain reveals ONLY that domain's CRDs.
        rt.update(|s, _tx| {
            s.expanded_crd_domains.insert("cert-manager.io".to_owned());
        });
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().iter().filter_map(|e| e.key.clone()).collect();
        assert!(
            keys.iter()
                .any(|k| k == "nav-crd-cert-manager.io-certificates")
        );
        assert!(
            !keys.iter().any(|k| k == "nav-crd-argoproj.io-applications"),
            "unexpanded sibling CRD domain must remain collapsed"
        );

        // 4. Searching while section & domains are collapsed auto-expands ONLY matching CRDs.
        rt.update(|s, _tx| {
            s.crds_section_expanded = false;
            s.expanded_crd_domains.clear();
            s.crd_search_query = "application".to_owned();
        });
        rt.frame(0.0);
        let keys: Vec<String> = rt.elements().iter().filter_map(|e| e.key.clone()).collect();
        assert!(keys.iter().any(|k| k == "crd-domain-argoproj.io"));
        assert!(keys.iter().any(|k| k == "nav-crd-argoproj.io-applications"));
        assert!(
            !keys.iter().any(|k| k == "crd-domain-cert-manager.io"),
            "non-matching CRD domain must be hidden during search"
        );
        assert!(
            !keys
                .iter()
                .any(|k| k == "nav-crd-cert-manager.io-certificates"),
            "non-matching CRD must be hidden during search"
        );
    });
}

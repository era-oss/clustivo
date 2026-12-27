//! Sharded parallel-safe headless GUI audit covering all five P0 features (`P0-1..P0-5`):
//! - `P0-1`: Active RBAC impersonation purple banner in `SystemContextBannerSlot`, forced
//!   Read-Only even on Dev / Break-Glass, and modal opening + draft validation.
//! - `P0-2`: `InspectorTab::Layers` renders at `960x620` (EN/VI) with zero horizontal overflow;
//!   Air-Gapped mode blocks remote registry pulls while keeping local `.tar` inspection enabled.
//! - `P0-3`: `:compare` view renders KPI strip, Secret key-only notice (no secret values leaked),
//!   and `Only Drifted` toggle at `960x620` (EN/VI).
//! - `P0-4`: `:rca` view renders all 8 playbooks, offline deterministic badge, evidence timeline
//!   (handling `SkippedRbac`), and ranked hypotheses at `960x620` (EN/VI).
//! - `P0-5`: `:kueue` (4 sub-tabs + graceful not-installed state), `SecuritySubTab::PodCerts`,
//!   and `device_resources` DRA `resourceHealth`/taints/MIG render cleanly at `960x620` (EN/VI).

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use clustivo_core::{CoreBackend, MockCoreBackend};
use clustivo_gui::host::dispatch_headless;
use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{
    ActiveView, DeviceResourcesSubTab, GuiAction, GuiState, InspectorTab, KueueSubTab,
    SecuritySubTab,
};
use clustivo_gui::view_gui;
use clustivo_i18n::{MsgKey, tr, tr_key};
use clustivo_types::{
    BreakGlassDuration, BreakGlassUnlockState, ClusterId, CompareEnvironmentTarget,
    CompareResourceCell, CoreCommand, CoreEvent, DeviceResourcesReport, DraDeviceEntry,
    DraDeviceHealth, DraDeviceTaint, DraMigPartitionSummary, DraSliceSummary,
    EnvironmentCompareRow, EnvironmentDriftStatus, HealthLevel, ImageInspectSource,
    ImpersonationSpec, KueueDashboardReport, Language, MultiClusterCompareSpec, ObjectKey,
    RcaEvidenceStep, RcaPlaybookKind, RcaPlaybookRequest, RcaStepStatus, ResourceCategory,
    ResourceKindRef, ResourceUid, SessionImpersonationState,
};
use rune::{Env, Runtime};

const PROD_CID: &str = "prod-us-east-eks";
const STAGING_CID: &str = "staging-eu-west-gke";
const DEV_CID: &str = "local-k3d-dev";

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn P0 audit thread");
    handle.join().expect("P0 audit thread panicked");
}

fn settle_frames(rt: &mut Runtime<GuiState>) {
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
}

fn run_mock_commands(cmds: Vec<CoreCommand>) -> Vec<CoreEvent> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    rt.block_on(async {
        let backend = MockCoreBackend::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let cancel = tokio_util::sync::CancellationToken::new();
        for cid in [PROD_CID, STAGING_CID, DEV_CID] {
            backend
                .execute(
                    CoreCommand::ConnectCluster {
                        cluster_id: ClusterId::from(cid),
                    },
                    tx.clone(),
                    cancel.clone(),
                )
                .await
                .expect("connect mock cluster");
        }
        for cmd in cmds {
            backend
                .execute(cmd, tx.clone(), cancel.clone())
                .await
                .expect("execute mock P0 command");
        }
        drop(tx);
        let mut out = Vec::new();
        while let Some(ev) = rx.recv().await {
            out.push(ev);
        }
        out
    })
}

fn assert_keys_within_width(rt: &Runtime<GuiState>, viewport_w: f32, keys: &[&str], label: &str) {
    let elements = rt.elements();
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
            x >= -tol && (x + w) <= viewport_w + tol,
            "[{label}] key `{key}` overflows viewport width {viewport_w}: rect={:?}",
            el.rect
        );
    }
}

fn assert_no_debug_leaks(rt: &Runtime<GuiState>, label: &str) {
    for el in rt.elements() {
        if let Some(txt) = &el.text {
            assert!(
                !txt.contains("ActiveView::") && !txt.contains("Some("),
                "[{label}] leaked debug text: {txt}"
            );
        }
    }
}

#[test]
fn p0_1_impersonation_banner_forced_read_only_and_modal() {
    run_on_large_stack(|| {
        let dev_cid = ClusterId::from(DEV_CID);
        let prod_cid = ClusterId::from(PROD_CID);

        // Verify exact view/tab enum counts stay aligned with the P0 contract.
        assert_eq!(ActiveView::ALL.len(), 49);
        assert_eq!(InspectorTab::ALL.len(), 10);

        let mut state = build_mock_preview_state("workloads-inspector");
        state.inspector.open = false;
        state.reference_now_ms = Some(1_500_000);
        state.select_cluster_local(dev_cid.clone());
        assert!(
            !state.is_read_only(Some(&dev_cid)),
            "dev cluster should start writable"
        );

        // Activate Break-Glass on both Dev and Prod; forced_read_only impersonation MUST still win.
        state.apply_core_event(CoreEvent::BreakGlassStateUpdated(vec![
            BreakGlassUnlockState {
                cluster_id: dev_cid.clone(),
                cluster_name: DEV_CID.to_owned(),
                unlocked_at_epoch_ms: 1_000_000,
                expires_at_epoch_ms: 1_900_000,
                duration: BreakGlassDuration::Minutes15,
                reason: Some("P0-1 test".to_owned()),
            },
            BreakGlassUnlockState {
                cluster_id: prod_cid.clone(),
                cluster_name: PROD_CID.to_owned(),
                unlocked_at_epoch_ms: 1_000_000,
                expires_at_epoch_ms: 1_900_000,
                duration: BreakGlassDuration::Minutes15,
                reason: Some("P0-1 test".to_owned()),
            },
        ]));
        assert!(
            !state.is_read_only(Some(&prod_cid)),
            "break-glass unlocks prod when not impersonating"
        );

        let spec = ImpersonationSpec::service_account("ci", "deployer");
        for cid in [dev_cid.clone(), prod_cid.clone()] {
            state.apply_core_event(CoreEvent::SessionImpersonationUpdated(
                SessionImpersonationState {
                    cluster_id: cid,
                    spec: Some(spec.clone()),
                    forced_read_only: true,
                    base_identity: Some("admin@clustivo.local".to_owned()),
                    activated_at_epoch_ms: 1_750_000_000_000,
                },
            ));
        }

        assert!(
            state.is_read_only(Some(&dev_cid)),
            "forced_read_only impersonation MUST lock Dev even with Break-Glass"
        );
        assert!(
            state.is_read_only(Some(&prod_cid)),
            "forced_read_only impersonation MUST lock Prod even with Break-Glass"
        );

        // Render active impersonation banner inside SystemContextBannerSlot at 1280x800 & 960x620 (EN/VI).
        let build_impersonated_state = |lang: Language| {
            let mut s = build_mock_preview_state("workloads-inspector");
            s.inspector.open = false;
            s.select_cluster_local(dev_cid.clone());
            s.config.language = lang;
            s.apply_core_event(CoreEvent::SessionImpersonationUpdated(
                SessionImpersonationState {
                    cluster_id: dev_cid.clone(),
                    spec: Some(spec.clone()),
                    forced_read_only: true,
                    base_identity: Some("admin@clustivo.local".to_owned()),
                    activated_at_epoch_ms: 1_750_000_000_000,
                },
            ));
            s
        };
        for lang in [Language::En, Language::Vi] {
            for viewport in [(1280.0_f32, 800.0_f32), (960.0_f32, 620.0_f32)] {
                let mut rt = Runtime::new(
                    build_impersonated_state(lang),
                    view_gui,
                    viewport,
                    Env::new(true, 1.0),
                );
                settle_frames(&mut rt);

                let tag = format!("p0-1-banner-{lang:?}-{}x{}", viewport.0, viewport.1);
                assert_keys_within_width(
                    &rt,
                    viewport.0,
                    &["system-context-banner-slot", "impersonation-active-banner"],
                    &tag,
                );
                assert_no_debug_leaks(&rt, &tag);

                let elements = rt.elements();
                let slot_rect = elements
                    .iter()
                    .find(|e| e.key.as_deref() == Some("system-context-banner-slot"))
                    .expect("system-context-banner-slot")
                    .rect;
                let banner_rect = elements
                    .iter()
                    .find(|e| e.key.as_deref() == Some("impersonation-active-banner"))
                    .expect("impersonation-active-banner")
                    .rect;
                assert!(
                    banner_rect[1] >= slot_rect[1] - 1.0
                        && (banner_rect[1] + banner_rect[3]) <= slot_rect[1] + slot_rect[3] + 2.0,
                    "[{tag}] impersonation banner {banner_rect:?} not nested inside slot {slot_rect:?}"
                );

                let all_text: String = elements
                    .iter()
                    .filter_map(|e| e.text.as_deref())
                    .collect::<Vec<_>>()
                    .join(" ");
                assert!(
                    all_text.contains("system:serviceaccount:ci:deployer"),
                    "[{tag}] missing impersonated identity in banner"
                );
                assert!(
                    all_text.contains(tr(lang, "impersonation.read_only_enforced")),
                    "[{tag}] missing read-only enforcement label in banner"
                );
            }
        }

        // Modal opens, stays within 960x620 viewport, and draft validation behaves strictly.
        let mut rt = Runtime::new(state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        rt.update(|s, tx| {
            dispatch_headless(
                s,
                tx,
                GuiAction::OpenImpersonationModal {
                    prefill_user: Some(String::new()),
                    prefill_groups: None,
                },
            );
        });
        settle_frames(&mut rt);

        assert!(rt.state.impersonation_modal_open);
        assert_keys_within_width(
            &rt,
            960.0,
            &[
                "impersonation-modal",
                "impersonation-user-input",
                "impersonation-groups-input",
                "impersonation-uid-input",
                "impersonation-extra-input",
                "impersonation-allow-mutations-toggle",
            ],
            "p0-1-modal-960x620",
        );
        assert!(
            rt.state.parse_impersonation_draft().is_err(),
            "empty user must fail validation"
        );

        rt.update(|s, _tx| {
            s.impersonation_user_edit = rune::TextEdit::new("alice@corp.com");
            s.impersonation_extra_edit = rune::TextEdit::new("malformed_no_equals");
        });
        assert!(
            rt.state.parse_impersonation_draft().is_err(),
            "malformed extra header must fail validation"
        );

        rt.update(|s, _tx| {
            s.impersonation_groups_edit = rune::TextEdit::new("devs, sre");
            s.impersonation_uid_edit = rune::TextEdit::new("u-123");
            s.impersonation_extra_edit = rune::TextEdit::new("tenant=alpha,beta");
        });
        let parsed = rt
            .state
            .parse_impersonation_draft()
            .expect("valid impersonation draft");
        assert_eq!(parsed.user, "alice@corp.com");
        assert_eq!(parsed.groups, vec!["devs".to_owned(), "sre".to_owned()]);
        assert_eq!(parsed.uid.as_deref(), Some("u-123"));
        assert!(!parsed.allow_mutations, "allow_mutations defaults to false");
        assert_eq!(
            parsed.extra.get("tenant").cloned(),
            Some(vec!["alpha".to_owned(), "beta".to_owned()])
        );

        rt.update(|s, tx| {
            dispatch_headless(s, tx, GuiAction::CloseImpersonationModal);
            dispatch_headless(s, tx, GuiAction::ExitImpersonation);
        });
        assert!(!rt.state.impersonation_modal_open);
    });
}

#[test]
fn p0_2_image_layers_inspector_and_air_gapped_mode() {
    run_on_large_stack(|| {
        let events = run_mock_commands(vec![CoreCommand::InspectImageLayers {
            source: ImageInspectSource::LocalArchive {
                path: "/images/api-server.tar".to_owned(),
            },
        }]);
        let layer_event = events
            .into_iter()
            .find(|e| matches!(e, CoreEvent::ImageLayersInspected(_)))
            .expect("mock ImageLayersInspected event");

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("workloads-inspector");
            state.config.language = lang;
            state.inspector.open = true;
            state.inspector.tab = InspectorTab::Layers;
            state.apply_core_event(layer_event.clone());

            let mut rt = Runtime::new(state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p0-2-layers-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                960.0,
                &[
                    "inspector-layers-content",
                    "layers-no-exec-notice",
                    "layers-pull-btn",
                    "layers-local-path-input",
                    "layers-local-btn",
                    "layers-kpi-strip",
                    "layers-list-card",
                    "layers-tree-card",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            // Toggle Air-Gapped mode: banner + inline notice appear, registry pull is blocked,
            // and local .tar inspection stays enabled.
            rt.update(|s, tx| {
                dispatch_headless(s, tx, GuiAction::ToggleAirGappedMode(true));
            });
            settle_frames(&mut rt);

            assert!(rt.state.config.air_gapped);
            assert_keys_within_width(
                &rt,
                960.0,
                &["air-gapped-active-banner", "layers-airgap-notice"],
                &format!("{tag}-airgap"),
            );

            rt.update(|s, tx| {
                dispatch_headless(
                    s,
                    tx,
                    GuiAction::InspectImageLayers {
                        source: ImageInspectSource::Registry {
                            image_ref: "ghcr.io/clustivo/api:v1.2.3".to_owned(),
                            cluster_id: Some(ClusterId::from(PROD_CID)),
                            preferred_arch: None,
                        },
                    },
                );
            });
            assert!(
                !rt.state.image_layer_loading,
                "[{tag}] registry pull MUST NOT start while Air-Gapped"
            );
            assert!(
                rt.state.image_layer_error.is_some(),
                "[{tag}] registry pull MUST record an air-gapped error"
            );

            rt.update(|s, tx| {
                dispatch_headless(
                    s,
                    tx,
                    GuiAction::InspectImageLayers {
                        source: ImageInspectSource::LocalArchive {
                            path: "/airgap/api-v1.2.3.tar".to_owned(),
                        },
                    },
                );
            });
            assert!(
                rt.state.image_layer_loading,
                "[{tag}] local .tar archive inspection MUST remain enabled while Air-Gapped"
            );
            assert!(
                rt.state.image_layer_error.is_none(),
                "[{tag}] local .tar inspection MUST clear prior air-gapped error"
            );
        }
    });
}

#[test]
fn p0_3_compare_view_secret_key_only_and_only_drifted() {
    run_on_large_stack(|| {
        let sentinel_secret = "SUPER_SECRET_SENTINEL_MUST_NEVER_APPEAR_IN_UI";
        let spec = MultiClusterCompareSpec {
            targets: vec![
                CompareEnvironmentTarget {
                    cluster_id: ClusterId::from(DEV_CID),
                    label: "dev".to_owned(),
                    namespace: None,
                },
                CompareEnvironmentTarget {
                    cluster_id: ClusterId::from(STAGING_CID),
                    label: "staging".to_owned(),
                    namespace: None,
                },
                CompareEnvironmentTarget {
                    cluster_id: ClusterId::from(PROD_CID),
                    label: "prod".to_owned(),
                    namespace: None,
                },
            ],
            kinds: Vec::new(),
            only_drifted: false,
            name_filter: None,
        };

        let events = run_mock_commands(vec![CoreCommand::CompareEnvironments(spec.clone())]);
        let mut matrix = events
            .into_iter()
            .find_map(|e| match e {
                CoreEvent::EnvironmentCompareReady(m) => Some(*m),
                _ => None,
            })
            .expect("mock EnvironmentCompareReady event");

        // Inject an explicit Secret row whose `summary` contains a sentinel value; compare.rs
        // MUST ignore `summary` for Secrets and display ONLY key count/names.
        let secret_kind = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: ResourceCategory::Config,
        };
        let mut missing_keys = BTreeMap::new();
        missing_keys.insert(2, vec!["STRIPE_WEBHOOK_SECRET".to_owned()]);
        matrix.rows.insert(
            0,
            EnvironmentCompareRow {
                kind: "Secret".to_owned(),
                name: "payment-credentials".to_owned(),
                status: EnvironmentDriftStatus::SecretKeySkew,
                drift_tags: vec![EnvironmentDriftStatus::SecretKeySkew],
                cells: vec![
                    CompareResourceCell {
                        present: true,
                        object_key: Some(ObjectKey {
                            cluster_id: ClusterId::from(DEV_CID),
                            kind: secret_kind.clone(),
                            namespace: Some("payments".to_owned()),
                            name: "payment-credentials".to_owned(),
                            uid: ResourceUid::from("sec-dev-1"),
                        }),
                        health: HealthLevel::Healthy,
                        data_keys: vec!["API_KEY".to_owned(), "STRIPE_WEBHOOK_SECRET".to_owned()],
                        summary: sentinel_secret.to_owned(),
                        differs_from_baseline: false,
                        ..CompareResourceCell::default()
                    },
                    CompareResourceCell {
                        present: true,
                        object_key: Some(ObjectKey {
                            cluster_id: ClusterId::from(STAGING_CID),
                            kind: secret_kind.clone(),
                            namespace: Some("payments".to_owned()),
                            name: "payment-credentials".to_owned(),
                            uid: ResourceUid::from("sec-stg-1"),
                        }),
                        health: HealthLevel::Healthy,
                        data_keys: vec!["API_KEY".to_owned(), "STRIPE_WEBHOOK_SECRET".to_owned()],
                        summary: sentinel_secret.to_owned(),
                        differs_from_baseline: false,
                        ..CompareResourceCell::default()
                    },
                    CompareResourceCell {
                        present: true,
                        object_key: Some(ObjectKey {
                            cluster_id: ClusterId::from(PROD_CID),
                            kind: secret_kind,
                            namespace: Some("payments".to_owned()),
                            name: "payment-credentials".to_owned(),
                            uid: ResourceUid::from("sec-prod-1"),
                        }),
                        health: HealthLevel::Warning,
                        data_keys: vec!["API_KEY".to_owned()],
                        summary: sentinel_secret.to_owned(),
                        differs_from_baseline: true,
                        ..CompareResourceCell::default()
                    },
                ],
                missing_keys_by_target: missing_keys,
                drift_summary: "Missing 1 key in prod".to_owned(),
            },
        );
        matrix.secret_key_skew_count = matrix.secret_key_skew_count.max(1);
        matrix.drifted_count = matrix.drifted_count.max(1);
        matrix.total_resources = matrix.rows.len();

        // Ensure at least one Synced row exists so toggling `Only Drifted` visibly changes count.
        matrix.rows.push(EnvironmentCompareRow {
            kind: "Service".to_owned(),
            name: "always-synced-svc".to_owned(),
            status: EnvironmentDriftStatus::Synced,
            drift_tags: Vec::new(),
            cells: vec![
                CompareResourceCell {
                    present: true,
                    health: HealthLevel::Healthy,
                    summary: "ClusterIP:8080".to_owned(),
                    ..CompareResourceCell::default()
                };
                3
            ],
            missing_keys_by_target: BTreeMap::new(),
            drift_summary: String::new(),
        });
        matrix.synced_count = matrix.synced_count.max(1);
        matrix.total_resources = matrix.rows.len();

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("workloads-inspector");
            state.inspector.open = false;
            state.config.language = lang;
            state.active_view = ActiveView::Compare;
            state.compare_spec = spec.clone();
            state.apply_core_event(CoreEvent::EnvironmentCompareReady(Box::new(matrix.clone())));

            let mut rt = Runtime::new(state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p0-3-compare-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                960.0,
                &[
                    "compare-kpi-strip",
                    "compare-secret-key-only-notice",
                    "compare-only-drifted-toggle",
                    "compare-matrix-rows",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text: String = rt
                .elements()
                .iter()
                .filter_map(|e| e.text.as_deref())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                all_text.contains(tr_key(lang, MsgKey::CompareSecretKeysOnlyNotice)),
                "[{tag}] missing Secret key-only notice"
            );
            assert!(
                !all_text.contains(sentinel_secret),
                "[{tag}] Secret value sentinel MUST NEVER appear in compare UI"
            );

            // Toggle `Only Drifted`: hides Synced rows cleanly.
            let rows_before = rt
                .elements()
                .iter()
                .filter(|e| {
                    e.key
                        .as_deref()
                        .is_some_and(|k| k.starts_with("compare-row-"))
                })
                .count();
            rt.update(|s, tx| {
                dispatch_headless(s, tx, GuiAction::ToggleCompareOnlyDrifted);
            });
            settle_frames(&mut rt);
            assert!(rt.state.compare_spec.only_drifted);
            let rows_after = rt
                .elements()
                .iter()
                .filter(|e| {
                    e.key
                        .as_deref()
                        .is_some_and(|k| k.starts_with("compare-row-"))
                })
                .count();
            assert!(
                rows_after < rows_before,
                "[{tag}] expected Only Drifted to reduce visible rows ({rows_before} -> {rows_after})"
            );
        }
    });
}

#[test]
fn p0_4_rca_view_playbooks_offline_badge_and_skipped_rbac() {
    run_on_large_stack(|| {
        let events = run_mock_commands(vec![CoreCommand::RunRcaPlaybook(RcaPlaybookRequest {
            cluster_id: ClusterId::from(PROD_CID),
            playbook: RcaPlaybookKind::CrashLoopAndOom,
            target: None,
            namespace: Some("payments".to_owned()),
            alert_name: Some("HighRestartRate".to_owned()),
            incident_id: Some("inc-p0-4".to_owned()),
            max_log_lines: 50,
        })]);
        let mut dossier = events
            .into_iter()
            .find_map(|e| match e {
                CoreEvent::RcaDossierReady(d) => Some(*d),
                _ => None,
            })
            .expect("mock RcaDossierReady event");

        // Guarantee a SkippedRbac step is exercised in the evidence timeline.
        if !dossier
            .steps
            .iter()
            .any(|s| s.status == RcaStepStatus::SkippedRbac)
        {
            dossier.steps.push(RcaEvidenceStep {
                step_id: "step-rbac-secrets".to_owned(),
                category: "rbac".to_owned(),
                title: "Check referenced Secrets".to_owned(),
                status: RcaStepStatus::SkippedRbac,
                summary: "Skipped due to missing secrets/get permission".to_owned(),
                evidence_lines: Vec::new(),
                related_key: None,
            });
        }
        assert!(dossier.deterministic_offline);
        assert!(!dossier.hypotheses.is_empty());

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("workloads-inspector");
            state.inspector.open = false;
            state.config.language = lang;
            state.active_view = ActiveView::Rca;
            state.apply_core_event(CoreEvent::RcaDossierReady(Box::new(dossier.clone())));

            let mut rt = Runtime::new(state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p0-4-rca-{lang:?}-960x620");
            let mut required_keys: Vec<String> = vec![
                "rca-playbook-selector".to_owned(),
                "rca-dossier-headline-card".to_owned(),
                "rca-hypotheses-section".to_owned(),
                "rca-evidence-steps-section".to_owned(),
            ];
            for kind in RcaPlaybookKind::ALL {
                required_keys.push(format!("rca-playbook-{kind:?}"));
            }
            let key_refs: Vec<&str> = required_keys.iter().map(String::as_str).collect();
            assert_keys_within_width(&rt, 960.0, &key_refs, &tag);
            assert_no_debug_leaks(&rt, &tag);

            let all_text: String = rt
                .elements()
                .iter()
                .filter_map(|e| e.text.as_deref())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                all_text.contains(tr_key(lang, MsgKey::RcaOfflineBadge)),
                "[{tag}] missing offline deterministic badge"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::RcaStepSkippedRbac)),
                "[{tag}] missing SkippedRbac status pill label"
            );
        }
    });
}

#[test]
fn p0_5_kueue_pod_certs_and_dra_p0_views() {
    run_on_large_stack(|| {
        let cid = ClusterId::from(PROD_CID);
        let events = run_mock_commands(vec![
            CoreCommand::InspectKueueAndJobSet {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectPodCertificateRequests {
                cluster_id: cid.clone(),
                namespace: None,
            },
            CoreCommand::InspectDeviceResources {
                cluster_id: cid.clone(),
                namespace: None,
            },
        ]);

        let mut kueue_ev = None;
        let mut pcr_ev = None;
        let mut dra_report = None;
        for ev in events {
            match ev {
                CoreEvent::KueueDashboardReady(_) => kueue_ev = Some(ev),
                CoreEvent::PodCertificateRequestsReady { .. } => pcr_ev = Some(ev),
                CoreEvent::DeviceResourcesReportReady(r) => dra_report = Some(*r),
                _ => {}
            }
        }
        let kueue_ev = kueue_ev.expect("mock KueueDashboardReady");
        let pcr_ev = pcr_ev.expect("mock PodCertificateRequestsReady");
        let mut dra_report: DeviceResourcesReport =
            dra_report.expect("mock DeviceResourcesReportReady");

        // Enrich DRA report with explicit P0-5 resourceHealth, device taints, and MIG partitions.
        let slice_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: "resource.k8s.io".to_owned(),
                version: "v1".to_owned(),
                kind: "ResourceSlice".to_owned(),
                plural: "resourceslices".to_owned(),
                namespaced: false,
                short_names: Vec::new(),
                category: ResourceCategory::Cluster,
            },
            namespace: None,
            name: "gpu-node-01-slice".to_owned(),
            uid: ResourceUid::from("dra-slice-p0-5"),
        };
        dra_report.slices.insert(
            0,
            DraSliceSummary {
                key: slice_key,
                name: "gpu-node-01-slice".to_owned(),
                driver: "gpu.nvidia.com".to_owned(),
                pool_name: "gpu-node-01".to_owned(),
                node_name: Some("gpu-node-01".to_owned()),
                all_nodes: false,
                devices_total: 2,
                devices_allocated: 1,
                devices: vec![
                    DraDeviceEntry {
                        name: "gpu-0".to_owned(),
                        allocated_by_claim: Some("llm-train-claim".to_owned()),
                        allocated_by_namespace: Some("ml".to_owned()),
                        allocated_claim_key: None,
                        health: DraDeviceHealth::Unhealthy,
                        health_message: Some("ECC double-bit error detected".to_owned()),
                        taints: vec![DraDeviceTaint {
                            key: "gpu.nvidia.com/fault".to_owned(),
                            value: Some("xid-79".to_owned()),
                            effect: "NoExecute".to_owned(),
                            time_added: None,
                        }],
                        mig_profile: Some("3g.40gb".to_owned()),
                    },
                    DraDeviceEntry {
                        name: "gpu-1".to_owned(),
                        allocated_by_claim: None,
                        allocated_by_namespace: None,
                        allocated_claim_key: None,
                        health: DraDeviceHealth::Healthy,
                        health_message: None,
                        taints: vec![DraDeviceTaint {
                            key: "maintenance".to_owned(),
                            value: Some("scheduled".to_owned()),
                            effect: "NoSchedule".to_owned(),
                            time_added: None,
                        }],
                        mig_profile: Some("1g.10gb".to_owned()),
                    },
                ],
                unhealthy_devices_count: 1,
                tainted_devices_count: 2,
                shared_counter_sets: 1,
                mig_partitions: vec![DraMigPartitionSummary {
                    profile: "3g.40gb".to_owned(),
                    counter_set_name: "mig-pool-0".to_owned(),
                    node_name: Some("gpu-node-01".to_owned()),
                    allocated_count: 1,
                    total_count: 2,
                }],
            },
        );
        dra_report.unhealthy_devices_count = dra_report.unhealthy_devices_count.max(1);
        dra_report.tainted_devices_count = dra_report.tainted_devices_count.max(2);
        dra_report.mig_partition_count = dra_report.mig_partition_count.max(1);

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("workloads-inspector");
            state.inspector.open = false;
            state.active_cluster = Some(cid.clone());
            state.config.language = lang;
            state.apply_core_event(kueue_ev.clone());
            state.apply_core_event(pcr_ev.clone());
            state.apply_core_event(CoreEvent::DeviceResourcesReportReady(Box::new(
                dra_report.clone(),
            )));

            // 1. :kueue across all 4 sub-tabs at 960x620.
            state.active_view = ActiveView::Kueue;
            let mut rt = Runtime::new(state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
            for tab in [
                KueueSubTab::ClusterQueues,
                KueueSubTab::LocalQueues,
                KueueSubTab::Workloads,
                KueueSubTab::JobSets,
            ] {
                rt.update(move |s, _tx| {
                    s.kueue_sub_tab = tab;
                });
                settle_frames(&mut rt);
                let tag = format!("p0-5-kueue-{tab:?}-{lang:?}-960x620");
                assert_keys_within_width(
                    &rt,
                    960.0,
                    &[
                        "kueue-kpi-strip",
                        "kueue-subtab-bar",
                        "kueue-tab-cluster-queues",
                        "kueue-tab-local-queues",
                        "kueue-tab-workloads",
                        "kueue-tab-jobsets",
                    ],
                    &tag,
                );
                assert_no_debug_leaks(&rt, &tag);
            }

            // Graceful Not Installed state when neither Kueue nor JobSet CRDs are detected.
            let empty_kueue = KueueDashboardReport {
                cluster_id: cid.clone(),
                kueue_detected: false,
                jobset_detected: false,
                ..KueueDashboardReport::default()
            };
            rt.update(move |s, _tx| {
                s.apply_core_event(CoreEvent::KueueDashboardReady(Box::new(empty_kueue)));
            });
            settle_frames(&mut rt);
            let kueue_empty_text: String = rt
                .elements()
                .iter()
                .filter_map(|e| e.text.as_deref())
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                kueue_empty_text.contains(tr_key(lang, MsgKey::KueueNotInstalledTitle)),
                "[p0-5-kueue-empty-{lang:?}] missing graceful Not Installed title"
            );

            // 2. SecuritySubTab::PodCerts at 960x620.
            rt.update(|s, _tx| {
                s.active_view = ActiveView::Security;
                s.security_sub_tab = SecuritySubTab::PodCerts;
            });
            settle_frames(&mut rt);
            let pcr_tag = format!("p0-5-pcr-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                960.0,
                &["security-pcr-section", "pcr-kpi-strip", "pcr-card-0"],
                &pcr_tag,
            );
            assert_no_debug_leaks(&rt, &pcr_tag);

            // 3. device_resources DRA health / taints / MIG across Overview & Slices at 960x620.
            rt.update(|s, _tx| {
                s.active_view = ActiveView::DeviceResources;
                s.device_resources_sub_tab = DeviceResourcesSubTab::Overview;
            });
            settle_frames(&mut rt);
            let dra_ov_tag = format!("p0-5-dra-overview-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                960.0,
                &[
                    "dra-kpi-strip",
                    "dra-kpi-unhealthy",
                    "dra-kpi-tainted",
                    "dra-kpi-mig",
                ],
                &dra_ov_tag,
            );
            assert_no_debug_leaks(&rt, &dra_ov_tag);

            rt.update(|s, _tx| {
                s.device_resources_sub_tab = DeviceResourcesSubTab::Slices;
            });
            settle_frames(&mut rt);
            let dra_sl_tag = format!("p0-5-dra-slices-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                960.0,
                &[
                    "dra-slice-p0-strip-0",
                    "dra-slice-mig-0",
                    "dra-slice-0-dev-detail-0",
                ],
                &dra_sl_tag,
            );
            assert_no_debug_leaks(&rt, &dra_sl_tag);
        }
    });
}

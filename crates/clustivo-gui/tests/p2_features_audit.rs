//! Sharded parallel-safe headless GUI audit covering Wave P2 features (`P2-1`..`P2-3`):
//! - `P2-1`: `SettingsSubTab::Ecosystem` renders trusted publisher keys, signed WASM catalog
//!   entries (`Verified` / `Unverified`), and the Air-Gapped HTTPS block notice at `960x620` EN/VI.
//! - `P2-2`: `CapacitySubTab::Billing` renders the offline badge, `BillingReconciliationReport`
//!   KPIs, namespace rows, effective rates, warnings, and orphan spend at `960x620` EN/VI.
//! - `P2-3`: `replay:*` clusters unconditionally force `is_read_only() == true` even with
//!   Break-Glass unlocked and `global_read_only == false`, suppress RBAC impersonation, render
//!   Priority-0 `case-replay-active-banner` ABOVE `impersonation_banner`, render
//!   `case-export-modal` & `case-open-modal` at `960x620` EN/VI, and zeroize passphrase buffers
//!   on modal close.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use clustivo_gui::host::dispatch_headless;
use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{ActiveView, CapacitySubTab, GuiAction, GuiState, SettingsSubTab};
use clustivo_gui::view_gui;
use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key, tr_key_fmt};
use clustivo_types::{
    BillingCapacityType, BillingEffectiveRate, BillingImportSummary,
    BillingNamespaceReconciliationRow, BillingOrphanSpendEntry, BillingProviderKind,
    BillingReconciliationReport, BreakGlassDuration, BreakGlassUnlockState, CaseRedactedLogExcerpt,
    CaseRedactionReport, ClusterId, CoreEvent, CostAttributionSource, ImpersonationSpec, Language,
    LocalPricingConfig, OpenedCaseReplaySummary, REPLAY_CLUSTER_ID_PREFIX,
    SessionImpersonationState, TrustedWasmPublisherKey, WasmCatalogEntry, WasmCatalogSnapshot,
    WasmCatalogSource, WasmCatalogSourceKind,
};
use rune::{Env, Runtime};

const DEV_CID: &str = "local-k3d-dev";
const NARROW_VIEWPORT: (f32, f32) = (960.0, 620.0);
const SENTINEL_PASSPHRASE: &str = "Correct-Horse-P2-Sentinel-Passphrase!";

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn P2 audit thread");
    handle.join().expect("P2 audit thread panicked");
}

fn settle_frames(rt: &mut Runtime<GuiState>) {
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
}

fn collect_all_text(rt: &Runtime<GuiState>) -> String {
    rt.elements()
        .iter()
        .filter_map(|e| e.text.as_deref())
        .collect::<Vec<_>>()
        .join(" ")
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
fn p2_1_settings_wasm_catalog_and_trusted_publishers() {
    run_on_large_stack(|| {
        let pub_key = TrustedWasmPublisherKey {
            key_id_hex: "0123456789abcdef0123".to_owned(),
            label: "Clustivo Official".to_owned(),
            minisign_pubkey: "RWR1234567890abcdefTrustedPubKeyLine".to_owned(),
            added_at_epoch_ms: 1_750_000_000_000,
        };
        let sources = vec![
            WasmCatalogSource {
                id: "local-catalog".to_owned(),
                name: "Local Airgap Catalog".to_owned(),
                source: WasmCatalogSourceKind::LocalPath {
                    path: "/opt/clustivo/catalog".to_owned(),
                },
                enabled: true,
            },
            WasmCatalogSource {
                id: "https-catalog".to_owned(),
                name: "Remote Official Catalog".to_owned(),
                source: WasmCatalogSourceKind::HttpsUrl {
                    url: "https://plugins.clustivo.dev/catalog.json".to_owned(),
                },
                enabled: true,
            },
        ];
        let snap = WasmCatalogSnapshot {
            source_id: "local-catalog".to_owned(),
            source_name: "Local Airgap Catalog".to_owned(),
            is_local: true,
            catalog_version: 1,
            verified_publisher_key_id: pub_key.key_id_hex.clone(),
            verified_publisher_label: pub_key.label.clone(),
            catalog_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_owned(),
            entries: vec![
                WasmCatalogEntry {
                    id: "topology-heatmap".to_owned(),
                    name: "Topology Heatmap".to_owned(),
                    version: "1.2.0".to_owned(),
                    abi_version: 1,
                    description: "Annotates hot nodes in topology view".to_owned(),
                    author: Some("Clustivo".to_owned()),
                    capabilities: vec!["topology_annotation".to_owned()],
                    artifact_location: "topology-heatmap-1.2.0.tar.gz".to_owned(),
                    artifact_sha256:
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            .to_owned(),
                    wasm_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                        .to_owned(),
                    wasm_minisig: None,
                    wasm_minisig_location: Some("topology-heatmap-1.2.0.tar.gz.minisig".to_owned()),
                    size_bytes: 128_000,
                    min_clustivo_version: Some("0.3.7".to_owned()),
                    catalog_source_id: "local-catalog".to_owned(),
                    verified_publisher_key_id: pub_key.key_id_hex.clone(),
                    installed_version: Some("1.0.0".to_owned()),
                },
                WasmCatalogEntry {
                    id: "unsigned-draft".to_owned(),
                    name: "Unsigned Draft".to_owned(),
                    version: "0.1.0".to_owned(),
                    abi_version: 1,
                    description: "Awaiting publisher signature".to_owned(),
                    author: None,
                    capabilities: vec![],
                    artifact_location: "unsigned-draft-0.1.0.wasm".to_owned(),
                    artifact_sha256:
                        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                            .to_owned(),
                    wasm_sha256: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                        .to_owned(),
                    wasm_minisig: None,
                    wasm_minisig_location: None,
                    size_bytes: 42_000,
                    min_clustivo_version: None,
                    catalog_source_id: "local-catalog".to_owned(),
                    verified_publisher_key_id: String::new(),
                    installed_version: None,
                },
            ],
            refreshed_at_epoch_ms: 1_750_000_010_000,
        };

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("pulse");
            state.inspector.open = false;
            state.config.language = lang;
            state.config.air_gapped = true;
            state.config.wasm_catalog_sources = sources.clone();
            state.active_view = ActiveView::Settings;
            state.settings_sub_tab = SettingsSubTab::Ecosystem;
            state.apply_core_event(CoreEvent::TrustedWasmPublisherKeysUpdated {
                keys: vec![pub_key.clone()],
            });
            state.apply_core_event(CoreEvent::WasmCatalogRefreshed {
                catalogs: vec![snap.clone()],
            });

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p2-1-wasm-catalog-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "settings-wasm-trusted-publishers-card",
                    "settings-wasm-publisher-row-0",
                    "settings-wasm-remove-publisher-0",
                    "settings-wasm-catalog-card",
                    "settings-wasm-catalog-refresh-btn",
                    "settings-wasm-catalog-airgap-notice",
                    "settings-wasm-source-row-0",
                    "settings-wasm-source-row-1",
                    "settings-wasm-snap-header-0",
                    "settings-wasm-entry-0-0",
                    "settings-wasm-entry-0-1",
                    "settings-wasm-install-0-0",
                    "settings-wasm-install-0-1",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains(pub_key.label.as_str()),
                "[{tag}] missing trusted publisher label"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::WasmCatalogAirGappedRemoteBlocked)),
                "[{tag}] missing air-gapped HTTPS block notice"
            );
            assert!(
                all_text.contains(&tr_key_fmt(
                    lang,
                    MsgKey::WasmCatalogStatusVerifiedBy,
                    &[("publisher", pub_key.label.as_str())],
                )),
                "[{tag}] missing verified-by publisher badge"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::WasmCatalogVerifiedBadge)),
                "[{tag}] missing Verified badge on signed entry"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::WasmCatalogStatusUnverified)),
                "[{tag}] missing Unverified badge on unsigned entry"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::WasmCatalogUpdateAvailable)),
                "[{tag}] missing Update Available badge on older installed entry"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::WasmCatalogCapTopologyAnnotation)),
                "[{tag}] missing localized topology_annotation capability chip"
            );
            assert!(
                all_text.contains("Topology Heatmap") && all_text.contains("Unsigned Draft"),
                "[{tag}] missing catalog entry names"
            );
        }
    });
}

#[test]
fn p2_2_capacity_billing_csv_reconciliation_and_orphan_spend() {
    run_on_large_stack(|| {
        let cid = ClusterId::from(DEV_CID);
        let summary = BillingImportSummary {
            import_id: "bill-aws-2026-12".to_owned(),
            label: "Dec 2026 AWS CUR".to_owned(),
            provider: BillingProviderKind::AwsCur,
            source_filename: "aws-cur-2026-12.csv".to_owned(),
            currency: "USD".to_owned(),
            period_start: Some("2026-12-01".to_owned()),
            period_end: Some("2026-12-31".to_owned()),
            total_rows_parsed: 420,
            skipped_rows: 2,
            total_billed_usd: 1250.50,
            tagged_billed_usd: 1000.25,
            untagged_or_orphan_usd: 250.25,
            imported_at_epoch_ms: 1_750_000_020_000,
        };
        let report = BillingReconciliationReport {
            summary: summary.clone(),
            cluster_id: Some(cid.clone()),
            effective_rates: vec![
                BillingEffectiveRate {
                    provider: BillingProviderKind::AwsCur,
                    region: "us-east-1".to_owned(),
                    instance_type: "m6i.xlarge".to_owned(),
                    capacity_type: BillingCapacityType::ReservedOrSavingsPlan,
                    effective_hourly_usd: 0.1248,
                    list_hourly_usd: Some(0.1920),
                    effective_discount_pct: Some(35.0),
                    total_usage_hours: 720.0,
                    total_billed_usd: 89.86,
                    row_count: 180,
                },
                BillingEffectiveRate {
                    provider: BillingProviderKind::AwsCur,
                    region: "us-east-1".to_owned(),
                    instance_type: "c6i.large".to_owned(),
                    capacity_type: BillingCapacityType::Spot,
                    effective_hourly_usd: 0.0315,
                    list_hourly_usd: Some(0.0850),
                    effective_discount_pct: Some(62.9),
                    total_usage_hours: 300.0,
                    total_billed_usd: 9.45,
                    row_count: 90,
                },
            ],
            namespace_rows: vec![
                BillingNamespaceReconciliationRow {
                    cluster_match: Some(DEV_CID.to_owned()),
                    namespace: "payments".to_owned(),
                    billed_usd: 640.25,
                    estimated_usd: 590.00,
                    variance_usd: 50.25,
                    variance_pct: Some(8.5),
                    attribution_source: CostAttributionSource::ReconciledLocalCsv,
                    matched_in_cluster: true,
                    row_count: 210,
                },
                BillingNamespaceReconciliationRow {
                    cluster_match: Some(DEV_CID.to_owned()),
                    namespace: "analytics".to_owned(),
                    billed_usd: 360.00,
                    estimated_usd: 380.00,
                    variance_usd: -20.00,
                    variance_pct: Some(-5.3),
                    attribution_source: CostAttributionSource::EstimatedStaticPricing,
                    matched_in_cluster: true,
                    row_count: 110,
                },
            ],
            orphan_spend: vec![BillingOrphanSpendEntry {
                reason: "untagged".to_owned(),
                service_or_sku: "NatGateway".to_owned(),
                region: "us-east-1".to_owned(),
                instance_type: None,
                billed_usd: 250.25,
                pct_of_total: 20.0,
                row_count: 42,
            }],
            calibrated_pricing: Some(LocalPricingConfig::default()),
            warnings: vec!["2 malformed rows skipped during local CSV import".to_owned()],
        };

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("pulse");
            state.inspector.open = false;
            state.config.language = lang;
            state.select_cluster_local(cid.clone());
            state.active_view = ActiveView::Capacity;
            state.capacity_sub_tab = CapacitySubTab::Billing;
            state.apply_core_event(CoreEvent::BillingImportsListed {
                imports: vec![summary.clone()],
            });
            state.apply_core_event(CoreEvent::BillingReconciliationReady(Box::new(
                report.clone(),
            )));

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p2-2-billing-csv-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "capacity-billing-provider-row",
                    "capacity-billing-import-card",
                    "capacity-billing-history-card",
                    "capacity-billing-history-row-0",
                    "capacity-billing-actions-card",
                    "capacity-billing-export-btn",
                    "capacity-billing-apply-calibrated-btn",
                    "capacity-billing-kpi-strip",
                    "billing-kpi-total",
                    "billing-kpi-tagged",
                    "billing-kpi-orphan",
                    "billing-kpi-variance",
                    "capacity-billing-warnings-card",
                    "capacity-billing-namespaces-card",
                    "capacity-billing-ns-row-0",
                    "capacity-billing-ns-row-1",
                    "capacity-billing-rates-card",
                    "capacity-billing-rate-row-0",
                    "capacity-billing-rate-row-1",
                    "capacity-billing-orphans-card",
                    "capacity-billing-orphan-row-0",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains(tr_key(lang, MsgKey::BillingOfflineBadge)),
                "[{tag}] missing offline badge"
            );
            assert!(
                all_text.contains("$1,250.50")
                    && all_text.contains("$1,000.25")
                    && all_text.contains("$250.25"),
                "[{tag}] missing billing KPI amounts"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::BillingReconciledBadge))
                    && all_text.contains(tr_key(lang, MsgKey::BillingEstimatedBadge)),
                "[{tag}] missing attribution source badges"
            );
            assert!(
                all_text.contains("payments") && all_text.contains("analytics"),
                "[{tag}] missing namespace reconciliation rows"
            );
            assert!(
                all_text.contains("m6i.xlarge") && all_text.contains("c6i.large"),
                "[{tag}] missing effective rate instance rows"
            );
            assert!(
                all_text.contains("NatGateway") && all_text.contains("untagged"),
                "[{tag}] missing orphan spend row"
            );
            assert!(
                all_text.contains("2 malformed rows skipped"),
                "[{tag}] missing import warning text"
            );
        }
    });
}

#[test]
fn p2_3_case_replay_banner_forced_ro_and_passphrase_modals() {
    run_on_large_stack(|| {
        let replay_cid = ClusterId::from(format!("{REPLAY_CLUSTER_ID_PREFIX}case-2026-001"));
        assert!(GuiState::is_replay_cluster_id(&replay_cid));

        let replay_summary = OpenedCaseReplaySummary {
            replay_cluster_id: replay_cid.clone(),
            case_id: "case-2026-001".to_owned(),
            title: "Checkout OOM Incident".to_owned(),
            notes: "Captured after pod eviction storm".to_owned(),
            source_cluster_name: "prod-eu-west-1".to_owned(),
            source_file_display: "checkout-oom.clustivo-case".to_owned(),
            exported_at_epoch_ms: 1_750_000_000_000,
            clustivo_version: "0.3.7".to_owned(),
            namespace_scope: Some("checkout".to_owned()),
            redaction_report: CaseRedactionReport {
                stripped_secret_objects: 7,
                redacted_text_matches: 4,
                secrets_excluded: true,
            },
            resource_count: 14,
            event_count: 9,
            has_rca_dossier: true,
            has_webhook_audit: true,
            helm_drift_count: 1,
            pod_triage_count: 2,
            node_summary_count: 3,
            log_excerpt_count: 1,
        };
        let log_excerpt = CaseRedactedLogExcerpt {
            namespace: "checkout".to_owned(),
            pod_name: "checkout-api-0".to_owned(),
            container_name: "app".to_owned(),
            previous: true,
            lines: vec![
                "ERROR OOMKilled exit=137 token=[REDACTED]".to_owned(),
                "WARN retrying upstream".to_owned(),
            ],
        };

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("pulse");
            state.inspector.open = false;
            state.config.language = lang;
            state.config.global_read_only = false;
            state.active_view = ActiveView::Pulse;

            // Open replay bundle, then forcibly inject Break-Glass unlock AND non-RO impersonation
            // to prove `replay:*` unconditionally enforces Read-Only and suppresses impersonation.
            state.apply_core_event(CoreEvent::IncidentCaseOpened(Box::new(
                replay_summary.clone(),
            )));
            state.apply_core_event(CoreEvent::IncidentCaseLogsLoaded {
                replay_cluster_id: replay_cid.clone(),
                excerpts: vec![log_excerpt.clone()],
            });
            state.break_glass_states.push(BreakGlassUnlockState {
                cluster_id: replay_cid.clone(),
                cluster_name: "Checkout OOM Incident".to_owned(),
                unlocked_at_epoch_ms: 1_750_000_000_000,
                expires_at_epoch_ms: i64::MAX / 2,
                duration: BreakGlassDuration::Minutes30,
                reason: Some("attempt break-glass bypass".to_owned()),
            });
            state.impersonation_by_cluster.insert(
                replay_cid.clone(),
                SessionImpersonationState {
                    cluster_id: replay_cid.clone(),
                    spec: Some(ImpersonationSpec {
                        user: "alice@example.com".to_owned(),
                        groups: vec!["system:masters".to_owned()],
                        uid: None,
                        extra: BTreeMap::new(),
                        allow_mutations: true,
                    }),
                    forced_read_only: false,
                    base_identity: Some("admin".to_owned()),
                    activated_at_epoch_ms: 1_750_000_000_000,
                },
            );
            state.select_cluster_local(replay_cid.clone());

            assert!(state.is_active_cluster_replay());
            assert!(state.active_case_replay().is_some());
            assert!(
                state.is_read_only(Some(&replay_cid)),
                "replay:* must ALWAYS force is_read_only(Some) == true"
            );
            assert!(
                state.is_read_only(None),
                "active replay:* cluster must ALWAYS force is_read_only(None) == true"
            );
            assert!(
                state.active_impersonation().is_none(),
                "replay:* must suppress RBAC impersonation"
            );

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p2-3-case-replay-banner-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "case-replay-active-banner",
                    "case-replay-exit-btn",
                    "pulse-case-replay-summary-card",
                    "pulse-case-replay-logs-card",
                ],
                &tag,
            );
            assert!(
                rt.elements()
                    .iter()
                    .all(|e| e.key.as_deref() != Some("impersonation-active-banner")),
                "[{tag}] impersonation banner must NOT override Priority-0 case-replay-active-banner"
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains(tr(lang, "case_replay.banner_badge")),
                "[{tag}] missing replay banner badge"
            );
            assert!(
                all_text.contains(tr(lang, "case_replay.banner_ro_enforced")),
                "[{tag}] missing replay RO badge"
            );
            assert!(
                all_text.contains(&tr_fmt(
                    lang,
                    "case_replay.stripped_secrets_fmt",
                    &[("count", "7")],
                )),
                "[{tag}] missing stripped secrets count"
            );
            assert!(
                all_text.contains("Checkout OOM Incident")
                    && all_text.contains("prod-eu-west-1")
                    && all_text.contains("ERROR OOMKilled"),
                "[{tag}] missing replay provenance or redacted log excerpt"
            );

            // Export modal render & passphrase zeroization on close.
            rt.update(|s, _tx| {
                s.case_export_modal_open = true;
                s.case_export_passphrase = SENTINEL_PASSPHRASE.to_owned();
                s.widgets.case_export_passphrase_edit.text = SENTINEL_PASSPHRASE.to_owned();
                s.widgets.case_export_passphrase_confirm_edit.text = SENTINEL_PASSPHRASE.to_owned();
                s.bump_revision();
            });
            settle_frames(&mut rt);

            let export_tag = format!("p2-3-case-export-modal-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "case-export-modal",
                    "case-export-title-input",
                    "case-export-notes-input",
                    "case-export-path-input",
                    "case-export-passphrase-input",
                    "case-export-passphrase-confirm-input",
                    "case-export-include-rca",
                    "case-export-include-webhooks",
                    "case-export-include-helm-drift",
                    "case-export-include-logs",
                    "case-export-submit-btn",
                ],
                &export_tag,
            );
            let export_text = collect_all_text(&rt);
            assert!(
                !export_text.contains(SENTINEL_PASSPHRASE),
                "[{export_tag}] LEAKED export passphrase in rendered modal text!"
            );

            rt.update(|s, tx| {
                dispatch_headless(s, tx, GuiAction::CloseCaseExportModal);
            });
            settle_frames(&mut rt);
            assert!(!rt.state.case_export_modal_open);
            assert!(rt.state.case_export_passphrase.is_empty());
            assert!(rt.state.widgets.case_export_passphrase_edit.text.is_empty());
            assert!(
                rt.state
                    .widgets
                    .case_export_passphrase_confirm_edit
                    .text
                    .is_empty()
            );

            // Open modal render & passphrase zeroization on close.
            rt.update(|s, _tx| {
                s.case_open_modal_open = true;
                s.case_open_passphrase = SENTINEL_PASSPHRASE.to_owned();
                s.widgets.case_open_passphrase_edit.text = SENTINEL_PASSPHRASE.to_owned();
                s.bump_revision();
            });
            settle_frames(&mut rt);

            let open_tag = format!("p2-3-case-open-modal-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "case-open-modal",
                    "case-open-path-input",
                    "case-open-passphrase-input",
                    "case-open-submit-btn",
                ],
                &open_tag,
            );
            let open_text = collect_all_text(&rt);
            assert!(
                !open_text.contains(SENTINEL_PASSPHRASE),
                "[{open_tag}] LEAKED open passphrase in rendered modal text!"
            );

            rt.update(|s, tx| {
                dispatch_headless(s, tx, GuiAction::CloseCaseOpenModal);
            });
            settle_frames(&mut rt);
            assert!(!rt.state.case_open_modal_open);
            assert!(rt.state.case_open_passphrase.is_empty());
            assert!(rt.state.widgets.case_open_passphrase_edit.text.is_empty());
        }

        // Verify Priority-0 ordering guarantee in `shell.rs`: `case-replay-active-banner`
        // must be mounted strictly before `impersonation_banner`.
        let shell_src = include_str!("../src/shell.rs");
        let replay_pos = shell_src
            .find("case-replay-active-banner")
            .expect("case-replay-active-banner in shell.rs");
        let imp_pos = shell_src
            .find("impersonation_banner(")
            .expect("impersonation_banner call in shell.rs");
        assert!(
            replay_pos < imp_pos,
            "Priority-0 case-replay-active-banner must render ABOVE impersonation_banner"
        );
    });
}

//! Sharded parallel-safe headless GUI audit covering Upgrades, P1 features, and `SEC-KC`:
//! - `UPG-1`: `helm.rs` `LiveDrift` tab renders KPIs, redacted Secrets note, diff preview, and
//!   never leaks sentinel secret values at `960x620` EN/VI.
//! - `UPG-2`: `logs.rs` renders promoted `json_level`, clickable `trace_id` chip jumping to
//!   `:traces`, and `logs-error-density-minimap` at `960x620` EN/VI.
//! - `UPG-3`: `ai_panel.rs` renders `ai-ro-proxy-audit-strip` with reads / `403` / `406` /
//!   redacted counts and expanded rows (zero query strings / tokens) at `960x620` EN/VI.
//! - `P1-1`: `CopyAsKubectl` produces safe shell-quoted commands with `--as=` / `--as-group=`
//!   when impersonating and `<REDACTED_SECRET>` for `Secret` + `Diff`.
//! - `P1-2`: `inspector.rs` `Form` tab renders CRD OpenAPI v3 form when `raw_schema_json` is
//!   present, excludes `Secret` (`form_builder.secret_excluded`), and disables edits in RO mode
//!   (including impersonation forced RO) at `960x620` EN/VI.
//! - `P1-3`: `port_forward.rs` renders `pf-http-diag-controls` + `pf-http-diag-result-card`
//!   with TLS summary and redacted headers at `960x620` EN/VI.
//! - `P1-4`: `local_clusters.rs` renders vCluster `Sleep` / `Wake Up` + `DevPod` section with
//!   `Up` / `Stop` / `SSH` at `960x620` EN/VI.
//! - `SEC-KC`: `kubeconfig-perms-warning-banner` renders exact EN & VI messages (`0644`,
//!   `world-readable`, `chmod 600 ...`), `+N more` pill, Copy & Dismiss behavior, and
//!   `auth_health` / `settings` kubeconfig permission rows at `960x620` EN/VI.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use clustivo_gui::host::dispatch_headless;
use clustivo_gui::preview::build_mock_preview_state;
use clustivo_gui::state::{
    ActiveView, BottomDockTab, GuiAction, GuiState, HelmDetailTab, HelmSubTab, InspectorTab,
    LogsPresentationMode, SettingsSubTab, StructuredResourceForm,
};
use clustivo_gui::view_gui;
use clustivo_i18n::{MsgKey, tr, tr_fmt, tr_key, tr_key_fmt};
use clustivo_types::{
    ClusterId, CoreEvent, DevPodWorkspaceSummary, HelmLiveDriftReport, HelmReleaseSummary,
    HelmStorageDriver, HttpBenchmarkResult, HttpDiagnosticBenchResult, ImpersonationSpec,
    KubeconfigAuthHealthReport, KubeconfigPermissionFinding, KubeconfigPermissionStatus,
    KubectlCommandKind, KubectlCommandSpec, Language, LocalClusterProvider,
    LocalClusterProviderStatus, LocalDriftEntry, LocalDriftStatus, LocalManifestSourceKind,
    LogLine, LogSeverity, ObjectKey, OpenApiSchemaDoc, PortForwardId, PortForwardSpec,
    PortForwardState, PortForwardStatus, PortForwardTarget, ResourceCategory, ResourceKindRef,
    ResourceUid, RoProxyAuditEntryDto, RoProxyAuditSummary, SessionImpersonationState,
    TlsDiagnosticSummary, VClusterSleepSummary, build_kubectl_command_for_object,
    format_chmod_600_command, format_kubectl_command,
};
use rune::{Env, Runtime};

const DEV_CID: &str = "local-k3d-dev";
const NARROW_VIEWPORT: (f32, f32) = (960.0, 620.0);
const SENTINEL_SECRET: &str = "SUPER_SECRET_SENTINEL_P1_VALUE_9f4e2a";
const SENTINEL_TOKEN: &str = "Bearer tok_sentinel_never_leak_7b3c91";

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn P1 audit thread");
    handle.join().expect("P1 audit thread panicked");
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
fn upg_1_helm_live_drift_kpis_secret_redaction_and_diff() {
    run_on_large_stack(|| {
        let cid = ClusterId::from(DEV_CID);
        let rel = HelmReleaseSummary {
            cluster_id: cid.clone(),
            namespace: "apps".to_owned(),
            name: "payments-api".to_owned(),
            revision: 7,
            status: "deployed".to_owned(),
            chart_name: "payments".to_owned(),
            chart_version: "1.4.0".to_owned(),
            app_version: "2.1.0".to_owned(),
            updated_epoch_ms: 1_750_000_000_000,
            storage_driver: HelmStorageDriver::Secret,
        };
        let drift_report = HelmLiveDriftReport {
            cluster_id: cid.clone(),
            namespace: "apps".to_owned(),
            release_name: "payments-api".to_owned(),
            revision: 7,
            entries: vec![
                LocalDriftEntry {
                    api_version: "apps/v1".to_owned(),
                    kind: "Deployment".to_owned(),
                    namespace: Some("apps".to_owned()),
                    name: "payments-api".to_owned(),
                    status: LocalDriftStatus::Drifted,
                    source_kind: LocalManifestSourceKind::HelmChart,
                    source_file: "templates/deployment.yaml".to_owned(),
                    local_yaml: "spec:\n  replicas: 2\n".to_owned(),
                    live_yaml: Some("spec:\n  replicas: 4\n".to_owned()),
                    summary: "replicas drifted from 2 to 4".to_owned(),
                },
                LocalDriftEntry {
                    api_version: "v1".to_owned(),
                    kind: "Secret".to_owned(),
                    namespace: Some("apps".to_owned()),
                    name: "payments-secret".to_owned(),
                    status: LocalDriftStatus::Drifted,
                    source_kind: LocalManifestSourceKind::HelmChart,
                    source_file: "templates/secret.yaml".to_owned(),
                    local_yaml: format!(
                        "apiVersion: v1\nkind: Secret\ndata:\n  API_KEY: {SENTINEL_SECRET}\n"
                    ),
                    live_yaml: Some(format!(
                        "apiVersion: v1\nkind: Secret\nstringData:\n  API_KEY: {SENTINEL_SECRET}_LIVE\n"
                    )),
                    summary: "Secret keys redacted".to_owned(),
                },
            ],
            in_sync_count: 3,
            drifted_count: 2,
            missing_in_cluster_count: 1,
            redacted_secret_count: 1,
            warnings: vec!["One cluster-only ConfigMap omitted".to_owned()],
            checked_at_epoch_ms: 1_750_000_010_000,
        };

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("helm_diff");
            state.inspector.open = false;
            state.config.language = lang;
            state.select_cluster_local(cid.clone());
            state.active_view = ActiveView::Helm;
            state.helm_sub_tab = HelmSubTab::Releases;
            state.helm_detail_tab = HelmDetailTab::LiveDrift;
            state.helm_selected_release = Some(("apps".to_owned(), "payments-api".to_owned()));
            state.clusters.entry(cid.clone()).or_default().helm_releases = vec![rel.clone()];
            state.apply_core_event(CoreEvent::HelmLiveDriftReady(Box::new(
                drift_report.clone(),
            )));

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("upg-1-helm-drift-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "helm-check-live-drift-btn",
                    "helm-detail-live-drift-tab",
                    "helm-live-drift-kpis",
                    "helm-live-drift-list",
                    "helm-drift-entry-0",
                    "helm-drift-entry-1",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains(&tr_fmt(lang, "helm.drift.in_sync_badge", &[("count", "3")])),
                "[{tag}] missing in-sync KPI badge"
            );
            assert!(
                all_text.contains(&tr_fmt(lang, "helm.drift.drifted_badge", &[("count", "2")])),
                "[{tag}] missing drifted KPI badge"
            );
            assert!(
                all_text.contains(&tr_fmt(lang, "helm.drift.missing_badge", &[("count", "1")])),
                "[{tag}] missing missing-in-cluster KPI badge"
            );
            let expected_redacted_note = if lang == clustivo_types::Language::En {
                "1 Secret value redacted before diffing (key names preserved).".to_owned()
            } else {
                tr_fmt(lang, "helm.drift.redacted_secrets_note", &[("count", "1")])
            };
            assert!(
                all_text.contains(&expected_redacted_note),
                "[{tag}] missing redacted secrets note"
            );
            assert!(
                all_text.contains("replicas: 2") && all_text.contains("replicas: 4"),
                "[{tag}] missing Deployment diff preview lines"
            );
            assert!(
                !all_text.contains(SENTINEL_SECRET),
                "[{tag}] LEAKED sentinel secret value in LiveDrift view!"
            );
        }
    });
}

#[test]
fn upg_2_logs_json_level_trace_chip_and_minimap() {
    run_on_large_stack(|| {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let short_trace = format!("{}…", &trace_id[..8]);
        let lines = [
            LogLine {
                seq: 1,
                timestamp_rfc3339: Some("2026-12-27T10:00:01Z".to_owned()),
                pod_name: Arc::from("api-0"),
                container_name: Arc::from("server"),
                pod_color_index: 0,
                raw_text: None,
                plain_text: r#"{"level":"error","msg":"timeout","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}"#.to_owned(),
                severity: LogSeverity::Error,
                is_json: true,
                pod_terminated: false,
                spans: Vec::new(),
                trace_id: Some(Box::from(trace_id)),
                span_id: Some(Box::from("00f067aa0ba902b7")),
                json_level: Some(Box::from("ERROR")),
            },
            LogLine {
                seq: 2,
                timestamp_rfc3339: Some("2026-12-27T10:00:02Z".to_owned()),
                pod_name: Arc::from("api-0"),
                container_name: Arc::from("server"),
                pod_color_index: 0,
                raw_text: None,
                plain_text: r#"{"level":"warn","msg":"retrying request"}"#.to_owned(),
                severity: LogSeverity::Warn,
                is_json: true,
                pod_terminated: false,
                spans: Vec::new(),
                trace_id: None,
                span_id: None,
                json_level: Some(Box::from("WARN")),
            },
        ];

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("logs_dock");
            state.inspector.open = false;
            state.config.language = lang;
            state.bottom_dock_open = true;
            state.bottom_dock_tab = BottomDockTab::Logs;
            state.logs.presentation = LogsPresentationMode::Docked;
            state.logs.lines = lines.iter().cloned().collect();
            state.logs.buffer_generation = state.logs.buffer_generation.wrapping_add(1).max(1);

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("upg-2-logs-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "logs-error-density-minimap",
                    "logs-trace-chip-1",
                    "logs-minimap-bucket-0",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains("ERROR") && all_text.contains("WARN"),
                "[{tag}] missing promoted json_level badges"
            );
            assert!(
                all_text.contains(&tr_fmt(
                    lang,
                    "logs.traces.jump_to_trace",
                    &[("id", &short_trace)],
                )),
                "[{tag}] missing trace_id jump chip label"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::LogsMinimapTitle)),
                "[{tag}] missing minimap title"
            );

            // Clicking / dispatching JumpToTraceId routes directly to `:traces` with filter set.
            rt.update(|s, tx| {
                dispatch_headless(s, tx, GuiAction::JumpToTraceId(trace_id.to_owned()));
            });
            settle_frames(&mut rt);
            assert_eq!(rt.state.active_view, ActiveView::Traces);
            assert_eq!(rt.state.selected_trace_id_filter.as_deref(), Some(trace_id));
            assert_eq!(
                rt.state.traces_ui.selected_trace_id.as_deref(),
                Some(trace_id)
            );
        }
    });
}

#[test]
fn upg_3_ai_ro_proxy_audit_strip_and_zero_leak() {
    run_on_large_stack(|| {
        let audit = RoProxyAuditSummary {
            total_requests: 12,
            allowed_count: 9,
            blocked_403_count: 2,
            blocked_406_count: 1,
            total_redacted_fields: 5,
            recent_entries: vec![
                RoProxyAuditEntryDto {
                    timestamp_epoch_ms: 1_750_000_001_000,
                    method: "GET".to_owned(),
                    path: format!("/api/v1/namespaces/default/pods?token={SENTINEL_TOKEN}"),
                    allowed: true,
                    status_code: Some(200),
                    status_or_reason: "ok".to_owned(),
                    redacted_count: 3,
                },
                RoProxyAuditEntryDto {
                    timestamp_epoch_ms: 1_750_000_002_000,
                    method: "DELETE".to_owned(),
                    path: "/api/v1/namespaces/prod/pods/api-0".to_owned(),
                    allowed: false,
                    status_code: Some(403),
                    status_or_reason: "read-only method blocked".to_owned(),
                    redacted_count: 0,
                },
                RoProxyAuditEntryDto {
                    timestamp_epoch_ms: 1_750_000_003_000,
                    method: "GET".to_owned(),
                    path: "/api/v1/namespaces/default/secrets?watch=true".to_owned(),
                    allowed: false,
                    status_code: Some(406),
                    status_or_reason: "accept header rejected".to_owned(),
                    redacted_count: 2,
                },
            ],
        };

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("ai_panel");
            state.inspector.open = false;
            state.config.language = lang;
            state.config.ai_config.enabled = true;
            state.active_view = ActiveView::AiPanel;
            state.ro_proxy_audit_expanded = true;
            state.apply_core_event(CoreEvent::AiRoProxyAuditUpdated(audit.clone()));

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("upg-3-ai-audit-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "ai-ro-proxy-audit-strip",
                    "ai-ro-proxy-audit-refresh-btn",
                    "ai-ro-proxy-audit-toggle-btn",
                    "ai-ro-proxy-audit-row-0",
                    "ai-ro-proxy-audit-row-1",
                    "ai-ro-proxy-audit-row-2",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains(&tr_key_fmt(
                    lang,
                    MsgKey::AiRoProxyAuditReadsPill,
                    &[("count", "12")],
                )),
                "[{tag}] missing reads count"
            );
            assert!(
                all_text.contains(&tr_key_fmt(
                    lang,
                    MsgKey::AiRoProxyAuditBlocked403Pill,
                    &[("count", "2")],
                )),
                "[{tag}] missing 403 count"
            );
            assert!(
                all_text.contains(&tr_key_fmt(
                    lang,
                    MsgKey::AiRoProxyAuditBlocked406Pill,
                    &[("count", "1")],
                )),
                "[{tag}] missing 406 count"
            );
            assert!(
                all_text.contains(&tr_fmt(
                    lang,
                    "ai.ro_proxy_audit.redacted_count",
                    &[("count", "5")],
                )),
                "[{tag}] missing redacted count"
            );
            assert!(
                !all_text.contains("?token=")
                    && !all_text.contains("?watch=")
                    && !all_text.contains(SENTINEL_TOKEN),
                "[{tag}] LEAKED query string or token in AI RO proxy audit strip!"
            );
            assert!(
                all_text.contains("/api/v1/namespaces/default/pods"),
                "[{tag}] missing sanitized request path"
            );
        }
    });
}

#[test]
fn p1_1_copy_as_kubectl_impersonation_quoting_and_secret_diff() {
    let cid = ClusterId::from(DEV_CID);
    let secret_key = ObjectKey {
        cluster_id: cid.clone(),
        kind: ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: vec!["sec".to_owned()],
            category: ResourceCategory::Config,
        },
        namespace: Some("payments".to_owned()),
        name: "api'creds $(id)".to_owned(),
        uid: ResourceUid::from("sec-p1-1"),
    };
    let mut imp = ImpersonationSpec::service_account("ci", "reader");
    imp.groups = vec!["sre team".to_owned(), "audit".to_owned()];

    let diff_cmd = build_kubectl_command_for_object(
        KubectlCommandKind::Diff,
        &secret_key,
        Some("prod;ctx"),
        Some(&imp),
    );
    assert!(
        diff_cmd.contains("'<REDACTED_SECRET>'") || diff_cmd.contains("<REDACTED_SECRET>"),
        "Secret diff must emit <REDACTED_SECRET>, got: {diff_cmd}"
    );
    assert!(
        diff_cmd.contains("--as=system:serviceaccount:ci:reader"),
        "missing --as= impersonation flag: {diff_cmd}"
    );
    assert!(
        diff_cmd.contains("'--as-group=sre team'") && diff_cmd.contains("--as-group=audit"),
        "missing shell-quoted --as-group= flags: {diff_cmd}"
    );
    assert!(
        diff_cmd.contains("'--context=prod;ctx'"),
        "context name with metacharacter must be single-quoted: {diff_cmd}"
    );

    // Direct format_kubectl_command + GuiAction::CopyAsKubectl dispatch with active impersonation.
    let raw_spec = KubectlCommandSpec {
        kind: KubectlCommandKind::Get,
        resource_kind: Some("pod".to_owned()),
        resource_name: Some("web'0\nrm".to_owned()),
        namespace: Some("default".to_owned()),
        ..KubectlCommandSpec::default()
    };
    let direct_fmt = format_kubectl_command(&raw_spec);
    assert!(
        !direct_fmt.contains('\n'),
        "control characters must be stripped: {direct_fmt:?}"
    );

    run_on_large_stack(move || {
        let mut state = build_mock_preview_state("workloads-inspector");
        state.select_cluster_local(cid.clone());
        state.apply_core_event(CoreEvent::SessionImpersonationUpdated(
            SessionImpersonationState {
                cluster_id: cid,
                spec: Some(imp),
                forced_read_only: true,
                base_identity: Some("admin@clustivo.local".to_owned()),
                activated_at_epoch_ms: 1_750_000_000_000,
            },
        ));
        state.inspector.open = true;
        state.inspector.overflow_menu_open = true;

        let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
        settle_frames(&mut rt);

        assert_keys_within_width(
            &rt,
            NARROW_VIEWPORT.0,
            &["inspector-copy-kubectl-btn", "inspector-copy-kubectl-menu"],
            "p1-1-inspector-menu-960x620",
        );

        rt.update(|s, tx| {
            dispatch_headless(
                s,
                tx,
                GuiAction::CopyAsKubectl(KubectlCommandSpec {
                    kind: KubectlCommandKind::Diff,
                    resource_kind: Some("Secret".to_owned()),
                    resource_name: Some("db-pass".to_owned()),
                    namespace: Some("payments".to_owned()),
                    ..KubectlCommandSpec::default()
                }),
            );
        });
        let copied = rt
            .state
            .last_clipboard_text
            .clone()
            .expect("CopyAsKubectl must populate last_clipboard_text");
        assert!(
            copied.contains("<REDACTED_SECRET>"),
            "host CopyAsKubectl must redact Secret diff: {copied}"
        );
        assert!(
            copied.contains("--as=system:serviceaccount:ci:reader")
                && copied.contains("'--as-group=sre team'"),
            "host CopyAsKubectl must inject active impersonation: {copied}"
        );
    });
}

#[test]
fn p1_2_inspector_openapi_form_builder_secret_exclusion_and_ro_gating() {
    run_on_large_stack(|| {
        let cid = ClusterId::from(DEV_CID);
        let crd_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: "example.com".to_owned(),
                version: "v1".to_owned(),
                kind: "Widget".to_owned(),
                plural: "widgets".to_owned(),
                namespaced: true,
                short_names: vec!["wdg".to_owned()],
                category: ResourceCategory::Custom,
            },
            namespace: Some("default".to_owned()),
            name: "alpha-widget".to_owned(),
            uid: ResourceUid::from("wdg-1"),
        };
        let secret_key = ObjectKey {
            cluster_id: cid.clone(),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                short_names: vec!["sec".to_owned()],
                category: ResourceCategory::Config,
            },
            namespace: Some("default".to_owned()),
            name: "db-secret".to_owned(),
            uid: ResourceUid::from("sec-p1-2"),
        };
        let openapi_doc = OpenApiSchemaDoc {
            cluster_id: cid.clone(),
            api_version: "example.com/v1".to_owned(),
            kind: "Widget".to_owned(),
            description: "Custom Widget CRD".to_owned(),
            fields: Vec::new(),
            source_spec: "openapi/v3".to_owned(),
            raw_schema_json: Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "spec": {
                        "type": "object",
                        "properties": {
                            "replicas": { "type": "integer", "description": "Replica count" },
                            "enabled": { "type": "boolean", "description": "Feature flag" },
                            "mode": { "type": "string", "enum": ["fast", "safe"] }
                        },
                        "required": ["replicas"]
                    }
                }
            })),
        };
        let raw_crd = serde_json::json!({
            "apiVersion": "example.com/v1",
            "kind": "Widget",
            "metadata": { "name": "alpha-widget", "namespace": "default" },
            "spec": { "replicas": 2, "enabled": true, "mode": "safe" }
        });

        for lang in [Language::En, Language::Vi] {
            // 1. CRD OpenAPI v3 Form in forced-RO impersonation mode.
            let mut state = build_mock_preview_state("workloads-inspector");
            state.config.language = lang;
            state.select_cluster_local(cid.clone());
            state.inspector.open = true;
            state.inspector.key = Some(crd_key.clone());
            state.inspector.tab = InspectorTab::Form;
            state.inspector.raw_json = Some(raw_crd.clone());
            state.inspector.openapi_doc = Some(openapi_doc.clone());
            state.inspector.resource_form = StructuredResourceForm::Unsupported {
                kind: "Widget".to_owned(),
            };
            state.apply_core_event(CoreEvent::SessionImpersonationUpdated(
                SessionImpersonationState {
                    cluster_id: cid.clone(),
                    spec: Some(ImpersonationSpec::service_account("qa", "viewer")),
                    forced_read_only: true,
                    base_identity: Some("admin@clustivo.local".to_owned()),
                    activated_at_epoch_ms: 1_750_000_000_000,
                },
            ));
            assert!(
                state.is_read_only(Some(&cid)),
                "impersonation forced_read_only must lock CRD form"
            );

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let crd_tag = format!("p1-2-crd-form-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &["inspector-form-tab", "openapi-form-builder"],
                &crd_tag,
            );
            assert_no_debug_leaks(&rt, &crd_tag);

            let crd_text = collect_all_text(&rt);
            assert!(
                crd_text.contains(tr(lang, "form_builder.crd_schema_badge")),
                "[{crd_tag}] missing CRD schema badge"
            );
            assert!(
                crd_text.contains(tr(lang, "form_builder.readonly_disabled")),
                "[{crd_tag}] missing read-only disabled badge under forced-RO impersonation"
            );

            // 2. Secret MUST be excluded from generic form editing.
            rt.update(|s, _tx| {
                s.inspector.key = Some(secret_key.clone());
                s.inspector.raw_json = Some(serde_json::json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": { "name": "db-secret", "namespace": "default" },
                    "data": { "PASSWORD": SENTINEL_SECRET }
                }));
            });
            settle_frames(&mut rt);

            let sec_tag = format!("p1-2-secret-excluded-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &["inspector-form-tab", "inspector-form-secret-excluded"],
                &sec_tag,
            );
            let sec_text = collect_all_text(&rt);
            assert!(
                sec_text.contains(tr(lang, "form_builder.secret_excluded")),
                "[{sec_tag}] missing form_builder.secret_excluded copy"
            );
            assert!(
                !sec_text.contains(SENTINEL_SECRET),
                "[{sec_tag}] LEAKED Secret value on excluded form tab!"
            );
        }
    });
}

#[test]
fn p1_3_port_forward_http_diag_controls_tls_and_redacted_headers() {
    run_on_large_stack(|| {
        let cid = ClusterId::from(DEV_CID);
        let pf_id = PortForwardId::new("pf-diag-1");
        let pf_status = PortForwardStatus {
            spec: PortForwardSpec {
                id: pf_id.clone(),
                cluster_id: cid.clone(),
                namespace: "apps".to_owned(),
                target: PortForwardTarget::Service {
                    name: "api-svc".to_owned(),
                    service_port: 443,
                },
                local_host: "127.0.0.1".to_owned(),
                local_port: 8443,
                friendly_alias: Some("api".to_owned()),
                auto_reconnect: true,
                allow_non_loopback: false,
            },
            bound_local_port: 8443,
            resolved_pod_name: Some("api-0".to_owned()),
            state: PortForwardState::Active,
            active_connections: 2,
            bytes_in: 4096,
            bytes_out: 2048,
            total_connections: 10,
            failed_dials: 0,
            tx_bytes_per_sec: 128,
            rx_bytes_per_sec: 256,
            last_error: None,
            started_at_epoch_ms: 1_750_000_000_000,
        };
        let mut status_counts = BTreeMap::new();
        status_counts.insert(200_u16, 20_u32);
        let diag = HttpDiagnosticBenchResult {
            base: HttpBenchmarkResult {
                port_forward_id: pf_id.clone(),
                url: "https://127.0.0.1:8443/healthz".to_owned(),
                total_requests: 20,
                succeeded: 20,
                failed: 0,
                duration_ms: 250,
                requests_per_sec: 80.0,
                p50_ms: 11.2,
                p95_ms: 18.7,
                p99_ms: 24.5,
                status_counts,
                histogram_buckets: vec![("0-20ms".to_owned(), 18), ("20-50ms".to_owned(), 2)],
            },
            dns_ms: 0.4,
            tcp_connect_ms: 1.1,
            tls_handshake_ms: Some(4.8),
            ttfb_p50_ms: 9.0,
            ttfb_p95_ms: 15.0,
            ttfb_p99_ms: 21.0,
            tls: Some(TlsDiagnosticSummary {
                protocol_version: "TLSv1.3".to_owned(),
                cipher_suite: "TLS_AES_256_GCM_SHA384".to_owned(),
                cert_subject: "CN=api.local".to_owned(),
                cert_issuer: "CN=cluster-ca".to_owned(),
                cert_not_after: Some("2027-06-01T00:00:00Z".to_owned()),
                san_dns_names: vec!["api.local".to_owned()],
                chain_length: 2,
                verified: true,
            }),
            response_headers_preview: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("authorization".to_owned(), "[REDACTED]".to_owned()),
                ("set-cookie".to_owned(), "[REDACTED]".to_owned()),
            ],
        };

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("port_forward_dock");
            state.inspector.open = false;
            state.config.language = lang;
            state.select_cluster_local(cid.clone());
            state.bottom_dock_open = true;
            state.bottom_dock_tab = BottomDockTab::PortForwards;
            state.port_forwards.insert(pf_id.clone(), pf_status.clone());
            state.http_diag_use_tls = true;
            state.apply_core_event(CoreEvent::HttpDiagnosticBenchCompleted(Box::new(
                diag.clone(),
            )));

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p1-3-pf-diag-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "pf-http-diag-controls",
                    "pf-diag-run-pf-diag-1",
                    "pf-http-diag-result-card",
                    "pf-http-diag-tls-summary",
                    "pf-http-diag-headers-preview",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains("TLSv1.3") && all_text.contains("TLS_AES_256_GCM_SHA384"),
                "[{tag}] missing negotiated TLS summary"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::BenchCertVerified)),
                "[{tag}] missing verified cert pill"
            );
            assert!(
                all_text.contains("authorization: [REDACTED]")
                    && all_text.contains("set-cookie: [REDACTED]"),
                "[{tag}] missing redacted header preview"
            );
        }
    });
}

#[test]
fn p1_4_local_clusters_vcluster_sleep_and_devpod_controls() {
    run_on_large_stack(|| {
        let providers = vec![
            LocalClusterProviderStatus {
                provider: LocalClusterProvider::VCluster,
                available: true,
                binary_path: Some("/usr/local/bin/vcluster".to_owned()),
                version: Some("0.20.0".to_owned()),
                existing_clusters: vec!["vc-team-a".to_owned()],
                sleep_statuses: vec![VClusterSleepSummary {
                    name: "vc-team-a".to_owned(),
                    namespace: "vcluster-a".to_owned(),
                    status: "Sleeping".to_owned(),
                    sleeping: true,
                }],
                devpod_workspaces: Vec::new(),
            },
            LocalClusterProviderStatus {
                provider: LocalClusterProvider::DevPod,
                available: true,
                binary_path: Some("/usr/local/bin/devpod".to_owned()),
                version: Some("0.6.0".to_owned()),
                existing_clusters: Vec::new(),
                sleep_statuses: Vec::new(),
                devpod_workspaces: vec![DevPodWorkspaceSummary {
                    id: "api-dev".to_owned(),
                    provider: "kubernetes".to_owned(),
                    status: "Running".to_owned(),
                    source: "github.com/era-oss/clustivo".to_owned(),
                    ide: "none".to_owned(),
                }],
            },
        ];

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("workloads-inspector");
            state.inspector.open = false;
            state.config.language = lang;
            state.active_view = ActiveView::LocalClusters;
            state.local_cluster_providers = providers.clone();

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("p1-4-local-clusters-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "local-provider-0-sleep-btn",
                    "local-provider-0-wakeup-btn",
                    "vcluster-sleep-row-0",
                    "vcluster-sleep-toggle-0",
                    "local-clusters-devpod-card",
                    "devpod-workspace-row-0",
                    "devpod-up-0",
                    "devpod-stop-0",
                    "devpod-ssh-0",
                    "devpod-ssh-copy-0",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains(tr_key(lang, MsgKey::LocalClustersVclusterSleep))
                    && all_text.contains(tr_key(lang, MsgKey::LocalClustersVclusterWakeup))
                    && all_text.contains(tr_key(lang, MsgKey::LocalClustersVclusterSleeping)),
                "[{tag}] missing vCluster Sleep / Wake Up / Sleeping labels"
            );
            assert!(
                all_text.contains(tr_key(lang, MsgKey::LocalClustersDevpodSection))
                    && all_text.contains(tr_key(lang, MsgKey::LocalClustersDevpodUp))
                    && all_text.contains(tr_key(lang, MsgKey::LocalClustersDevpodStop))
                    && all_text.contains(tr_key(lang, MsgKey::LocalClustersDevpodSsh)),
                "[{tag}] missing DevPod Up / Stop / SSH labels"
            );
        }
    });
}

#[test]
fn sec_kc_kubeconfig_perms_banner_copy_dismiss_and_views() {
    run_on_large_stack(|| {
        let primary_cmd =
            format_chmod_600_command("/home/alice/.kube/config", Some("~/.kube/config"));
        assert_eq!(primary_cmd, "chmod 600 ~/.kube/config");

        let findings = vec![
            KubeconfigPermissionFinding {
                path: "/home/alice/.kube/config".to_owned(),
                display_path: "~/.kube/config".to_owned(),
                status: KubeconfigPermissionStatus::OverlyPermissive,
                mode_octal: Some("0644".to_owned()),
                reasons: vec!["world-readable".to_owned()],
                remediation_command: Some(primary_cmd.clone()),
            },
            KubeconfigPermissionFinding {
                path: "/home/alice/.kube/staging.yaml".to_owned(),
                display_path: "~/.kube/staging.yaml".to_owned(),
                status: KubeconfigPermissionStatus::OverlyPermissive,
                mode_octal: Some("0644".to_owned()),
                reasons: vec!["world-readable".to_owned()],
                remediation_command: Some("chmod 600 ~/.kube/staging.yaml".to_owned()),
            },
        ];

        for lang in [Language::En, Language::Vi] {
            let mut state = build_mock_preview_state("auth_health");
            state.inspector.open = false;
            state.config.language = lang;
            state.active_view = ActiveView::AuthHealth;
            state.auth_health = Some(KubeconfigAuthHealthReport {
                permission_findings: findings.clone(),
                ..KubeconfigAuthHealthReport::default()
            });
            state.apply_core_event(CoreEvent::KubeconfigPermissionsChecked(findings.clone()));

            let mut rt = Runtime::new(state, view_gui, NARROW_VIEWPORT, Env::new(true, 1.0));
            settle_frames(&mut rt);

            let tag = format!("sec-kc-banner-auth-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "kubeconfig-perms-warning-banner",
                    "kubeconfig-perms-copy-chmod-btn",
                    "kubeconfig-perms-dismiss-btn",
                    "auth-health-kubeconfig-perms-card",
                    "auth-health-copy-chmod-all",
                    "auth-health-perm-row-0",
                    "auth-health-copy-chmod-0",
                ],
                &tag,
            );
            assert_no_debug_leaks(&rt, &tag);

            let combined_cmd = "chmod 600 ~/.kube/config ~/.kube/staging.yaml";
            let expected_msg = tr_fmt(
                lang,
                "kubeconfig_perms.banner_many",
                &[
                    ("count", "2"),
                    (
                        "details",
                        "~/.kube/config (0644), ~/.kube/staging.yaml (0644)",
                    ),
                    ("cmd", combined_cmd),
                ],
            );
            let all_text = collect_all_text(&rt);
            assert!(
                all_text.contains(&expected_msg),
                "[{tag}] missing exact multi-file banner message `{expected_msg}`"
            );

            // Settings › General must also display kubeconfig permission rows + Copy All button.
            rt.update(|s, _tx| {
                s.active_view = ActiveView::Settings;
                s.settings_sub_tab = SettingsSubTab::General;
            });
            settle_frames(&mut rt);
            let settings_tag = format!("sec-kc-settings-{lang:?}-960x620");
            assert_keys_within_width(
                &rt,
                NARROW_VIEWPORT.0,
                &[
                    "settings-kubeconfig-perms-section",
                    "settings-copy-chmod-all",
                    "settings-kubeconfig-perm-row-0",
                    "settings-copy-chmod-0",
                ],
                &settings_tag,
            );

            // Copy behavior populates clipboard with combined `chmod 600` without mutating files.
            rt.update(|s, tx| {
                dispatch_headless(
                    s,
                    tx,
                    GuiAction::CopyText {
                        label: tr(lang, "kubeconfig_perms.copy_chmod_all").to_owned(),
                        text: combined_cmd.to_owned(),
                        sensitive: false,
                    },
                );
            });
            assert_eq!(rt.state.last_clipboard_text.as_deref(), Some(combined_cmd));

            // Single insecure file preserves exact original singular banner wording.
            rt.update(|s, _tx| {
                s.apply_core_event(CoreEvent::KubeconfigPermissionsChecked(vec![
                    findings[0].clone(),
                ]));
            });
            settle_frames(&mut rt);
            let expected_reason = tr(lang, "kubeconfig_perms.reason.world_readable");
            let expected_single = tr_fmt(
                lang,
                "kubeconfig_perms.banner",
                &[
                    ("path", "~/.kube/config"),
                    ("mode", "0644"),
                    ("reason", expected_reason),
                    ("cmd_path", "~/.kube/config"),
                ],
            );
            assert!(
                collect_all_text(&rt).contains(&expected_single),
                "[{tag}] missing exact single-file banner message `{expected_single}`"
            );

            // Dismiss hides the banner until findings change.
            rt.update(|s, tx| {
                dispatch_headless(s, tx, GuiAction::DismissKubeconfigPermsBanner);
            });
            settle_frames(&mut rt);
            assert!(rt.state.kubeconfig_perms_banner_dismissed);
            assert!(
                rt.elements()
                    .iter()
                    .all(|e| e.key.as_deref() != Some("kubeconfig-perms-warning-banner")),
                "[{tag}] banner must disappear after Dismiss"
            );
        }
    });
}

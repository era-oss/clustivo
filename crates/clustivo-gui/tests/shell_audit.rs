//! Headless Rune `Runtime` & pure-CPU `CpuPainter` smoke/layout tests for `clustivo-gui`.

#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use clustivo_gui::preview::{
    build_mock_preview_state, render_runtime_png_cpu, render_scene_png_cpu,
};
use clustivo_gui::view_gui;
use rune::{Env, Runtime};

fn run_on_large_stack<F: FnOnce() + Send + 'static>(f: F) {
    let handle = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .expect("spawn audit thread");
    handle.join().expect("audit thread panicked");
}

#[test]
fn workloads_inspector_scene_renders_tree_and_png_via_cpu_painter() {
    run_on_large_stack(|| {
        let state = build_mock_preview_state("workloads-inspector");
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let elements = rt.elements();
        assert!(
            elements.len() >= 40,
            "expected rich shell tree, got {} elements",
            elements.len()
        );
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-root")),
            "missing clustivo-root"
        );
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-hotbar")),
            "missing clustivo-hotbar"
        );
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("inspector-drawer")),
            "missing inspector-drawer"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let png = dir.path().join("workloads_inspector.png");
        let (w, h) = render_runtime_png_cpu(&mut rt, &png).expect("render png");
        assert_eq!((w, h), (1280, 800));
        let meta = std::fs::metadata(&png).expect("png metadata");
        assert!(
            meta.len() > 2_000,
            "PNG unexpectedly tiny: {} bytes",
            meta.len()
        );
    });
}

#[test]
fn command_palette_overlay_scene_renders_modal_and_png() {
    run_on_large_stack(|| {
        let state = build_mock_preview_state("command-palette");
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let elements = rt.elements();
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("command-palette-modal")),
            "missing command-palette-modal"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let png = dir.path().join("command_palette.png");
        let (w, h) = render_scene_png_cpu("command-palette", (1280.0, 800.0), true, &png)
            .expect("render command palette png");
        assert_eq!((w, h), (1280, 800));
        assert!(std::fs::metadata(&png).expect("png").len() > 2_000);
    });
}

#[test]
fn all_four_themes_and_narrow_viewport_settle_cleanly() {
    run_on_large_stack(|| {
        let cases = [
            ("pulse-dark", (1280.0, 800.0), true),
            ("workloads-light", (1280.0, 800.0), false),
            ("high-contrast", (1280.0, 800.0), true),
            ("k9s-dense", (1280.0, 800.0), true),
            ("narrow-960", (960.0, 620.0), true),
        ];

        for (scene, viewport, dark) in cases {
            let state = build_mock_preview_state(scene);
            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(dark, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();
            assert!(
                elements.len() >= 30,
                "scene `{scene}` produced too few elements ({})",
                elements.len()
            );
            for el in &elements {
                if let Some(txt) = &el.text {
                    assert!(
                        !txt.contains("ActiveView::") && !txt.contains("Some("),
                        "debug text leaked in scene `{scene}`: {txt}"
                    );
                }
            }
        }
    });
}

#[test]
fn catalog_fleet_and_updater_inspector_scenes_render_cleanly_at_wide_and_narrow() {
    run_on_large_stack(|| {
        for (scene, expected_key, viewport) in [
            ("catalog_fleet", "catalog-view", (1280.0, 800.0)),
            ("catalog_fleet", "fleet-view", (960.0, 620.0)),
            ("updater_inspector", "auto-update-modal", (1280.0, 800.0)),
            ("updater_inspector", "inspector-drawer", (960.0, 620.0)),
        ] {
            let state = build_mock_preview_state(scene);
            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some(expected_key)),
                "scene `{scene}` ({viewport:?}) missing expected key `{expected_key}`"
            );
            for el in &elements {
                if let Some(txt) = &el.text {
                    assert!(
                        !txt.contains("ActiveView::") && !txt.contains("Some("),
                        "debug text leaked in scene `{scene}`: {txt}"
                    );
                }
            }
        }
    });
}

#[test]
fn icon_rail_toggle_and_raw_tty_key_encoding_and_prev_namespace_rewatch() {
    run_on_large_stack(|| {
        // Icon rail renders cleanly
        let mut state = build_mock_preview_state("workloads");
        state.sidebar_icon_rail = true;
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-icon-rail")),
            "missing 64px clustivo-icon-rail"
        );

        // Raw TTY key encoding covers arrows, Tab, Ctrl+C, and bracketed paste
        let mut up_ev = rune::KeyEvent::from(rune::Key::Up);
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&up_ev),
            Some(b"\x1b[A".to_vec())
        );
        up_ev.key = rune::Key::Tab;
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&up_ev),
            Some(vec![b'\t'])
        );
        let mut ctrl_c = rune::KeyEvent::from(rune::Key::Command('c'));
        ctrl_c.mods.ctrl = true;
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&ctrl_c),
            Some(vec![0x03])
        );
        let ime_commit = rune::KeyEvent::from(rune::Key::Text("kubectl get po".to_owned()));
        assert_eq!(
            clustivo_gui::host::encode_key_event_to_tty(&ime_commit),
            Some(b"kubectl get po".to_vec())
        );
        assert_eq!(
            clustivo_gui::host::encode_bracketed_paste_tty("kubectl get po", true),
            b"\x1b[200~kubectl get po\x1b[201~".to_vec()
        );
    });
}

#[test]
fn r2_d1_webhooks_operators_terminal_close_logs_sync_and_inspector_form_render_cleanly() {
    run_on_large_stack(|| {
        let mut state = build_mock_preview_state("workloads-inspector");
        let cid = state.active_cluster.clone().expect("active cluster");

        // Hydrate Admission Webhooks + Ecosystem Operators
        state.webhooks_panel_expanded = true;
        state.apply_core_event(clustivo_types::CoreEvent::WebhooksReady {
            cluster_id: cid.clone(),
            report: clustivo_types::WebhookAuditReport {
                cluster_id: cid.clone(),
                entries: vec![clustivo_types::WebhookAuditEntry {
                    config_name: "gatekeeper-validating-webhook".to_owned(),
                    webhook_name: "validation.gatekeeper.sh".to_owned(),
                    kind: clustivo_types::WebhookKind::ValidatingWebhookConfiguration,
                    failure_policy: "Fail".to_owned(),
                    service_name: Some("gatekeeper-webhook-service".to_owned()),
                    service_exists: true,
                    ready_endpoints: 0,
                    risk: clustivo_types::WebhookRiskLevel::Critical,
                    finding: "failurePolicy: Fail backed by 0 ready endpoints".to_owned(),
                    ..Default::default()
                }],
                critical_count: 1,
                warning_count: 0,
                fail_policy_count: 1,
                scanned_at_epoch_ms: 1_735_000_000_000,
                ..Default::default()
            },
        });
        state.apply_core_event(clustivo_types::CoreEvent::OperatorsReady {
            cluster_id: cid,
            summaries: vec![clustivo_types::OperatorMicroViewSummary {
                operator: clustivo_types::OperatorKind::KubeVirt,
                display_name: "KubeVirt".to_owned(),
                detected_crds: vec!["virtualmachines.kubevirt.io".to_owned()],
                total_resources: 1,
                healthy_count: 1,
                unhealthy_count: 0,
                health: clustivo_types::HealthLevel::Healthy,
                summary: "1 VM running".to_owned(),
                rows: Vec::new(),
            }],
        });
        state.selected_operator_kind = Some(clustivo_types::OperatorKind::KubeVirt);

        // Open Terminal dock with a session tab so × close button mounts
        state.bottom_dock_open = true;
        state.bottom_dock_tab = clustivo_gui::state::BottomDockTab::Terminal;
        state
            .terminal
            .sessions
            .push(clustivo_gui::state::TerminalTabMeta {
                session_id: clustivo_types::TerminalSessionId::new("debug:node-1"),
                title: "node-debug".to_owned(),
                kind_badge: "node".to_owned(),
                context_label: "staging".to_owned(),
                cluster_id: Some(clustivo_types::ClusterId::from("staging")),
                namespace: None,
                closed_reason: None,
            });

        // Switch Inspector to Form tab (Bidirectional Form <-> YAML)
        state.inspector.tab = clustivo_gui::state::InspectorTab::Form;
        state.sync_form_from_inspector_yaml();

        // Render at both 1280x800 and narrow 960x620
        for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
            let mut rt = Runtime::new(
                build_mock_preview_state("workloads-inspector"),
                view_gui,
                viewport,
                Env::new(true, 1.0),
            );
            rt.state.webhooks_panel_expanded = state.webhooks_panel_expanded;
            rt.state.operators_panel_expanded = true;
            rt.state.clusters = state.clusters.clone();
            rt.state.selected_operator_kind = state.selected_operator_kind;
            rt.state.bottom_dock_open = true;
            rt.state.bottom_dock_tab = clustivo_gui::state::BottomDockTab::Terminal;
            rt.state.terminal.sessions = state.terminal.sessions.clone();
            rt.state.inspector.tab = clustivo_gui::state::InspectorTab::Form;
            rt.state.sync_form_from_inspector_yaml();

            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("webhooks-audit-banner")),
                "missing webhooks-audit-banner at {viewport:?}"
            );
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("operators-microview-strip")),
                "missing operators-microview-strip at {viewport:?}"
            );
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("terminal-close-tab-debug:node-1")),
                "missing terminal-close-tab button at {viewport:?}"
            );
            assert!(
                elements
                    .iter()
                    .any(|e| e.key.as_deref() == Some("inspector-form-tab")),
                "missing inspector-form-tab at {viewport:?}"
            );
        }
    });
}

#[test]
fn webhook_audit_info_summary_verbose_toggle_and_narrow_pane_wrapping() {
    run_on_large_stack(|| {
        let base = build_mock_preview_state("workloads-inspector");
        let cid = base.active_cluster.clone().expect("active cluster");
        let info_entry = clustivo_types::WebhookAuditEntry {
            config_name: "vm-operator-validating-webhook-configuration".to_owned(),
            webhook_name: "vvmservicescrape.kb.io".to_owned(),
            kind: clustivo_types::WebhookKind::ValidatingWebhookConfiguration,
            failure_policy: "Ignore".to_owned(),
            service_namespace: Some("monitoring".to_owned()),
            service_name: Some("vm-operator-webhook".to_owned()),
            service_exists: true,
            ready_endpoints: 2,
            risk: clustivo_types::WebhookRiskLevel::Info,
            scope_class: clustivo_types::WebhookScopeClass::CrdOnlyMixed,
            scope_summary: "CRD-only (Mixed): operator.victoriametrics.com/vmservicescrapes (Namespaced), keda.sh/clustertriggerauthentications (Cluster)".to_owned(),
            namespace_selector_summary: Some("{}".to_owned()),
            object_selector_summary: Some("matchLabels: app=vm".to_owned()),
            existing_objects_in_kube_system: Some(clustivo_types::WebhookNamespaceObjectProbe {
                namespace: "kube-system".to_owned(),
                status: clustivo_types::WebhookObjectProbeStatus::Counted,
                total_count: 5,
                counts_by_kind: vec![("VMServiceScrape".to_owned(), 5)],
                detail: None,
            }),
            cluster_scoped_note: Some(
                "namespaceSelector is ignored by kube-apiserver for cluster-scoped CRDs."
                    .to_owned(),
            ),
            managed_by_hint: Some("Helm (patch via postRenderers / Kustomize)".to_owned()),
            finding: "CRD-only webhook with failurePolicy: Ignore does not exclude kube-system."
                .to_owned(),
            remediation: "Do NOT exclude `kube-system`: 5 existing `VMServiceScrape` resources live in `kube-system`; excluding it would silently bypass validation.".to_owned(),
            ..Default::default()
        };
        let report = clustivo_types::WebhookAuditReport {
            cluster_id: cid.clone(),
            entries: vec![info_entry.clone()],
            critical_count: 0,
            warning_count: 0,
            info_count: 1,
            healthy_count: 0,
            fail_policy_count: 0,
            ignore_policy_count: 1,
            scanned_at_epoch_ms: 1_735_000_000_000,
            ..Default::default()
        };

        // Markdown export includes summary line, INFO badge, and all new audit detail fields.
        let md = clustivo_gui::state::format_webhook_entries_markdown("staging", &[&info_entry]);
        assert!(md.contains("INFO: 1"), "missing INFO summary in md: {md}");
        assert!(
            md.contains("Fail: 0 / Ignore: 1"),
            "missing Fail/Ignore summary in md: {md}"
        );
        assert!(md.contains("[INFO]"), "missing [INFO] badge in md: {md}");
        assert!(
            md.contains("Scope / Matched APIs:"),
            "missing scope line in md: {md}"
        );
        assert!(
            md.contains("Object Selector:"),
            "missing object selector in md: {md}"
        );
        assert!(
            md.contains("5 (VMServiceScrape: 5)"),
            "missing existing kube-system count in md: {md}"
        );
        assert!(
            md.contains("Cluster-scoped note:"),
            "missing cluster-scoped note in md: {md}"
        );
        assert!(md.contains("Managed By:"), "missing managed by in md: {md}");

        // In-process ValidatingAdmissionPolicy markdown must show Execution: In-process (CEL)
        // instead of Service: — (exists: false, ready endpoints: 0), plus Match Conditions & Validation Actions.
        let vap_entry = clustivo_types::WebhookAuditEntry {
            config_name: "namespace-tier-guard".to_owned(),
            webhook_name: "namespace-tier-guard".to_owned(),
            kind: clustivo_types::WebhookKind::ValidatingAdmissionPolicy,
            failure_policy: "Fail".to_owned(),
            service_exists: false,
            ready_endpoints: 0,
            risk: clustivo_types::WebhookRiskLevel::Info,
            scope_class: clustivo_types::WebhookScopeClass::CriticalCoreWildcard,
            scope_summary: "core/v1 namespaces [CREATE, UPDATE] (Cluster)".to_owned(),
            match_conditions_summary: Some(
                "exclude-deleting: !has(object.metadata.deletionTimestamp)".to_owned(),
            ),
            validation_actions_summary: Some("Deny, Audit".to_owned()),
            binding_selector_summary: Some("namespace-tier-guard: matchResources={}".to_owned()),
            managed_by_hint: Some("Flux (Kustomization: flux-system/policies)".to_owned()),
            finding: "In-process CEL policy targets only Namespace objects".to_owned(),
            remediation: "Managed by Flux (Kustomization: flux-system/policies): patch via Flux Kustomization / Kustomize overlay".to_owned(),
            ..Default::default()
        };
        let vap_md = clustivo_gui::state::format_webhook_entries_markdown("nonprod", &[&vap_entry]);
        assert!(
            vap_md.contains("Execution:** In-process (CEL)"),
            "expected in-process execution line in md: {vap_md}"
        );
        assert!(
            !vap_md.contains("exists: false, ready endpoints: 0"),
            "VAP markdown must not print fake Service/endpoints line: {vap_md}"
        );
        assert!(
            vap_md.contains("Webhook Fail: 0 / Policy Fail: 1"),
            "expected separated webhook vs policy Fail counts in md: {vap_md}"
        );
        assert!(
            vap_md.contains("Match Conditions:") && vap_md.contains("Validation Actions:"),
            "expected Match Conditions & Validation Actions in md: {vap_md}"
        );

        let make_state = |expanded: bool, verbose: bool| {
            let mut s = build_mock_preview_state("workloads-inspector");
            s.webhooks_panel_expanded = expanded;
            s.webhooks_verbose = verbose;
            s.apply_core_event(clustivo_types::CoreEvent::WebhooksReady {
                cluster_id: cid.clone(),
                report: report.clone(),
            });
            s
        };

        // INFO-only report must NOT trigger the banner when panel is collapsed.
        let mut rt_collapsed = Runtime::new(
            make_state(false, false),
            view_gui,
            (960.0, 620.0),
            Env::new(true, 1.0),
        );
        rt_collapsed.frame(0.0);
        rt_collapsed.settle_all();
        rt_collapsed.frame(0.0);
        assert!(
            !rt_collapsed
                .elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("webhooks-audit-banner")),
            "INFO-only report must not trigger alarm banner when collapsed"
        );

        // When expanded with verbose=false, CRD-only Ignore INFO entry is hidden behind Show Info (1).
        let mut rt_hidden = Runtime::new(
            make_state(true, false),
            view_gui,
            (960.0, 620.0),
            Env::new(true, 1.0),
        );
        rt_hidden.frame(0.0);
        rt_hidden.settle_all();
        rt_hidden.frame(0.0);
        let hidden_els = rt_hidden.elements();
        let hidden_texts: Vec<&str> = hidden_els
            .iter()
            .filter_map(|e| e.text.as_deref())
            .collect();
        assert!(
            hidden_texts.iter().any(|t| t.contains("1 Info")),
            "missing Info summary pill: {hidden_texts:?}"
        );
        assert!(
            hidden_texts
                .iter()
                .any(|t| t.contains("Fail: 0 / Ignore: 1")),
            "missing Fail/Ignore summary pill: {hidden_texts:?}"
        );
        assert!(
            hidden_texts.iter().any(|t| t.contains("Show Info (1)")),
            "missing Show Info (1) button: {hidden_texts:?}"
        );
        assert!(
            hidden_els
                .iter()
                .any(|e| e.key.as_deref() == Some("webhooks-toggle-verbose-btn")),
            "missing webhooks-toggle-verbose-btn"
        );
        assert!(
            !hidden_els
                .iter()
                .any(|e| e.key.as_deref() == Some("webhook-copy-validating:vm-operator-validating-webhook-configuration:vvmservicescrape.kb.io")),
            "CRD-only Ignore INFO entry should be hidden when webhooks_verbose is false"
        );

        // When verbose=true at narrow 960x620 viewport, entry details render cleanly with Hide Info.
        let mut rt_verbose = Runtime::new(
            make_state(true, true),
            view_gui,
            (960.0, 620.0),
            Env::new(true, 1.0),
        );
        rt_verbose.frame(0.0);
        rt_verbose.settle_all();
        rt_verbose.frame(0.0);
        let verbose_els = rt_verbose.elements();
        let verbose_texts: Vec<&str> = verbose_els
            .iter()
            .filter_map(|e| e.text.as_deref())
            .collect();
        assert!(
            verbose_texts.iter().any(|t| t.contains("Hide Info")),
            "missing Hide Info button when verbose=true: {verbose_texts:?}"
        );
        assert!(
            verbose_texts
                .iter()
                .any(|t| t.contains("operator.victoriametrics.com/vmservicescrapes")),
            "missing scope summary when verbose=true: {verbose_texts:?}"
        );
        assert!(
            verbose_texts
                .iter()
                .any(|t| t.contains("matchLabels: app=vm")),
            "missing objectSelector when verbose=true: {verbose_texts:?}"
        );
        assert!(
            verbose_texts
                .iter()
                .any(|t| t.contains("5 (VMServiceScrape: 5)")),
            "missing kube-system count when verbose=true: {verbose_texts:?}"
        );
        assert!(
            verbose_texts
                .iter()
                .any(|t| t.contains("cluster-scoped CRDs")),
            "missing cluster-scoped note when verbose=true: {verbose_texts:?}"
        );
        assert!(
            verbose_texts.iter().any(|t| t.contains("postRenderers")),
            "missing managed_by_hint when verbose=true: {verbose_texts:?}"
        );
        assert!(
            verbose_texts
                .iter()
                .any(|t| t.contains("Do NOT exclude `kube-system`")),
            "missing remediation when verbose=true: {verbose_texts:?}"
        );
        assert!(
            !report
                .visible_entries(false)
                .iter()
                .any(|e| e.risk == clustivo_types::WebhookRiskLevel::Info),
            "visible_entries(false) must omit CRD-only Ignore INFO entry"
        );

        // Render ValidatingAdmissionPolicy entry at 960x620 and verify in-process CEL badges,
        // Namespace/Binding Selectors, Match Conditions, Validation Actions, and split Fail header pill.
        let mut vap_entry_ui = vap_entry.clone();
        vap_entry_ui.namespace_selector_summary = Some("matchLabels: env=nonprod".to_owned());
        let vap_report = clustivo_types::WebhookAuditReport {
            cluster_id: cid.clone(),
            entries: vec![vap_entry_ui],
            critical_count: 0,
            warning_count: 1,
            info_count: 0,
            healthy_count: 0,
            fail_policy_count: 1,
            webhook_fail_count: 0,
            policy_fail_count: 1,
            ignore_policy_count: 0,
            scanned_at_epoch_ms: 1_735_000_000_000,
        };
        let mut vap_state = build_mock_preview_state("workloads-inspector");
        vap_state.webhooks_panel_expanded = true;
        vap_state.webhooks_verbose = true;
        vap_state.apply_core_event(clustivo_types::CoreEvent::WebhooksReady {
            cluster_id: cid,
            report: vap_report,
        });
        let mut rt_vap = Runtime::new(vap_state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        rt_vap.frame(0.0);
        rt_vap.settle_all();
        rt_vap.frame(0.0);
        let vap_els = rt_vap.elements();
        let vap_texts: Vec<&str> = vap_els.iter().filter_map(|e| e.text.as_deref()).collect();
        for expected in [
            "CEL (in-process)",
            "Namespace Selector",
            "Binding Selector",
            "Match Conditions",
            "Validation Actions",
            "Webhook Fail: 0 / Policy Fail: 1 / Ignore: 0",
        ] {
            assert!(
                vap_texts.iter().any(|t| t.contains(expected)),
                "missing `{expected}` in VAP UI render at 960x620: {vap_texts:?}"
            );
        }
    });
}

#[test]
fn round4_a11y_labels_and_vietnamese_uppercase_and_unique_keys_audit() {
    run_on_large_stack(|| {
        // 1. Verify Vietnamese sidebar headers uppercase cleanly with Unicode (GUI-13)
        // and interactive controls carry non-empty descriptive accessible labels (GUI-21).
        let mut state = build_mock_preview_state("workloads-inspector");
        state.config.language = clustivo_types::Language::Vi;
        state.bottom_dock_open = true;
        state.bottom_dock_tab = clustivo_gui::state::BottomDockTab::Logs;
        let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);

        let elements = rt.elements();
        let all_texts: Vec<&str> = elements.iter().filter_map(|e| e.text.as_deref()).collect();
        assert!(
            all_texts.iter().any(|t| t.contains("KHỐI LƯỢNG CÔNG VIỆC")),
            "expected proper Unicode uppercase Vietnamese sidebar header, got: {all_texts:?}"
        );
        assert!(
            !all_texts
                .iter()
                .any(|t| t.contains("KHốI") || t.contains("LưU")),
            "mangled ASCII-uppercase Vietnamese diacritics found!"
        );

        // Unique nav-kind-{group}-{plural} key format (GUI-17)
        assert!(
            elements
                .iter()
                .any(|e| e.key.as_deref() == Some("nav-kind--pods")
                    || e.key.as_deref() == Some("nav-kind-apps-deployments")),
            "expected unique nav-kind-{{group}}-{{plural}} keys"
        );

        // AccessKit: every button element carries a non-empty accessible label, and glyph-only buttons
        // expose descriptive labels instead of raw Unicode symbols (GUI-21).
        let raw_glyphs = ["×", "−", "+", "«", "»", "⧉", "🗑"];
        let buttons: Vec<_> = elements.iter().filter(|e| e.role == "button").collect();
        assert!(buttons.len() >= 10, "expected >=10 buttons in shell tree");
        for btn in &buttons {
            let lbl = btn.label.as_deref().unwrap_or("").trim();
            assert!(
                !lbl.is_empty(),
                "interactive button {:?} (path={}) is missing accessible label",
                btn.key,
                btn.path
            );
            assert!(
                !raw_glyphs.contains(&lbl),
                "glyph-only button {:?} exposed raw symbol `{lbl}` instead of localized a11y label",
                btn.key
            );
        }

        // Verify hotbar-brand has button role and localized label
        let brand = elements
            .iter()
            .find(|e| e.key.as_deref() == Some("hotbar-brand"))
            .expect("hotbar-brand present");
        assert_eq!(brand.role, "button");
        assert!(brand.label.as_deref().is_some_and(|l| !l.trim().is_empty()));

        // 2. Verify GUI-03 Argo Sync targets gui.argo_sync_target strictly (never fabricating argocd/payments-app)
        let mut helm_state = build_mock_preview_state("helm_diff");
        helm_state.helm_sub_tab = clustivo_gui::state::HelmSubTab::GitOps;
        helm_state.argo_sync_dialog_open = true;
        helm_state.argo_sync_target = None;
        let mut rt_helm = Runtime::new(helm_state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_helm.frame(0.0);
        rt_helm.settle_all();
        rt_helm.frame(0.0);
        assert!(
            !rt_helm
                .elements()
                .iter()
                .filter_map(|e| e.text.as_deref())
                .any(|t| t.contains("payments-app")),
            "Argo sync dialog must never fabricate argocd/payments-app when target is None"
        );

        // 3. Verify GUI-22 Fleet unscanned score shows "—" (never fabricated 92% / 74%)
        let mut fleet_state = build_mock_preview_state("catalog_fleet");
        fleet_state.active_view = clustivo_gui::state::ActiveView::Fleet;
        for cs in fleet_state.clusters.values_mut() {
            cs.sanitizer_report = None;
        }
        let mut rt_fleet =
            Runtime::new(fleet_state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_fleet.frame(0.0);
        rt_fleet.settle_all();
        rt_fleet.frame(0.0);
        let fleet_els = rt_fleet.elements();
        let fleet_texts: Vec<&str> = fleet_els.iter().filter_map(|e| e.text.as_deref()).collect();
        assert!(
            fleet_texts.contains(&"—"),
            "expected unscanned fleet score to display `—`"
        );
        assert!(
            !fleet_texts.contains(&"92%") && !fleet_texts.contains(&"74%"),
            "fabricated Popeye scores 92%/74% must not appear on unscanned clusters"
        );

        // 4. Verify GUI-22 ConfigMap inspector hides Deployment/CronJob/Pod lifecycle card
        let mut cm_state = build_mock_preview_state("workloads-inspector");
        let cid = cm_state.active_cluster.clone().expect("active cluster");
        let cm_key = clustivo_types::ObjectKey {
            cluster_id: cid,
            kind: clustivo_types::ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                plural: "configmaps".to_owned(),
                short_names: vec!["cm".to_owned()],
                namespaced: true,
                category: clustivo_types::ResourceCategory::Config,
            },
            namespace: Some("default".to_owned()),
            name: "app-config".to_owned(),
            uid: clustivo_types::ResourceUid::new("cm:app-config"),
        };
        cm_state.inspector.key = Some(cm_key);
        cm_state.inspector.open = true;
        cm_state.inspector.tab = clustivo_gui::state::InspectorTab::Actions;
        let mut rt_cm = Runtime::new(cm_state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_cm.frame(0.0);
        rt_cm.settle_all();
        rt_cm.frame(0.0);
        assert!(
            !rt_cm
                .elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("inspector-lifecycle-card")),
            "ConfigMap inspector must not render workload lifecycle mutations card"
        );
    });
}

#[test]
fn wave1b_sidebar_above_fold_logs_modal_inspector_wide_modal_and_global_scope_audit() {
    run_on_large_stack(|| {
        // 1. Sidebar Phase 1+2 above-the-fold guarantee at BOTH 1280x800 and 960x620 (EN & VI):
        // Cluster Overview, Pods, Deployments, Services, Nodes ALL fit above the fold without scroll.
        for viewport in [(1280.0, 800.0), (960.0, 620.0)] {
            for lang in [clustivo_types::Language::En, clustivo_types::Language::Vi] {
                let mut state = build_mock_preview_state("workloads");
                state.config.language = lang;
                let mut rt = Runtime::new(state, view_gui, viewport, Env::new(true, 1.0));
                rt.frame(0.0);
                rt.settle_all();
                rt.frame(0.0);
                let els = rt.elements();
                let footer_y = els
                    .iter()
                    .find(|e| e.key.as_deref() == Some("sidebar-error-logs-footer"))
                    .expect("sidebar-error-logs-footer present")
                    .rect[1];
                for key in [
                    "nav-view-Pulse",
                    "nav-kind--pods",
                    "nav-kind-apps-deployments",
                    "nav-kind--services",
                    "nav-kind--nodes",
                ] {
                    let el = els
                        .iter()
                        .find(|e| e.key.as_deref() == Some(key))
                        .unwrap_or_else(|| {
                            panic!("missing sidebar key `{key}` at {viewport:?} {lang:?}")
                        });
                    let bottom_y = el.rect[1] + el.rect[3];
                    assert!(
                        bottom_y <= footer_y + 2.0,
                        "sidebar item `{key}` bottom ({bottom_y:.1}) overflows above-the-fold footer ({footer_y:.1}) at {viewport:?} {lang:?}"
                    );
                }
            }
        }

        // 2. Pop-Out Logs Modal mounts inside viewport with zero duplicate `logs-view` keys
        // (bottom dock displays lightweight placeholder while popped out).
        let mut logs_state = build_mock_preview_state("workloads");
        logs_state.bottom_dock_open = true;
        logs_state.bottom_dock_tab = clustivo_gui::state::BottomDockTab::Logs;
        logs_state.logs.presentation = clustivo_gui::LogsPresentationMode::Modal;
        let mut rt_logs = Runtime::new(logs_state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_logs.frame(0.0);
        rt_logs.settle_all();
        rt_logs.frame(0.0);
        let logs_els = rt_logs.elements();
        let logs_modal_el = logs_els
            .iter()
            .find(|e| e.key.as_deref() == Some("logs-modal"))
            .expect("logs-modal must be mounted when LogsPresentationMode::Modal");
        assert!(
            logs_modal_el.rect[2] >= 600.0 && logs_modal_el.rect[3] >= 400.0,
            "logs-modal must have explicit non-zero dimensions, got {:?}",
            logs_modal_el.rect
        );
        assert!(
            logs_els
                .iter()
                .any(|e| e.key.as_deref() == Some("logs-dock-popped-out-placeholder")),
            "bottom dock must render logs-dock-popped-out-placeholder when modal is open"
        );
        let logs_view_count = logs_els
            .iter()
            .filter(|e| e.key.as_deref() == Some("logs-dock-view"))
            .count();
        assert_eq!(
            logs_view_count, 1,
            "logs-dock-view must never duplicate across dock and pop-out modal"
        );
        let logs_input_count = logs_els
            .iter()
            .filter(|e| e.key.as_deref() == Some("logs-include-input"))
            .count();
        assert_eq!(
            logs_input_count, 1,
            "logs-include-input must never duplicate across dock and pop-out modal"
        );

        // 3. Inspector Wide Modal mounts cleanly with zero duplicate `inspector-drawer` keys
        let mut insp_state = build_mock_preview_state("workloads-inspector");
        insp_state.inspector.open = true;
        insp_state.inspector.presentation = clustivo_gui::InspectorPresentationMode::WideModal;
        let mut rt_insp = Runtime::new(insp_state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_insp.frame(0.0);
        rt_insp.settle_all();
        rt_insp.frame(0.0);
        let insp_els = rt_insp.elements();
        assert!(
            insp_els
                .iter()
                .any(|e| e.key.as_deref() == Some("inspector-wide-modal")),
            "inspector-wide-modal must be mounted when WideModal"
        );
        let drawer_count = insp_els
            .iter()
            .filter(|e| e.key.as_deref() == Some("inspector-drawer"))
            .count();
        assert_eq!(
            drawer_count, 1,
            "inspector-drawer must never duplicate across side drawer and wide modal"
        );

        // 4. Global Scope renders `hotbar-global-hub` & Global sidebar and hides cluster-only topbar controls;
        // status bar displays Daemon (PID N) vs Standalone cleanly.
        let mut global_state = build_mock_preview_state("catalog_fleet");
        global_state.active_view = clustivo_gui::state::ActiveView::Catalog;
        global_state.daemon_status.running = true;
        global_state.daemon_status.pid = Some(4242);
        let mut rt_global =
            Runtime::new(global_state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_global.frame(0.0);
        rt_global.settle_all();
        rt_global.frame(0.0);
        let global_els = rt_global.elements();
        assert!(
            global_els
                .iter()
                .any(|e| e.key.as_deref() == Some("hotbar-global-hub"))
        );
        assert!(
            global_els
                .iter()
                .any(|e| e.key.as_deref() == Some("sidebar-global-header"))
        );
        assert!(
            global_els
                .iter()
                .any(|e| e.key.as_deref() == Some("nav-view-Catalog"))
                && global_els
                    .iter()
                    .any(|e| e.key.as_deref() == Some("nav-view-Fleet"))
                && !global_els
                    .iter()
                    .any(|e| e.key.as_deref() == Some("nav-kind--pods")),
            "Global mode sidebar must display global fleet views and omit per-cluster kinds"
        );
        assert!(
            !global_els
                .iter()
                .any(|e| e.key.as_deref() == Some("toolbar-ns-selector")),
            "cluster-only namespace picker must hide in Global scope"
        );
        let status_texts: Vec<&str> = global_els
            .iter()
            .filter_map(|e| e.text.as_deref())
            .collect();
        assert!(
            status_texts.iter().any(|t| t.contains("Daemon (PID 4242)")),
            "status bar must display Daemon (PID 4242), got: {status_texts:?}"
        );
    });
}

#[test]
fn toolbar_pills_never_overlap_across_viewports_locales_and_inspector() {
    run_on_large_stack(|| {
        let dump_dir = std::env::var_os("CLUSTIVO_BRAND_DUMP_DIR").map(std::path::PathBuf::from);
        let leading_keys = [
            "header-version-pill",
            "header-prod-pill",
            "toolbar-break-glass-countdown-pill",
        ];
        let trailing_keys = [
            "header-new-manifest-btn",
            "header-namespace-btn",
            "header-error-zoom-btn",
            "header-ro-lock-btn",
            "header-palette-btn",
            "header-quick-prefs-btn",
        ];

        struct Case {
            tag: &'static str,
            scene: &'static str,
            viewport: (f32, f32),
            lang: clustivo_types::Language,
            theme: clustivo_types::ThemeKind,
            dark: bool,
            font_scale: f32,
            inspector_open: bool,
            break_glass: bool,
        }

        let cases = [
            Case {
                tag: "brand_pulse_1280_dark",
                scene: "pulse",
                viewport: (1280.0, 800.0),
                lang: clustivo_types::Language::En,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.0,
                inspector_open: false,
                break_glass: false,
            },
            Case {
                tag: "brand_pulse_1280_light",
                scene: "pulse",
                viewport: (1280.0, 800.0),
                lang: clustivo_types::Language::En,
                theme: clustivo_types::ThemeKind::StudioLight,
                dark: false,
                font_scale: 1.0,
                inspector_open: false,
                break_glass: false,
            },
            Case {
                tag: "brand_workloads_1280_inspector",
                scene: "workloads-inspector",
                viewport: (1280.0, 800.0),
                lang: clustivo_types::Language::En,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.0,
                inspector_open: true,
                break_glass: false,
            },
            Case {
                tag: "brand_pulse_960_dark",
                scene: "pulse",
                viewport: (960.0, 620.0),
                lang: clustivo_types::Language::En,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.0,
                inspector_open: false,
                break_glass: false,
            },
            Case {
                tag: "brand_pulse_960_scaled",
                scene: "pulse",
                viewport: (960.0, 620.0),
                lang: clustivo_types::Language::En,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.15,
                inspector_open: false,
                break_glass: false,
            },
            Case {
                tag: "brand_pulse_1280_vi",
                scene: "pulse",
                viewport: (1280.0, 800.0),
                lang: clustivo_types::Language::Vi,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.0,
                inspector_open: false,
                break_glass: false,
            },
            Case {
                tag: "brand_pulse_960_vi",
                scene: "pulse",
                viewport: (960.0, 620.0),
                lang: clustivo_types::Language::Vi,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.0,
                inspector_open: false,
                break_glass: false,
            },
            Case {
                tag: "brand_pulse_960_vi_scaled",
                scene: "pulse",
                viewport: (960.0, 620.0),
                lang: clustivo_types::Language::Vi,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.15,
                inspector_open: false,
                break_glass: false,
            },
            Case {
                tag: "brand_pulse_960_break_glass",
                scene: "pulse",
                viewport: (960.0, 620.0),
                lang: clustivo_types::Language::En,
                theme: clustivo_types::ThemeKind::Adaptive,
                dark: true,
                font_scale: 1.0,
                inspector_open: false,
                break_glass: true,
            },
        ];

        for c in cases {
            let mut state = build_mock_preview_state(c.scene);
            state.config.language = c.lang;
            state.config.theme = c.theme;
            state.config.ui_font_scale = c.font_scale;
            state.inspector.open = c.inspector_open;
            if c.break_glass {
                let cid = state.active_cluster.clone().expect("active cluster");
                let cluster_name = state.cluster_display_name(&cid);
                state
                    .break_glass_states
                    .push(clustivo_types::BreakGlassUnlockState {
                        cluster_id: cid,
                        cluster_name,
                        unlocked_at_epoch_ms: state.reference_now_ms.unwrap_or(0) - 60_000,
                        expires_at_epoch_ms: state.reference_now_ms.unwrap_or(0) + 540_000,
                        duration: clustivo_types::BreakGlassDuration::Minutes15,
                        reason: Some("Incident verification".to_owned()),
                    });
            }

            let mut rt = Runtime::new(state, view_gui, c.viewport, Env::new(c.dark, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let elements = rt.elements();
            let toolbar = elements
                .iter()
                .find(|e| e.key.as_deref() == Some("toolbar"))
                .unwrap_or_else(|| panic!("[{}] missing toolbar", c.tag));
            let tb_right = toolbar.rect[0] + toolbar.rect[2];

            let present_leading: Vec<(&str, [f32; 4])> = leading_keys
                .iter()
                .filter_map(|k| {
                    elements
                        .iter()
                        .find(|e| e.key.as_deref() == Some(*k))
                        .map(|e| (*k, e.rect))
                })
                .collect();
            let present_trailing: Vec<(&str, [f32; 4])> = trailing_keys
                .iter()
                .filter_map(|k| {
                    elements
                        .iter()
                        .find(|e| e.key.as_deref() == Some(*k))
                        .map(|e| (*k, e.rect))
                })
                .collect();

            for (lk, lr) in &present_leading {
                for (tk, tr_rect) in &present_trailing {
                    assert!(
                        lr[0] + lr[2] <= tr_rect[0] + 1.0,
                        "[{}] leading pill `{lk}` ({lr:?}) overlaps trailing `{tk}` ({tr_rect:?})",
                        c.tag
                    );
                }
            }
            for (tk, tr_rect) in &present_trailing {
                assert!(
                    tr_rect[0] + tr_rect[2] <= tb_right + 1.5,
                    "[{}] trailing `{tk}` ({tr_rect:?}) overflows toolbar right edge {tb_right:.1}",
                    c.tag
                );
            }

            if let Some(dir) = &dump_dir {
                let path = dir.join(format!("{}.png", c.tag));
                let (w, h) = render_runtime_png_cpu(&mut rt, &path).expect("render png");
                assert_eq!((w, h), (c.viewport.0 as u32, c.viewport.1 as u32));
            }
        }
    });
}

#[test]
fn vietnamese_sidebar_filter_matches_diacritic_and_ascii_queries() {
    run_on_large_stack(|| {
        for query in ["tổng quan", "TONG QUAN", "tong"] {
            let mut state = build_mock_preview_state("pulse");
            state.config.language = clustivo_types::Language::Vi;
            state.sidebar_filter_query = query.to_owned();
            state.widgets.sidebar_filter_edit.text = query.to_owned();
            let mut rt = Runtime::new(state, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            let els = rt.elements();
            assert!(
                els.iter()
                    .any(|e| e.key.as_deref() == Some("nav-view-Pulse")),
                "Vietnamese query `{query}` must match Tổng Quan Cụm (`nav-view-Pulse`)"
            );
        }
    });
}

#[test]
fn pods_table_captures_and_renders_cleanly_across_themes_and_narrow_pane() {
    run_on_large_stack(|| {
        let dump_dir = std::env::var_os("CLUSTIVO_PODS_DUMP_DIR").map(std::path::PathBuf::from);
        let prefix =
            std::env::var("CLUSTIVO_PODS_DUMP_PREFIX").unwrap_or_else(|_| "pods".to_owned());

        let base_cases = [
            (
                "1280_dark",
                (1280.0, 800.0),
                clustivo_types::ThemeKind::Adaptive,
                true,
                clustivo_types::ResourceKindRef::pod(),
                0usize,
                false,
            ),
            (
                "1280_light",
                (1280.0, 800.0),
                clustivo_types::ThemeKind::StudioLight,
                false,
                clustivo_types::ResourceKindRef::pod(),
                0usize,
                false,
            ),
            (
                "960_dark",
                (960.0, 620.0),
                clustivo_types::ThemeKind::Adaptive,
                true,
                clustivo_types::ResourceKindRef::pod(),
                0usize,
                false,
            ),
            (
                "multiselect_1280_dark",
                (1280.0, 800.0),
                clustivo_types::ThemeKind::Adaptive,
                true,
                clustivo_types::ResourceKindRef::pod(),
                3usize,
                false,
            ),
            (
                "bulk_confirm_modal",
                (1280.0, 800.0),
                clustivo_types::ThemeKind::Adaptive,
                true,
                clustivo_types::ResourceKindRef::pod(),
                3usize,
                true,
            ),
            (
                "deployments_multiselect_1280_dark",
                (1280.0, 800.0),
                clustivo_types::ThemeKind::Adaptive,
                true,
                clustivo_types::ResourceKindRef::deployment(),
                2usize,
                false,
            ),
        ];

        for (tag, viewport, theme, dark, kind, select_count, open_modal) in base_cases {
            let mut state = build_mock_preview_state("workloads");
            state.active_view = clustivo_gui::state::ActiveView::Workloads;
            state.active_kind = kind.clone();
            state.inspector.open = false;
            state.widgets.inspector_pane.set_open(false);
            state.config.theme = theme;
            state.config.global_read_only = false;
            // Unlock per-cluster read-only in test fixture for modal preview when requested
            if open_modal
                && let Some(cid) = state.active_cluster.clone()
                && let Some(ov) = state.config.cluster_overrides.get_mut(&cid)
            {
                ov.read_only = false;
            }
            if select_count > 0 {
                let keys: Vec<_> = state
                    .filtered_resources(state.reference_now_ms.unwrap_or(0))
                    .iter()
                    .take(select_count)
                    .map(|r| r.record.key.clone())
                    .collect();
                assert_eq!(keys.len(), select_count, "[{tag}] enough fixture rows");
                state.table_selected_keys = keys;
            }
            if open_modal {
                state
                    .request_bulk_table_action(clustivo_gui::state::BulkTableActionKind::Delete)
                    .expect("open bulk delete confirm modal");
            }

            let mut rt = Runtime::new(state, view_gui, viewport, Env::new(dark, 1.0));
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);

            let els = rt.elements();
            assert!(
                els.iter()
                    .any(|e| e.key.as_deref() == Some("clustivo-root")),
                "[{tag}] missing clustivo-root"
            );
            assert!(
                els.iter()
                    .any(|e| e.key.as_deref() == Some("table-select-all-checkbox")),
                "[{tag}] missing table-select-all-checkbox"
            );
            assert!(
                els.iter()
                    .any(|e| e.key.as_deref() == Some("table-stick-top-btn")),
                "[{tag}] missing table-stick-top-btn"
            );
            if select_count > 0 {
                assert!(
                    els.iter()
                        .any(|e| e.key.as_deref() == Some("table-bulk-action-bar")),
                    "[{tag}] missing table-bulk-action-bar"
                );
            }
            if kind.kind == "Deployment" && select_count > 0 {
                assert!(
                    els.iter()
                        .any(|e| e.key.as_deref() == Some("table-bulk-restart-btn")),
                    "[{tag}] missing table-bulk-restart-btn for Deployments"
                );
            }
            if open_modal {
                assert!(
                    els.iter()
                        .any(|e| e.key.as_deref() == Some("bulk-table-confirm-modal")),
                    "[{tag}] missing bulk-table-confirm-modal"
                );
            }

            if let Some(dir) = &dump_dir {
                let path = dir.join(format!("{prefix}_{tag}.png"));
                let (w, h) = render_runtime_png_cpu(&mut rt, &path).expect("render pods png");
                assert_eq!((w, h), (viewport.0 as u32, viewport.1 as u32));
            }
        }
    });
}

#[test]
fn phase2_tab_strip_autohide_quick_prefs_and_narrow_inspector_overlay() {
    run_on_large_stack(|| {
        // 1. Single-tab auto-hides `clustivo-workspace-tabs` (+30px vertical space),
        //    exposing compact `+` and Split buttons in the toolbar.
        let single_tab = build_mock_preview_state("workloads");
        assert_eq!(single_tab.workspace_tabs.len(), 1);
        let mut rt_single = Runtime::new(single_tab, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        rt_single.frame(0.0);
        rt_single.settle_all();
        rt_single.frame(0.0);
        let els_single = rt_single.elements();
        assert!(
            !els_single
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-workspace-tabs")),
            "single-tab mode must auto-hide clustivo-workspace-tabs"
        );
        assert!(
            els_single
                .iter()
                .any(|e| e.key.as_deref() == Some("workspace-new-tab-btn")),
            "compact workspace-new-tab-btn must remain accessible in toolbar"
        );
        assert!(
            els_single
                .iter()
                .any(|e| e.key.as_deref() == Some("workspace-split-pane-btn")),
            "compact workspace-split-pane-btn must remain accessible in toolbar"
        );

        // 2. Multi-tab (`tabs.len() > 1`) displays the full `clustivo-workspace-tabs` strip.
        let mut multi_tab = build_mock_preview_state("workloads");
        multi_tab.open_new_workspace_tab();
        assert!(multi_tab.workspace_tabs.len() > 1);
        let mut rt_multi = Runtime::new(multi_tab, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        rt_multi.frame(0.0);
        rt_multi.settle_all();
        rt_multi.frame(0.0);
        assert!(
            rt_multi
                .elements()
                .iter()
                .any(|e| e.key.as_deref() == Some("clustivo-workspace-tabs")),
            "multi-tab mode must show clustivo-workspace-tabs"
        );

        // 3. Quick Prefs popover opens/closes cleanly within narrow 960x620 viewport.
        let mut prefs_state = build_mock_preview_state("workloads");
        prefs_state.quick_prefs_open = true;
        let mut rt_prefs = Runtime::new(prefs_state, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        rt_prefs.frame(0.0);
        rt_prefs.settle_all();
        rt_prefs.frame(0.0);
        let prefs_els = rt_prefs.elements();
        let pop = prefs_els
            .iter()
            .find(|e| e.key.as_deref() == Some("quick-prefs-popover"))
            .expect("quick-prefs-popover must render when quick_prefs_open=true");
        assert!(
            pop.rect[0] >= 0.0
                && pop.rect[1] >= 0.0
                && pop.rect[0] + pop.rect[2] <= 961.0
                && pop.rect[1] + pop.rect[3] <= 621.0,
            "quick-prefs-popover out of 960x620 viewport: {:?}",
            pop.rect
        );
        assert!(
            prefs_els
                .iter()
                .any(|e| e.key.as_deref() == Some("quick-prefs-density-dense"))
        );

        // 4. Narrow pane (< 1080px, 960x620) renders Inspector as a 440px slide-over overlay
        //    with scrim backdrop so the table is never crushed.
        let mut narrow_insp = build_mock_preview_state("workloads-inspector");
        narrow_insp.inspector.open = true;
        narrow_insp.inspector.presentation =
            clustivo_gui::state::InspectorPresentationMode::SideDrawer;
        let mut rt_narrow =
            Runtime::new(narrow_insp, view_gui, (960.0, 620.0), Env::new(true, 1.0));
        rt_narrow.frame(0.0);
        rt_narrow.settle_all();
        rt_narrow.frame(0.0);
        let narrow_els = rt_narrow.elements();
        assert!(
            narrow_els
                .iter()
                .any(|e| e.key.as_deref() == Some("inspector-slideover-scrim")),
            "expected inspector-slideover-scrim at 960x620"
        );
        let overlay = narrow_els
            .iter()
            .find(|e| e.key.as_deref() == Some("inspector-slideover-overlay"))
            .expect("expected inspector-slideover-overlay at 960x620");
        assert!(
            overlay.rect[2] <= 442.0 && overlay.rect[0] + overlay.rect[2] <= 961.0,
            "inspector-slideover-overlay width out of bounds: {:?}",
            overlay.rect
        );

        // 5. Wide pane (>= 1080px, 1280x800) keeps docked SplitView inspector without overlay.
        let mut wide_insp = build_mock_preview_state("workloads-inspector");
        wide_insp.inspector.open = true;
        wide_insp.inspector.presentation =
            clustivo_gui::state::InspectorPresentationMode::SideDrawer;
        let mut rt_wide = Runtime::new(wide_insp, view_gui, (1280.0, 800.0), Env::new(true, 1.0));
        rt_wide.frame(0.0);
        rt_wide.settle_all();
        rt_wide.frame(0.0);
        let wide_els = rt_wide.elements();
        assert!(
            !wide_els
                .iter()
                .any(|e| e.key.as_deref() == Some("inspector-slideover-overlay")),
            "wide viewport (1280x800) must use docked SplitView, not slide-over overlay"
        );
    });
}

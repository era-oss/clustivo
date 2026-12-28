//! Tests for scope-aware admission webhook `kube-system` / critical-namespace exclusion auditing.

use std::collections::BTreeMap;

use clustivo_analysis::{
    DEFAULT_CRITICAL_NAMESPACES, analyze_webhook_objects_with_context, analyze_webhooks,
    analyze_webhooks_with_context, resolve_effective_critical_namespaces,
    summarize_webhooks_by_config,
};
use clustivo_types::{
    ClusterId, ClusterSnapshot, ResourceKindRef, ResourceRecord, ResourceUid, WebhookAuditContext,
    WebhookKind, WebhookObjectProbeStatus, WebhookResourceMeta, WebhookResourceObjectCount,
    WebhookRiskLevel, WebhookScopeClass,
};
use serde_json::{Value, json};

const NOW_MS: i64 = 1_750_000_000_000;

fn svc_and_eps(ns: &str, name: &str, ips: &[&str]) -> (Value, Value) {
    let svc = json!({
        "metadata": { "namespace": ns, "name": name },
        "spec": { "type": "ClusterIP" }
    });
    let endpoints: Vec<Value> = ips
        .iter()
        .map(|ip| json!({ "addresses": [ip], "conditions": { "ready": true } }))
        .collect();
    let eps = json!({
        "metadata": {
            "namespace": ns,
            "name": format!("{name}-slice"),
            "labels": { "kubernetes.io/service-name": name }
        },
        "endpoints": endpoints
    });
    (svc, eps)
}

fn insert_meta(
    ctx: &mut WebhookAuditContext,
    group: &str,
    version: &str,
    plural: &str,
    kind: &str,
    namespaced: bool,
) {
    ctx.resource_scopes.insert(
        format!("{group}/{plural}"),
        WebhookResourceMeta {
            group: group.to_owned(),
            version: version.to_owned(),
            plural: plural.to_owned(),
            kind: kind.to_owned(),
            namespaced,
        },
    );
}

fn insert_obj_count(
    ctx: &mut WebhookAuditContext,
    ns: &str,
    group: &str,
    plural: &str,
    kind: &str,
    status: WebhookObjectProbeStatus,
    count: usize,
) {
    ctx.existing_objects.insert(
        format!("{ns}|{group}/{plural}"),
        WebhookResourceObjectCount {
            kind: kind.to_owned(),
            status,
            count,
            detail: None,
        },
    );
}

#[test]
fn case1_fail_policy_core_pods_empty_selector_is_critical() {
    let cid = ClusterId::new("c1");
    let (svc, eps) = svc_and_eps("guard-system", "guard-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "pod-guard" },
        "webhooks": [{
            "name": "pods.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "guard-system", "name": "guard-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["pods"],
                "operations": ["CREATE"]
            }]
        }]
    });

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[wh],
        &[svc],
        &[eps],
        &[],
        &WebhookAuditContext::default(),
        NOW_MS,
    );
    assert_eq!(report.critical_count, 1);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.info_count, 0);
    assert_eq!(report.healthy_count, 0);
    assert_eq!(report.fail_policy_count, 1);
    assert_eq!(report.ignore_policy_count, 0);

    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Critical);
    assert_eq!(entry.scope_class, WebhookScopeClass::CriticalCoreWildcard);
    assert!(entry.scope_summary.contains("pods"));
    assert!(entry.remediation.contains("kube-system"));
    assert!(entry.remediation.contains("kube-node-lease"));
}

#[test]
fn case2_fail_policy_leases_empty_selector_is_critical() {
    let cid = ClusterId::new("c2");
    let (svc, eps) = svc_and_eps("lease-system", "lease-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "lease-guard" },
        "webhooks": [{
            "name": "leases.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "lease-system", "name": "lease-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["coordination.k8s.io"],
                "apiVersions": ["v1"],
                "resources": ["leases"],
                "operations": ["CREATE", "UPDATE"]
            }]
        }]
    });

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[wh],
        &[svc],
        &[eps],
        &[],
        &WebhookAuditContext::default(),
        NOW_MS,
    );
    assert_eq!(report.critical_count, 1);
    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Critical);
    assert_eq!(entry.scope_class, WebhookScopeClass::CriticalCoreWildcard);
    assert_eq!(entry.scope_summary, "Core: coordination.k8s.io/leases");
    assert!(entry.remediation.contains("kube-node-lease"));
}

#[test]
fn case3_fail_policy_crd_only_namespaced_empty_selector_is_warning() {
    let cid = ClusterId::new("c3");
    let (svc, eps) = svc_and_eps("crd-system", "crd-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "widget-validator" },
        "webhooks": [{
            "name": "widgets.example.com",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "crd-system", "name": "crd-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["example.com"],
                "apiVersions": ["v1"],
                "resources": ["widgets"],
                "operations": ["CREATE", "UPDATE"],
                "scope": "Namespaced"
            }]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "example.com", "v1", "widgets", "Widget", true);
    let report =
        analyze_webhook_objects_with_context(&cid, &[wh], &[svc], &[eps], &[], &ctx, NOW_MS);
    assert_eq!(report.critical_count, 0);
    assert_eq!(report.warning_count, 1);
    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Warning);
    assert_eq!(entry.scope_class, WebhookScopeClass::CrdOnlyNamespaced);
    assert_eq!(entry.rules[0].scope.as_deref(), Some("Namespaced"));
}

#[test]
fn case4_ignore_policy_core_secrets_empty_selector_is_warning() {
    let cid = ClusterId::new("c4");
    let (svc, eps) = svc_and_eps("sec-system", "sec-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "secret-auditor" },
        "webhooks": [{
            "name": "secrets.audit.io",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 5,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "sec-system", "name": "sec-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["secrets"],
                "operations": ["CREATE"]
            }]
        }]
    });

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[wh],
        &[svc],
        &[eps],
        &[],
        &WebhookAuditContext::default(),
        NOW_MS,
    );
    assert_eq!(report.critical_count, 0);
    assert_eq!(report.warning_count, 1);
    assert_eq!(report.ignore_policy_count, 1);
    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Warning);
    assert_eq!(entry.scope_class, WebhookScopeClass::CriticalCoreWildcard);
    assert!(entry.finding.contains("latency"));
}

#[test]
fn case5_ignore_policy_keda_mixed_crds_zero_ks_objects_is_info_with_cluster_note() {
    let cid = ClusterId::new("c5");
    let (svc, eps) = svc_and_eps("keda", "keda-admission-webhooks", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "keda-admission" },
        "webhooks": [{
            "name": "vscaledobject.kb.io",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 10,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "keda", "name": "keda-admission-webhooks", "port": 443 }
            },
            "rules": [
                {
                    "apiGroups": ["keda.sh"],
                    "apiVersions": ["v1alpha1"],
                    "resources": ["scaledobjects"],
                    "operations": ["CREATE", "UPDATE"]
                },
                {
                    "apiGroups": ["keda.sh"],
                    "apiVersions": ["v1alpha1"],
                    "resources": ["clustertriggerauthentications"],
                    "operations": ["CREATE", "UPDATE"]
                }
            ]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(
        &mut ctx,
        "keda.sh",
        "v1alpha1",
        "scaledobjects",
        "ScaledObject",
        true,
    );
    insert_meta(
        &mut ctx,
        "keda.sh",
        "v1alpha1",
        "clustertriggerauthentications",
        "ClusterTriggerAuthentication",
        false,
    );
    insert_obj_count(
        &mut ctx,
        "kube-system",
        "keda.sh",
        "scaledobjects",
        "ScaledObject",
        WebhookObjectProbeStatus::Counted,
        0,
    );

    let report =
        analyze_webhook_objects_with_context(&cid, &[wh], &[svc], &[eps], &[], &ctx, NOW_MS);
    assert_eq!(report.critical_count, 0);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.info_count, 1);

    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Info);
    assert_eq!(entry.scope_class, WebhookScopeClass::CrdOnlyMixed);
    assert!(
        entry
            .scope_summary
            .contains("keda.sh/scaledobjects (Namespaced)")
    );
    assert!(
        entry
            .scope_summary
            .contains("keda.sh/clustertriggerauthentications (Cluster)")
    );
    let note = entry
        .cluster_scoped_note
        .as_deref()
        .expect("cluster_scoped_note must be set for mixed CRDs");
    assert!(note.contains("clustertriggerauthentications"));
    assert!(note.contains("ignores namespaceSelector"));
    assert!(entry.remediation.contains("never cluster-scoped"));
    assert_eq!(
        entry
            .existing_objects_in_kube_system
            .as_ref()
            .map(|p| p.display_summary()),
        Some("0".to_owned())
    );
}

#[test]
fn case6_ignore_policy_vmservicescrape_with_5_objects_in_kube_system_refuses_exclusion() {
    let cid = ClusterId::new("c6");
    let (svc, eps) = svc_and_eps("monitoring", "vm-operator", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "vm-operator-webhook" },
        "webhooks": [{
            "name": "vvmservicescrape.kb.io",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 10,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "monitoring", "name": "vm-operator", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["operator.victoriametrics.com"],
                "apiVersions": ["v1beta1"],
                "resources": ["vmservicescrapes"],
                "operations": ["CREATE", "UPDATE"]
            }]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(
        &mut ctx,
        "operator.victoriametrics.com",
        "v1beta1",
        "vmservicescrapes",
        "VMServiceScrape",
        true,
    );
    insert_obj_count(
        &mut ctx,
        "kube-system",
        "operator.victoriametrics.com",
        "vmservicescrapes",
        "VMServiceScrape",
        WebhookObjectProbeStatus::Counted,
        5,
    );

    let report =
        analyze_webhook_objects_with_context(&cid, &[wh], &[svc], &[eps], &[], &ctx, NOW_MS);
    assert_eq!(report.info_count, 1);
    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Info);
    assert_eq!(entry.scope_class, WebhookScopeClass::CrdOnlyNamespaced);
    assert!(
        entry.remediation.contains("Do NOT exclude `kube-system`"),
        "unexpected remediation: {}",
        entry.remediation
    );
    assert!(
        entry
            .remediation
            .contains("5 existing `VMServiceScrape` resources live in `kube-system`"),
        "unexpected remediation: {}",
        entry.remediation
    );
    assert!(entry.remediation.contains("silently bypass validation"));
    assert!(
        !entry.remediation.contains("NotIn"),
        "must not emit bogus NotIn exclusion when kube-system has existing objects: {}",
        entry.remediation
    );
    assert!(
        !entry.remediation.contains("kube-node-lease"),
        "CRD-only webhook must not recommend excluding kube-node-lease: {}",
        entry.remediation
    );
    assert_eq!(
        entry
            .existing_objects_in_kube_system
            .as_ref()
            .map(|p| p.display_summary()),
        Some("5 (VMServiceScrape: 5)".to_owned())
    );
}

#[test]
fn case7_ignore_policy_medik8s_two_endpoints_no_hang_note_and_protects_operators_ns() {
    let cid = ClusterId::new("c7");
    let (svc, eps) = svc_and_eps(
        "operators",
        "self-node-remediation-webhook",
        &["10.0.0.1", "10.0.0.2"],
    );
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "snr-webhook" },
        "webhooks": [{
            "name": "vsnr.kb.io",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 10,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "operators", "name": "self-node-remediation-webhook", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["self-node-remediation.medik8s.io"],
                "apiVersions": ["v1alpha1"],
                "resources": ["selfnoderemediations"],
                "operations": ["CREATE", "UPDATE"]
            }]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    ctx.critical_namespaces.push("operators".to_owned());
    insert_meta(
        &mut ctx,
        "self-node-remediation.medik8s.io",
        "v1alpha1",
        "selfnoderemediations",
        "SelfNodeRemediation",
        true,
    );
    insert_obj_count(
        &mut ctx,
        "kube-system",
        "self-node-remediation.medik8s.io",
        "selfnoderemediations",
        "SelfNodeRemediation",
        WebhookObjectProbeStatus::Counted,
        0,
    );

    let report =
        analyze_webhook_objects_with_context(&cid, &[wh], &[svc], &[eps], &[], &ctx, NOW_MS);
    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Info);
    assert_eq!(entry.ready_endpoints, 2);
    assert!(
        !entry.finding.contains("ready endpoint(s)"),
        "must not append hang-latency note when ready_endpoints == 2: {}",
        entry.finding
    );
    assert!(
        !entry.remediation.contains("\"operators\""),
        "must never recommend excluding operators namespace: {}",
        entry.remediation
    );
    assert!(
        !entry.finding.contains("kube-node-lease"),
        "CRD-only webhook must not flag kube-node-lease: {}",
        entry.finding
    );
    assert!(
        !entry.remediation.contains("kube-node-lease"),
        "CRD-only webhook must not recommend excluding kube-node-lease: {}",
        entry.remediation
    );
}

#[test]
fn case8_fail_policy_core_excluding_kube_system_and_kube_node_lease_is_healthy() {
    let cid = ClusterId::new("c8");
    let (svc, eps) = svc_and_eps("guard-system", "guard-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "core-excluded" },
        "webhooks": [{
            "name": "core.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {
                "matchExpressions": [{
                    "key": "kubernetes.io/metadata.name",
                    "operator": "NotIn",
                    "values": ["kube-system", "kube-node-lease"]
                }]
            },
            "clientConfig": {
                "service": { "namespace": "guard-system", "name": "guard-svc", "port": 443 }
            },
            "rules": [
                {
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods", "secrets"],
                    "operations": ["CREATE"]
                },
                {
                    "apiGroups": ["coordination.k8s.io"],
                    "apiVersions": ["v1"],
                    "resources": ["leases"],
                    "operations": ["UPDATE"]
                }
            ]
        }]
    });

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[wh],
        &[svc],
        &[eps],
        &[],
        &WebhookAuditContext::default(),
        NOW_MS,
    );
    assert_eq!(report.critical_count, 0);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.info_count, 0);
    assert_eq!(report.healthy_count, 1);
    assert_eq!(report.entries[0].risk, WebhookRiskLevel::Healthy);
}

#[test]
fn case9_scope_star_with_specific_crd_is_not_wildcard() {
    let cid = ClusterId::new("c9");
    let (svc, eps) = svc_and_eps("ex-system", "ex-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "widgets-scope-star" },
        "webhooks": [{
            "name": "widgets.example.com",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 5,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "ex-system", "name": "ex-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["example.com"],
                "apiVersions": ["v1"],
                "resources": ["widgets"],
                "operations": ["CREATE"],
                "scope": "*"
            }]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "example.com", "v1", "widgets", "Widget", true);
    let report =
        analyze_webhook_objects_with_context(&cid, &[wh], &[svc], &[eps], &[], &ctx, NOW_MS);
    let entry = &report.entries[0];
    assert_eq!(entry.scope_class, WebhookScopeClass::CrdOnlyNamespaced);
    assert_eq!(entry.risk, WebhookRiskLevel::Info);
    assert_eq!(entry.rules[0].scope.as_deref(), Some("*"));
    assert!(!entry.finding.contains("Wildcard"));
}

#[test]
fn cluster_scoped_crd_only_is_healthy_and_never_recommends_namespace_selector() {
    let cid = ClusterId::new("cs");
    let (svc, eps) = svc_and_eps("ex-system", "ex-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "global-policy-webhook" },
        "webhooks": [{
            "name": "globalpolicies.example.com",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "clientConfig": {
                "service": { "namespace": "ex-system", "name": "ex-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["example.com"],
                "apiVersions": ["v1"],
                "resources": ["globalpolicies"],
                "operations": ["CREATE"]
            }]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(
        &mut ctx,
        "example.com",
        "v1",
        "globalpolicies",
        "GlobalPolicy",
        false,
    );
    let report =
        analyze_webhook_objects_with_context(&cid, &[wh], &[svc], &[eps], &[], &ctx, NOW_MS);
    let entry = &report.entries[0];
    assert_eq!(entry.risk, WebhookRiskLevel::Healthy);
    assert_eq!(entry.scope_class, WebhookScopeClass::CrdOnlyClusterScoped);
    assert!(entry.cluster_scoped_note.is_some());
    assert!(entry.remediation.is_empty());
    assert_eq!(
        entry
            .existing_objects_in_kube_system
            .as_ref()
            .map(|p| p.status),
        Some(WebhookObjectProbeStatus::NotApplicable)
    );
}

#[test]
fn mutating_webhook_custom_ks_label_object_selector_helm_hint_and_hang_note() {
    let cid = ClusterId::new("extra");
    let (svc_ok, eps_ok) = svc_and_eps("m-system", "m-svc-ok", &["10.0.0.1", "10.0.0.2"]);
    let (svc_one, eps_one) = svc_and_eps("m-system", "m-svc-one", &["10.0.0.9"]);

    let wh_custom_excluded = json!({
        "kind": "MutatingWebhookConfiguration",
        "metadata": { "name": "mutator-custom-label" },
        "webhooks": [{
            "name": "mutate-custom.example.com",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {
                "matchExpressions": [{
                    "key": "cluster-role",
                    "operator": "NotIn",
                    "values": ["system-critical"]
                }]
            },
            "objectSelector": {
                "matchLabels": { "inject": "yes" }
            },
            "clientConfig": {
                "service": { "namespace": "m-system", "name": "m-svc-ok", "port": 443 }
            },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["pods"],
                "operations": ["CREATE"]
            }]
        }]
    });

    let wh_helm_single_ep = json!({
        "kind": "MutatingWebhookConfiguration",
        "metadata": {
            "name": "mutator-helm-single",
            "labels": {
                "app.kubernetes.io/managed-by": "Helm",
                "helm.sh/chart": "acme-1.2.3"
            },
            "annotations": {
                "meta.helm.sh/release-name": "acme"
            }
        },
        "webhooks": [{
            "name": "mutate-widget.example.com",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 10,
            "namespaceSelector": {},
            "objectSelector": {
                "matchExpressions": [{
                    "key": "skip",
                    "operator": "DoesNotExist"
                }]
            },
            "clientConfig": {
                "service": { "namespace": "m-system", "name": "m-svc-one", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["example.com"],
                "apiVersions": ["v1"],
                "resources": ["widgets"],
                "operations": ["CREATE"]
            }]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "example.com", "v1", "widgets", "Widget", true);
    let mut ks_labels = BTreeMap::new();
    ks_labels.insert("cluster-role".to_owned(), "system-critical".to_owned());
    ctx.namespace_labels
        .insert("kube-system".to_owned(), ks_labels);
    let mut lease_labels = BTreeMap::new();
    lease_labels.insert("cluster-role".to_owned(), "system-critical".to_owned());
    ctx.namespace_labels
        .insert("kube-node-lease".to_owned(), lease_labels);
    insert_obj_count(
        &mut ctx,
        "kube-system",
        "example.com",
        "widgets",
        "Widget",
        WebhookObjectProbeStatus::SkippedNoPermission,
        0,
    );

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[wh_custom_excluded, wh_helm_single_ep],
        &[svc_ok, svc_one],
        &[eps_ok, eps_one],
        &[],
        &ctx,
        NOW_MS,
    );
    assert_eq!(report.critical_count, 0);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.info_count, 1);
    assert_eq!(report.healthy_count, 1);

    // Verbosity filtering & summary line.
    assert_eq!(report.visible_entries(false).len(), 1);
    assert_eq!(report.visible_entries(true).len(), 2);
    assert_eq!(
        report.summary_line(),
        "CRITICAL: 0 | WARNING: 0 | INFO: 1 | PASS: 1 (Fail: 1 / Ignore: 1)"
    );

    let by_cfg = summarize_webhooks_by_config(&report);
    assert_eq!(by_cfg.get("mutator-custom-label"), Some(&(0, 0, 1)));
    assert_eq!(by_cfg.get("mutator-helm-single"), Some(&(0, 0, 1)));

    let custom_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "mutator-custom-label")
        .expect("custom entry");
    assert_eq!(custom_entry.kind, WebhookKind::MutatingWebhookConfiguration);
    assert_eq!(custom_entry.risk, WebhookRiskLevel::Healthy);
    assert_eq!(
        custom_entry.object_selector_summary.as_deref(),
        Some("inject=yes")
    );

    let helm_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "mutator-helm-single")
        .expect("helm entry");
    assert_eq!(helm_entry.risk, WebhookRiskLevel::Info);
    assert_eq!(
        helm_entry.managed_by_hint.as_deref(),
        Some("Helm (release: acme)")
    );
    assert_eq!(
        helm_entry.object_selector_summary.as_deref(),
        Some("skip DoesNotExist")
    );
    assert!(helm_entry.finding.contains("Only 1 ready endpoint(s)"));
    assert!(helm_entry.remediation.contains("skipped/no-permission"));
    assert!(helm_entry.remediation.contains("postRenderers"));
    assert!(helm_entry.remediation.contains("Kustomize"));
}

#[test]
fn resolve_critical_namespaces_preserves_defaults_and_analyze_webhooks_populates_context() {
    let merged = resolve_effective_critical_namespaces(&[
        "  ".to_owned(),
        "kube-system".to_owned(),
        "custom-infra".to_owned(),
        "custom-infra".to_owned(),
    ]);
    assert_eq!(
        DEFAULT_CRITICAL_NAMESPACES,
        &["kube-system", "kube-node-lease"]
    );
    assert_eq!(
        merged,
        vec!["kube-system", "kube-node-lease", "custom-infra"]
    );

    let mut snap = ClusterSnapshot {
        cluster_id: ClusterId::new("snap-ctx"),
        ..ClusterSnapshot::default()
    };
    let vm_kind = ResourceKindRef {
        group: "operator.victoriametrics.com".to_owned(),
        version: "v1beta1".to_owned(),
        kind: "VMServiceScrape".to_owned(),
        plural: "vmservicescrapes".to_owned(),
        namespaced: true,
        ..ResourceKindRef::default()
    };
    snap.discovered_kinds.push(vm_kind.clone());
    snap.kind_records_mut(vm_kind.canonical_key())
        .push(ResourceRecord {
            key: clustivo_types::ObjectKey {
                cluster_id: ClusterId::new("snap-ctx"),
                kind: vm_kind,
                namespace: Some("kube-system".to_owned()),
                name: "coredns-scrape".to_owned(),
                uid: ResourceUid::new("vm-1"),
            },
            ..ResourceRecord::default()
        });

    let wh_kind = ResourceKindRef {
        group: "admissionregistration.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "ValidatingWebhookConfiguration".to_owned(),
        plural: "validatingwebhookconfigurations".to_owned(),
        namespaced: false,
        ..ResourceKindRef::default()
    };
    snap.kind_records_mut(wh_kind.canonical_key())
        .push(ResourceRecord {
            key: clustivo_types::ObjectKey {
                cluster_id: ClusterId::new("snap-ctx"),
                kind: wh_kind,
                namespace: None,
                name: "vm-webhook".to_owned(),
                uid: ResourceUid::new("wh-1"),
            },
            summary_json: Some(std::sync::Arc::new(json!({
                "webhooks": [{
                    "name": "vvmservicescrape.kb.io",
                    "failurePolicy": "Ignore",
                    "timeoutSeconds": 5,
                    "rules": [{
                        "apiGroups": ["operator.victoriametrics.com"],
                        "apiVersions": ["v1beta1"],
                        "resources": ["vmservicescrapes"],
                        "operations": ["CREATE"]
                    }]
                }]
            }))),
            ..ResourceRecord::default()
        });

    let report = analyze_webhooks(&snap, NOW_MS);
    assert_eq!(report.info_count, 1);
    assert!(
        report.entries[0]
            .remediation
            .contains("1 existing `VMServiceScrape` resources live in `kube-system`")
    );

    // Also exercise explicit analyze_webhooks_with_context directly.
    let mut custom_ctx = WebhookAuditContext::default();
    custom_ctx
        .critical_namespaces
        .push("platform-core".to_owned());
    let report_ctx = analyze_webhooks_with_context(&snap, &custom_ctx, NOW_MS);
    assert!(report_ctx.entries[0].finding.contains("platform-core"));
}

#[test]
fn url_and_external_name_ignore_crd_webhooks_skip_hang_latency_note() {
    let cid = ClusterId::new("url-ext");
    let wh_url = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "url-crd-webhook" },
        "webhooks": [{
            "name": "url.example.com",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 10,
            "namespaceSelector": {},
            "clientConfig": {
                "url": "https://webhook.external.example/validate"
            },
            "rules": [{
                "apiGroups": ["example.com"],
                "apiVersions": ["v1"],
                "resources": ["widgets"],
                "operations": ["CREATE"]
            }]
        }]
    });
    let wh_ext = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "ext-crd-webhook" },
        "webhooks": [{
            "name": "ext.example.com",
            "failurePolicy": "Ignore",
            "timeoutSeconds": 10,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "default", "name": "ext-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": ["example.com"],
                "apiVersions": ["v1"],
                "resources": ["widgets"],
                "operations": ["CREATE"]
            }]
        }]
    });
    let svc_ext = json!({
        "metadata": { "namespace": "default", "name": "ext-svc" },
        "spec": { "type": "ExternalName", "externalName": "webhook.external.example" }
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "example.com", "v1", "widgets", "Widget", true);
    let report = analyze_webhook_objects_with_context(
        &cid,
        &[wh_url, wh_ext],
        &[svc_ext],
        &[],
        &[],
        &ctx,
        NOW_MS,
    );
    assert_eq!(report.info_count, 2);
    for entry in &report.entries {
        assert!(
            !entry.finding.contains("ready endpoint(s)"),
            "URL/ExternalName webhook {} must not emit hang-latency note: {}",
            entry.config_name,
            entry.finding
        );
    }
}

#[test]
fn cluster_scoped_only_core_nodes_sets_note_and_skips_namespace_selector() {
    let cid = ClusterId::new("core-cluster");
    let (svc, eps) = svc_and_eps("node-guard", "node-guard-svc", &["10.0.0.1", "10.0.0.2"]);
    let wh_nodes = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "nodes-only-webhook" },
        "webhooks": [{
            "name": "nodes.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "clientConfig": {
                "service": { "namespace": "node-guard", "name": "node-guard-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["nodes"],
                "operations": ["UPDATE"],
                "scope": "Cluster"
            }]
        }]
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "", "v1", "nodes", "Node", false);
    let report =
        analyze_webhook_objects_with_context(&cid, &[wh_nodes], &[svc], &[eps], &[], &ctx, NOW_MS);
    assert_eq!(report.entries.len(), 1);
    let entry = &report.entries[0];
    assert_eq!(entry.scope_class, WebhookScopeClass::CriticalCoreWildcard);
    assert_eq!(entry.risk, WebhookRiskLevel::Healthy);
    assert!(
        entry
            .cluster_scoped_note
            .as_deref()
            .is_some_and(|n| n.contains("ignores namespaceSelector")),
        "expected cluster_scoped_note, got {:?}",
        entry.cluster_scoped_note
    );
    assert!(
        !entry.remediation.contains("namespaceSelector"),
        "must not recommend namespaceSelector for cluster-scoped-only core resource: {}",
        entry.remediation
    );
}

#[test]
fn namespace_tier_guard_vap_is_not_false_positive_warning() {
    let cid = ClusterId::new("passiontech-k0s-nonprod");
    let vap = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {
            "name": "namespace-tier-guard",
            "labels": {
                "kustomize.toolkit.fluxcd.io/name": "policies",
                "kustomize.toolkit.fluxcd.io/namespace": "flux-system"
            }
        },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["namespaces"],
                    "operations": ["CREATE", "UPDATE"],
                    "scope": "Cluster"
                }]
            },
            "matchConditions": [{
                "name": "exclude-deleting",
                "expression": "!has(object.metadata.deletionTimestamp)"
            }],
            "validations": [
                {
                    "expression": "request.operation != 'CREATE' || object.metadata.name in ['default', 'kube-system', 'kube-public', 'kube-node-lease', 'flux-system']"
                },
                {
                    "expression": "request.operation != 'UPDATE' || true"
                }
            ]
        },
        "status": {
            "typeChecking": {}
        }
    });
    let binding = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {
            "name": "namespace-tier-guard"
        },
        "spec": {
            "policyName": "namespace-tier-guard",
            "validationActions": ["Deny", "Audit"],
            "matchResources": {}
        }
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "", "v1", "namespaces", "Namespace", false);
    let report =
        analyze_webhook_objects_with_context(&cid, &[vap, binding], &[], &[], &[], &ctx, NOW_MS);
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.critical_count, 0);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.info_count, 1);
    assert_eq!(report.webhook_fail_count, 0);
    assert_eq!(report.policy_fail_count, 1);
    assert_eq!(
        report.summary_line(),
        "CRITICAL: 0 | WARNING: 0 | INFO: 1 | PASS: 0 (Webhook Fail: 0 / Policy Fail: 1 / Ignore: 0)"
    );

    let entry = &report.entries[0];
    assert_eq!(entry.kind, WebhookKind::ValidatingAdmissionPolicy);
    assert_eq!(entry.risk, WebhookRiskLevel::Info);
    assert_eq!(
        entry.scope_summary,
        "core/v1 namespaces [CREATE, UPDATE] (Cluster)"
    );
    assert!(!entry.scope_summary.contains("Wildcard"));
    assert!(
        entry
            .match_conditions_summary
            .as_deref()
            .is_some_and(|s| s.contains("!has(object.metadata.deletionTimestamp)")),
        "expected match_conditions_summary, got {:?}",
        entry.match_conditions_summary
    );
    assert_eq!(
        entry.validation_actions_summary.as_deref(),
        Some("Deny, Audit")
    );
    assert!(
        entry.existing_objects_in_kube_system.is_none(),
        "namespace objects do not live inside kube-system"
    );
    assert_eq!(
        entry.managed_by_hint.as_deref(),
        Some("Flux (Kustomization: flux-system/policies)")
    );
    assert!(
        entry.remediation.contains("Flux Kustomization") && entry.remediation.contains("Kustomize"),
        "expected Flux Kustomization guidance, got: {}",
        entry.remediation
    );
    assert!(
        !entry.remediation.contains("Helm postRenderers"),
        "plain Flux Kustomization must NOT suggest Helm postRenderers: {}",
        entry.remediation
    );
    assert!(
        entry
            .remediation
            .contains("Do NOT blindly add namespaceSelector NotIn"),
        "must warn against blindly excluding kube-system/kube-node-lease on Namespace UPDATE guard: {}",
        entry.remediation
    );
}

#[test]
fn vap_audit_only_binding_downgrades_severity_and_typechecking_warns() {
    let cid = ClusterId::new("vap-edge-cases");
    let vap_audit_only = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": "audit-only-pods" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods"],
                    "operations": ["CREATE"],
                    "scope": "Namespaced"
                }]
            },
            "validations": [{ "expression": "true" }]
        }
    });
    let binding_audit_only = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "audit-only-pods" },
        "spec": {
            "policyName": "audit-only-pods",
            "validationActions": ["Audit", "Warn"],
            "matchResources": {}
        }
    });
    let vap_typecheck_warn = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {
            "name": "bad-cel-policy",
            "labels": {
                "helm.toolkit.fluxcd.io/name": "platform-policies",
                "helm.toolkit.fluxcd.io/namespace": "flux-system"
            }
        },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["example.com"],
                    "apiVersions": ["v1"],
                    "resources": ["widgets"],
                    "operations": ["CREATE"],
                    "scope": "Namespaced"
                }]
            },
            "validations": [{ "expression": "object.spec.missingField == 1" }]
        },
        "status": {
            "typeChecking": {
                "expressionWarnings": [{
                    "fieldRef": "spec.validations[0].expression",
                    "warning": "undefined field 'missingField'"
                }]
            }
        }
    });

    let binding_typecheck_warn = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "bad-cel-policy" },
        "spec": {
            "policyName": "bad-cel-policy",
            "matchResources": {}
        }
    });

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[
            vap_audit_only,
            binding_audit_only,
            vap_typecheck_warn,
            binding_typecheck_warn,
        ],
        &[],
        &[],
        &[],
        &WebhookAuditContext::default(),
        NOW_MS,
    );
    let audit_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "audit-only-pods")
        .expect("audit-only entry");
    assert_eq!(audit_entry.risk, WebhookRiskLevel::Info);
    assert_eq!(
        audit_entry.validation_actions_summary.as_deref(),
        Some("Audit, Warn")
    );

    let tc_entry = report
        .entries
        .iter()
        .find(|e| e.config_name == "bad-cel-policy")
        .expect("typecheck entry");
    assert_eq!(tc_entry.risk, WebhookRiskLevel::Warning);
    assert!(tc_entry.finding.contains("typeChecking"));
    assert_eq!(
        tc_entry.managed_by_hint.as_deref(),
        Some("Flux (HelmRelease: flux-system/platform-policies)")
    );
    assert!(tc_entry.remediation.contains("Helm values / postRenderers"));
}

#[test]
fn map_ns_only_typechecking_flux_precedence_and_param_ref_checks() {
    let cid = ClusterId::new("map-review");
    let map_ns_only = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": {
            "name": "map-ns-labeler",
            "labels": {
                // Flux HelmRelease alongside standard Helm labels: Flux must win!
                "helm.toolkit.fluxcd.io/name": "ns-policies",
                "helm.toolkit.fluxcd.io/namespace": "flux-system",
                "app.kubernetes.io/managed-by": "Helm",
                "helm.sh/chart": "ns-policies-1.0.0"
            },
            "annotations": {
                "meta.helm.sh/release-name": "ns-policies"
            }
        },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["*"],
                    "resources": ["namespaces"],
                    "operations": ["CREATE", "UPDATE"],
                    "scope": "Cluster"
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": { "expression": "Object{}" }
            }]
        }
    });
    let map_bad_param_and_tc = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": {
            "name": "map-param-tc",
            "labels": {
                // Whitespace-only Flux namespace must not produce "Flux (Kustomization: /name)".
                "kustomize.toolkit.fluxcd.io/name": "platform",
                "kustomize.toolkit.fluxcd.io/namespace": "   "
            }
        },
        "spec": {
            "failurePolicy": "Fail",
            "paramKind": { "apiVersion": "example.com/v1", "kind": "Config" },
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["example.com"],
                    "apiVersions": ["v1"],
                    "resources": ["widgets"],
                    "operations": ["CREATE"],
                    "scope": "Namespaced"
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": { "expression": "Object{}" }
            }]
        },
        "status": {
            "typeChecking": {
                "expressionWarnings": [{
                    "fieldRef": "spec.mutations[0].applyConfiguration.expression",
                    "warning": "type mismatch in mutation"
                }]
            }
        }
    });
    let mapb_missing_param = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicyBinding",
        "metadata": { "name": "map-param-tc-binding" },
        "spec": {
            "policyName": "map-param-tc"
        }
    });
    let map_empty_flux_fallback_helm = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": {
            "name": "map-empty-flux",
            "labels": {
                "helm.toolkit.fluxcd.io/name": "",
                "helm.toolkit.fluxcd.io/namespace": "flux-system",
                "app.kubernetes.io/managed-by": "Helm",
                "helm.sh/chart": "fallback-0.1.0"
            },
            "annotations": {
                "meta.helm.sh/release-name": "   "
            }
        },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["example.com"],
                    "apiVersions": ["v1"],
                    "resources": ["widgets"],
                    "operations": ["CREATE"]
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": { "expression": "Object{}" }
            }]
        }
    });
    let map_core_literal_not_ns_only = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": { "name": "map-core-literal" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["core"],
                    "apiVersions": ["v1"],
                    "resources": ["namespaces"],
                    "operations": ["UPDATE"]
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": { "expression": "Object{}" }
            }]
        }
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "", "v1", "namespaces", "Namespace", false);
    insert_meta(&mut ctx, "example.com", "v1", "widgets", "Widget", true);
    let report = analyze_webhook_objects_with_context(
        &cid,
        &[
            map_ns_only,
            map_bad_param_and_tc,
            mapb_missing_param,
            map_empty_flux_fallback_helm,
            map_core_literal_not_ns_only,
        ],
        &[],
        &[],
        &[],
        &ctx,
        NOW_MS,
    );
    let by_name = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.config_name == name)
            .unwrap_or_else(|| panic!("missing entry {name}"))
    };

    let ns_entry = by_name("map-ns-labeler");
    assert_eq!(ns_entry.risk, WebhookRiskLevel::Info);
    assert!(ns_entry.existing_objects_in_kube_system.is_none());
    assert!(
        ns_entry
            .cluster_scoped_note
            .as_deref()
            .is_some_and(|n| n.contains("Namespace object's own labels"))
    );
    assert_eq!(
        ns_entry.managed_by_hint.as_deref(),
        Some("Flux (HelmRelease: flux-system/ns-policies)")
    );

    let tc_entry = by_name("map-param-tc");
    assert_eq!(tc_entry.risk, WebhookRiskLevel::Warning);
    assert!(tc_entry.finding.contains("typeChecking"));
    assert!(tc_entry.finding.contains("spec.paramRef"));
    assert_eq!(
        tc_entry.managed_by_hint.as_deref(),
        Some("Flux (Kustomization: platform)")
    );

    let mapb_entry = by_name("map-param-tc-binding");
    assert_eq!(mapb_entry.risk, WebhookRiskLevel::Warning);
    assert!(mapb_entry.finding.contains("spec.paramRef"));

    let empty_flux = by_name("map-empty-flux");
    assert_eq!(
        empty_flux.managed_by_hint.as_deref(),
        Some("Helm (chart: fallback-0.1.0)")
    );

    let core_lit = by_name("map-core-literal");
    assert!(
        !core_lit.finding.contains("targets only Namespace objects"),
        "\"core\" is not Kubernetes' core API group (must be \"\"): {}",
        core_lit.finding
    );
}

#[test]
fn mapb_ns_only_and_non_sensitive_crd_do_not_false_positive_warn() {
    let cid = ClusterId::new("mapb-review");
    let map_ns = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": { "name": "map-ns" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["namespaces"],
                    "operations": ["UPDATE"],
                    "scope": "Cluster"
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": { "expression": "Object{}" }
            }]
        }
    });
    let mapb_ns = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicyBinding",
        "metadata": { "name": "map-ns-binding" },
        "spec": {
            "policyName": "map-ns"
        }
    });
    let map_widgets = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": { "name": "map-widgets" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["example.com"],
                    "apiVersions": ["v1"],
                    "resources": ["widgets"],
                    "operations": ["CREATE"],
                    "scope": "Namespaced"
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": { "expression": "Object{}" }
            }]
        }
    });
    let mapb_widgets = json!({
        "apiVersion": "admissionregistration.k8s.io/v1alpha1",
        "kind": "MutatingAdmissionPolicyBinding",
        "metadata": { "name": "map-widgets-binding" },
        "spec": {
            "policyName": "map-widgets"
        }
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "", "v1", "namespaces", "Namespace", false);
    insert_meta(&mut ctx, "example.com", "v1", "widgets", "Widget", true);
    let report = analyze_webhook_objects_with_context(
        &cid,
        &[map_ns, mapb_ns, map_widgets, mapb_widgets],
        &[],
        &[],
        &[],
        &ctx,
        NOW_MS,
    );
    let by_name = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.config_name == name)
            .unwrap_or_else(|| panic!("missing entry {name}"))
    };

    let ns_b = by_name("map-ns-binding");
    assert_eq!(ns_b.risk, WebhookRiskLevel::Info);
    assert!(ns_b.existing_objects_in_kube_system.is_none());
    assert!(ns_b.cluster_scoped_note.is_some());
    assert_eq!(ns_b.scope_summary, "core/v1 namespaces [UPDATE] (Cluster)");
    assert!(
        ns_b.remediation
            .contains("Do NOT blindly add namespaceSelector NotIn")
    );

    let widgets_b = by_name("map-widgets-binding");
    assert_eq!(
        widgets_b.risk,
        WebhookRiskLevel::Healthy,
        "non-sensitive CRD binding must not warn: {}",
        widgets_b.finding
    );
    assert_eq!(
        widgets_b.scope_summary,
        "example.com/v1 widgets [CREATE] (Namespaced)"
    );
}

#[test]
fn vap_per_binding_actions_unbound_and_empty_validation_actions() {
    let cid = ClusterId::new("vap-per-binding");
    let vap_mixed = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": "vap-audit-ks-deny-safe" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods"],
                    "operations": ["CREATE"]
                }]
            },
            "validations": [{ "expression": "true" }]
        }
    });
    let b_audit_broad = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "b-audit-broad" },
        "spec": {
            "policyName": "vap-audit-ks-deny-safe",
            "validationActions": ["Audit"],
            "matchResources": {}
        }
    });
    let b_deny_excluded = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "b-deny-excluded" },
        "spec": {
            "policyName": "vap-audit-ks-deny-safe",
            "validationActions": ["Deny"],
            "matchResources": {
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system", "kube-node-lease"]
                    }]
                }
            }
        }
    });

    let vap_unbound = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": "vap-unbound-pods" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods"],
                    "operations": ["CREATE"]
                }]
            },
            "validations": [{ "expression": "true" }]
        }
    });

    let vap_empty_actions = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": "vap-empty-actions" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["apps"],
                    "apiVersions": ["v1"],
                    "resources": ["deployments"],
                    "operations": ["CREATE"]
                }]
            },
            "validations": [{ "expression": "true" }]
        }
    });
    let b_empty_actions = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "b-empty-actions" },
        "spec": {
            "policyName": "vap-empty-actions",
            "validationActions": [],
            "matchResources": {}
        }
    });

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[
            vap_mixed,
            b_audit_broad,
            b_deny_excluded,
            vap_unbound,
            vap_empty_actions,
            b_empty_actions,
        ],
        &[],
        &[],
        &[],
        &WebhookAuditContext::default(),
        NOW_MS,
    );
    let by_name = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.config_name == name)
            .unwrap_or_else(|| panic!("missing entry {name}"))
    };

    let mixed = by_name("vap-audit-ks-deny-safe");
    assert_ne!(
        mixed.risk,
        WebhookRiskLevel::Warning,
        "mixed Audit (broad) + Deny (excluded) must NOT warn: {}",
        mixed.finding
    );
    assert_eq!(mixed.risk, WebhookRiskLevel::Info);

    let unbound = by_name("vap-unbound-pods");
    assert_eq!(unbound.risk, WebhookRiskLevel::Info);
    assert!(
        unbound
            .finding
            .contains("no ValidatingAdmissionPolicyBinding"),
        "expected unbound note, got: {}",
        unbound.finding
    );

    let empty_act = by_name("vap-empty-actions");
    assert_eq!(
        empty_act.risk,
        WebhookRiskLevel::Warning,
        "explicit empty validationActions: [] must be treated as invalid/default Deny"
    );
    assert!(
        empty_act
            .validation_actions_summary
            .as_deref()
            .is_some_and(|s| s.contains("Deny") && s.contains("empty"))
    );
}

#[test]
fn format_binding_selectors_summarizes_rules_and_match_policy() {
    let cid = ClusterId::new("binding-fmt");
    let vap = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": "vap-fmt" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": ["example.com"],
                    "apiVersions": ["v1"],
                    "resources": ["widgets"],
                    "operations": ["CREATE"]
                }]
            },
            "validations": [{ "expression": "true" }]
        }
    });
    let b_rules = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "b-rules" },
        "spec": {
            "policyName": "vap-fmt",
            "matchResources": {
                "namespaceSelector": {},
                "resourceRules": [{
                    "apiGroups": ["apps"],
                    "apiVersions": ["v1"],
                    "resources": ["deployments"],
                    "operations": ["CREATE"]
                }],
                "excludeResourceRules": [{
                    "apiGroups": ["apps"],
                    "apiVersions": ["v1"],
                    "resources": ["replicasets"],
                    "operations": ["DELETE"]
                }],
                "matchPolicy": "Exact"
            }
        }
    });
    let b_default_mp = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "b-default-mp" },
        "spec": {
            "policyName": "vap-fmt",
            "matchResources": {
                "matchPolicy": "Equivalent"
            }
        }
    });

    let report = analyze_webhook_objects_with_context(
        &cid,
        &[vap, b_rules, b_default_mp],
        &[],
        &[],
        &[],
        &WebhookAuditContext::default(),
        NOW_MS,
    );
    let summary = report.entries[0]
        .binding_selector_summary
        .as_deref()
        .expect("binding_selector_summary");
    assert!(summary.contains("namespaceSelector={} (matches all)"));
    assert!(
        !summary.contains("objectSelector="),
        "absent sibling selector must not emit objectSelector={{}}: {summary}"
    );
    assert!(summary.contains("resourceRules=[apps/v1 deployments [CREATE]]"));
    assert!(summary.contains("excludeResourceRules=[apps/v1 replicasets [DELETE]]"));
    assert!(summary.contains("matchPolicy=Exact"));
    assert!(
        summary.contains("b-default-mp: matchResources={}"),
        "default matchPolicy=Equivalent with empty selectors should emit matchResources={{}}: {summary}"
    );
}

#[test]
fn webhook_ns_only_excludes_and_semantics_core_bleed_and_subresource_wildcard() {
    let cid = ClusterId::new("edge-review");
    let (svc, eps) = svc_and_eps("guard-system", "guard-svc", &["10.0.0.1", "10.0.0.2"]);

    // 1. VWC targeting solely core/v1 namespaces must emit INFO, not CRITICAL/WARNING.
    let vwc_ns_only = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "ns-only-vwc" },
        "webhooks": [{
            "name": "namespaces.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {},
            "clientConfig": {
                "service": { "namespace": "guard-system", "name": "guard-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["namespaces"],
                "operations": ["CREATE", "UPDATE"],
                "scope": "Cluster"
            }]
        }]
    });

    // 2. excludes_namespace AND semantics when namespace_labels lacks target_ns.
    let vwc_and_selector = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "and-selector-vwc" },
        "webhooks": [{
            "name": "and.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {
                "matchLabels": { "kubernetes.io/metadata.name": "kube-system" },
                "matchExpressions": [{
                    "key": "kubernetes.io/metadata.name",
                    "operator": "NotIn",
                    "values": ["kube-system", "kube-node-lease"]
                }]
            },
            "clientConfig": {
                "service": { "namespace": "guard-system", "name": "guard-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["pods"],
                "operations": ["CREATE"]
            }]
        }]
    });

    // 3. Core/Wildcard bleed check: Rule 1 core/v1 pods + Rule 2 example.com/* widgets.
    let vwc_no_bleed = json!({
        "kind": "ValidatingWebhookConfiguration",
        "metadata": { "name": "no-bleed-vwc" },
        "webhooks": [{
            "name": "nobleed.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {
                "matchExpressions": [{
                    "key": "kubernetes.io/metadata.name",
                    "operator": "NotIn",
                    "values": ["kube-system", "kube-node-lease"]
                }]
            },
            "clientConfig": {
                "service": { "namespace": "guard-system", "name": "guard-svc", "port": 443 }
            },
            "rules": [
                {
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods"],
                    "operations": ["CREATE"]
                },
                {
                    "apiGroups": ["example.com"],
                    "apiVersions": ["*"],
                    "resources": ["widgets"],
                    "operations": ["CREATE"]
                }
            ]
        }]
    });

    // 4. Wildcard subresource: pods/*.
    let mwc_subres_wild = json!({
        "kind": "MutatingWebhookConfiguration",
        "metadata": { "name": "pods-subres-wild" },
        "webhooks": [{
            "name": "subres.guard.io",
            "failurePolicy": "Fail",
            "timeoutSeconds": 5,
            "namespaceSelector": {
                "matchExpressions": [{
                    "key": "kubernetes.io/metadata.name",
                    "operator": "NotIn",
                    "values": ["kube-system", "kube-node-lease"]
                }]
            },
            "clientConfig": {
                "service": { "namespace": "guard-system", "name": "guard-svc", "port": 443 }
            },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["pods/*"],
                "operations": ["CREATE"]
            }]
        }]
    });

    // 5. cel_expressions_mention_system_namespaces scans matchConditions and variables.
    let vap_ns_vars = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": { "name": "vap-ns-vars" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["namespaces"],
                    "operations": ["UPDATE"],
                    "scope": "Cluster"
                }]
            },
            "variables": [{
                "name": "isSys",
                "expression": "object.metadata.name == 'kube-system'"
            }],
            "validations": [{ "expression": "!variables.isSys || true" }]
        }
    });

    let mut ctx = WebhookAuditContext::default();
    insert_meta(&mut ctx, "", "v1", "namespaces", "Namespace", false);
    insert_meta(&mut ctx, "example.com", "v1", "widgets", "Widget", true);
    let report = analyze_webhook_objects_with_context(
        &cid,
        &[
            vwc_ns_only,
            vwc_and_selector,
            vwc_no_bleed,
            mwc_subres_wild,
            vap_ns_vars,
        ],
        &[svc],
        &[eps],
        &[],
        &ctx,
        NOW_MS,
    );
    let by_name = |name: &str| {
        report
            .entries
            .iter()
            .find(|e| e.config_name == name)
            .unwrap_or_else(|| panic!("missing entry {name}"))
    };

    let ns_vwc = by_name("ns-only-vwc");
    assert_eq!(ns_vwc.risk, WebhookRiskLevel::Info);
    assert!(ns_vwc.existing_objects_in_kube_system.is_none());
    assert!(
        ns_vwc
            .cluster_scoped_note
            .as_deref()
            .is_some_and(|n| n.contains("Namespace object's own labels"))
    );
    assert!(
        ns_vwc
            .remediation
            .contains("Do NOT blindly add namespaceSelector NotIn")
    );

    let and_vwc = by_name("and-selector-vwc");
    assert_eq!(
        and_vwc.risk,
        WebhookRiskLevel::Healthy,
        "AND-ed matchLabels + NotIn matchExpressions must exclude kube-system: {}",
        and_vwc.finding
    );

    let no_bleed = by_name("no-bleed-vwc");
    assert!(
        no_bleed.scope_summary.starts_with("Core: "),
        "unrelated CRD wildcard apiVersion must not bleed into Core/Wildcard label: {}",
        no_bleed.scope_summary
    );

    let subres = by_name("pods-subres-wild");
    assert_eq!(subres.risk, WebhookRiskLevel::Warning);
    assert!(
        subres.scope_summary.starts_with("Core/Wildcard: "),
        "pods/* must be Core/Wildcard: {}",
        subres.scope_summary
    );
    assert!(
        subres.finding.contains("subresource wildcard"),
        "expected accurate subresource wildcard message: {}",
        subres.finding
    );
    assert!(
        !subres.finding.contains("*/*"),
        "pods/* must not claim to intercept */*: {}",
        subres.finding
    );

    let ns_vars = by_name("vap-ns-vars");
    assert_eq!(ns_vars.risk, WebhookRiskLevel::Info);
    assert!(
        ns_vars
            .finding
            .contains("CEL validations reference built-in system namespaces"),
        "expected variables expression scan to detect kube-system: {}",
        ns_vars.finding
    );
}

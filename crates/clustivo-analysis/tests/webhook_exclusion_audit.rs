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
    assert_eq!(
        entry.scope_summary,
        "Core/Wildcard: coordination.k8s.io/leases"
    );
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

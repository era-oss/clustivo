//! Comprehensive tests for `F-05.8` (Admission Webhooks & ValidatingAdmissionPolicy inspector)
//! and `F-05.6` (Auto-activated Ecosystem Operator Micro-Views for all 8 operators).

use std::collections::BTreeMap;

use clustivo_analysis::{
    analyze_webhook_objects, analyze_webhooks, detect_operators, extract_operator_summary,
    summarize_webhooks_by_config,
};
use clustivo_types::{
    ClusterId, ClusterSnapshot, HealthLevel, ObjectKey, OperatorKind, ResourceCategory,
    ResourceKindRef, ResourceRecord, ResourceUid, WebhookKind, WebhookRiskLevel,
};
use serde_json::{Value, json};

const NOW_MS: i64 = 1_760_000_000_000; // 2025-10-09T08:53:20Z

fn make_kind(
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
) -> ResourceKindRef {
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

fn make_record(
    cluster_id: &str,
    kind: ResourceKindRef,
    namespace: Option<&str>,
    name: &str,
    status_phase: &str,
    health: HealthLevel,
    summary_json: Value,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: ClusterId::from(cluster_id),
            kind,
            namespace: namespace.map(str::to_owned),
            name: name.to_owned(),
            uid: ResourceUid::from(format!("uid-{name}")),
        },
        resource_version: "1".to_owned(),
        created_at_epoch_ms: NOW_MS - 3_600_000,
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
        owner_uids: Vec::new(),
        status_phase: status_phase.to_owned(),
        health,
        summary_json: Some(std::sync::Arc::new(summary_json)),
        ..ResourceRecord::default()
    }
}

fn push_record(snap: &mut ClusterSnapshot, rec: ResourceRecord) {
    let key = rec.key.kind.canonical_key();
    snap.kind_records_mut(key).push(rec);
}

#[test]
fn webhook_fail_policy_with_zero_endpoints_and_missing_service_are_critical() {
    let cid = ClusterId::from("prod-1");
    let webhooks = vec![
        // Missing service + explicit failurePolicy: Fail
        json!({
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "missing-svc-cfg" },
            "webhooks": [{
                "name": "validate.missing.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 5,
                "clientConfig": {
                    "service": { "namespace": "sec", "name": "missing-svc", "port": 443 }
                },
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system"]
                    }]
                },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods"],
                    "operations": ["CREATE"]
                }]
            }]
        }),
        // Omitted failurePolicy (defaults to Fail!) + Service exists but EndpointSlice ready=false
        json!({
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "zero-ep-cfg" },
            "webhooks": [{
                "name": "mutate.down.io",
                "timeoutSeconds": 5,
                "clientConfig": {
                    "service": { "namespace": "kyverno", "name": "kyverno-svc", "port": 443 }
                },
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system"]
                    }]
                },
                "rules": [{
                    "apiGroups": ["apps"],
                    "apiVersions": ["v1"],
                    "resources": ["deployments"],
                    "operations": ["CREATE", "UPDATE"]
                }]
            }]
        }),
        // Legacy Endpoints empty + failurePolicy: Fail
        json!({
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "legacy-empty-cfg" },
            "webhooks": [{
                "name": "validate.legacy.io",
                "failurePolicy": "Fail",
                "clientConfig": {
                    "service": { "namespace": "gatekeeper", "name": "gk-svc", "port": 443 }
                },
                "namespaceSelector": {
                    "matchLabels": { "kubernetes.io/metadata.name": "apps" }
                },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["configmaps"],
                    "operations": ["CREATE"]
                }]
            }]
        }),
    ];

    let services = vec![
        json!({ "metadata": { "namespace": "kyverno", "name": "kyverno-svc" } }),
        json!({ "metadata": { "namespace": "gatekeeper", "name": "gk-svc" } }),
    ];
    let slices = vec![json!({
        "metadata": {
            "namespace": "kyverno",
            "name": "kyverno-svc-abc",
            "labels": { "kubernetes.io/service-name": "kyverno-svc" }
        },
        "endpoints": [
            { "addresses": ["10.0.0.1"], "conditions": { "ready": false } }
        ]
    })];
    let endpoints = vec![json!({
        "metadata": { "namespace": "gatekeeper", "name": "gk-svc" },
        "subsets": []
    })];

    let report = analyze_webhook_objects(&cid, &webhooks, &services, &slices, &endpoints, NOW_MS);
    assert_eq!(report.critical_count, 3);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.entries.len(), 3);
    assert!(
        report
            .entries
            .iter()
            .all(|e| e.risk == WebhookRiskLevel::Critical)
    );

    let missing = report
        .entries
        .iter()
        .find(|e| e.webhook_name == "validate.missing.io")
        .expect("missing webhook entry");
    assert!(!missing.service_exists);
    assert_eq!(missing.ready_endpoints, 0);
    assert!(missing.finding.contains("missing Service"));

    let zero_ep = report
        .entries
        .iter()
        .find(|e| e.webhook_name == "mutate.down.io")
        .expect("zero ep entry");
    assert!(zero_ep.service_exists);
    assert_eq!(zero_ep.ready_endpoints, 0);
    assert_eq!(zero_ep.failure_policy, "Fail");
    assert!(zero_ep.finding.contains("0 ready endpoints"));

    let by_cfg = summarize_webhooks_by_config(&report);
    assert_eq!(by_cfg.get("missing-svc-cfg"), Some(&(1, 0, 0)));
    assert_eq!(by_cfg.get("zero-ep-cfg"), Some(&(1, 0, 0)));
}

#[test]
fn webhook_healthy_ignore_wildcard_kube_system_and_timeout_checks() {
    let cid = ClusterId::from("staging-1");
    let webhooks = vec![
        // Healthy Ignore webhook with 0 endpoints -> Warning (not Critical)
        json!({
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "ignore-down-cfg" },
            "webhooks": [{
                "name": "validate.ignore.io",
                "failurePolicy": "Ignore",
                "timeoutSeconds": 5,
                "clientConfig": {
                    "service": { "namespace": "opt", "name": "opt-svc", "port": 443 }
                },
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system"]
                    }]
                },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods"],
                    "operations": ["CREATE"]
                }]
            }]
        }),
        // Healthy Fail webhook backed by ready EndpointSlice (omitted conditions.ready => true)
        // and deduplicated across two slices.
        json!({
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "healthy-cfg" },
            "webhooks": [{
                "name": "validate.healthy.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 10,
                "clientConfig": {
                    "service": { "namespace": "cert-manager", "name": "cm-webhook", "port": 443 }
                },
                "namespaceSelector": {
                    "matchExpressions": [{
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": ["kube-system"]
                    }]
                },
                "rules": [{
                    "apiGroups": ["cert-manager.io"],
                    "apiVersions": ["v1"],
                    "resources": ["certificates"],
                    "operations": ["CREATE", "UPDATE"]
                }]
            }]
        }),
        // Wildcard */* + no kube-system exclusion + timeoutSeconds > 10s
        json!({
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "risky-rules-cfg" },
            "webhooks": [{
                "name": "mutate.everything.io",
                "failurePolicy": "Ignore",
                "timeoutSeconds": 30,
                "clientConfig": {
                    "service": { "namespace": "cert-manager", "name": "cm-webhook", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["*"],
                    "apiVersions": ["*"],
                    "resources": ["*"],
                    "operations": ["*"]
                }]
            }]
        }),
        // ExternalName service should not trigger 0-endpoint critical
        json!({
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "external-svc-cfg" },
            "webhooks": [{
                "name": "validate.external.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 5,
                "clientConfig": {
                    "service": { "namespace": "default", "name": "ext-webhook", "port": 443 }
                },
                "namespaceSelector": {
                    "matchLabels": { "kubernetes.io/metadata.name": "workloads" }
                },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "resources": ["pods"],
                    "operations": ["CREATE"]
                }]
            }]
        }),
        // Healthy ValidatingAdmissionPolicy (in-process CEL, excludes kube-system)
        json!({
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "vap-healthy" },
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "namespaceSelector": {
                        "matchExpressions": [{
                            "key": "kubernetes.io/metadata.name",
                            "operator": "NotIn",
                            "values": ["kube-system"]
                        }]
                    },
                    "resourceRules": [{
                        "apiGroups": ["apps"],
                        "apiVersions": ["v1"],
                        "resources": ["deployments"],
                        "operations": ["CREATE"]
                    }]
                },
                "validations": [{
                    "expression": "object.spec.replicas >= 1"
                }]
            }
        }),
        // Warning ValidatingAdmissionPolicy (wildcard + no kube-system exclusion + no validations)
        json!({
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "vap-risky" },
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": ["*"],
                        "apiVersions": ["*"],
                        "resources": ["*"],
                        "operations": ["CREATE"]
                    }]
                },
                "validations": []
            }
        }),
        json!({
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": "vap-risky-binding" },
            "spec": {
                "policyName": "vap-risky",
                "validationActions": ["Deny"]
            }
        }),
    ];

    let services = vec![
        json!({ "metadata": { "namespace": "opt", "name": "opt-svc" } }),
        json!({ "metadata": { "namespace": "cert-manager", "name": "cm-webhook" } }),
        json!({
            "metadata": { "namespace": "default", "name": "ext-webhook" },
            "spec": { "type": "ExternalName", "externalName": "webhook.example.com" }
        }),
    ];
    let slices = vec![
        json!({
            "metadata": {
                "namespace": "cert-manager",
                "name": "cm-slice-1",
                "labels": { "kubernetes.io/service-name": "cm-webhook" }
            },
            "endpoints": [
                { "addresses": ["10.1.0.2"] }, // omitted ready defaults to true
                { "addresses": ["10.1.0.3"], "conditions": { "ready": true } }
            ]
        }),
        json!({
            "metadata": {
                "namespace": "cert-manager",
                "name": "cm-slice-2",
                "labels": { "kubernetes.io/service-name": "cm-webhook" }
            },
            "endpoints": [
                { "addresses": ["10.1.0.2"], "conditions": { "ready": true } } // duplicate IP
            ]
        }),
    ];

    let report = analyze_webhook_objects(&cid, &webhooks, &services, &slices, &[], NOW_MS);
    assert_eq!(report.critical_count, 0);
    assert_eq!(report.warning_count, 3);

    let healthy = report
        .entries
        .iter()
        .find(|e| e.webhook_name == "validate.healthy.io")
        .expect("healthy webhook");
    assert_eq!(healthy.risk, WebhookRiskLevel::Healthy);
    assert_eq!(healthy.ready_endpoints, 2);

    let ignore_down = report
        .entries
        .iter()
        .find(|e| e.webhook_name == "validate.ignore.io")
        .expect("ignore down webhook");
    assert_eq!(ignore_down.risk, WebhookRiskLevel::Warning);
    assert_eq!(ignore_down.ready_endpoints, 0);

    let risky = report
        .entries
        .iter()
        .find(|e| e.webhook_name == "mutate.everything.io")
        .expect("risky webhook");
    assert_eq!(risky.risk, WebhookRiskLevel::Warning);
    assert!(risky.finding.contains("Wildcard"));
    assert!(risky.finding.contains("kube-system"));
    assert!(risky.finding.contains("timeoutSeconds (30s)"));

    let vap_healthy = report
        .entries
        .iter()
        .find(|e| e.config_name == "vap-healthy")
        .expect("vap healthy");
    assert_eq!(vap_healthy.kind, WebhookKind::ValidatingAdmissionPolicy);
    assert_eq!(vap_healthy.risk, WebhookRiskLevel::Healthy);

    let vap_risky = report
        .entries
        .iter()
        .find(|e| e.config_name == "vap-risky")
        .expect("vap risky");
    assert_eq!(vap_risky.risk, WebhookRiskLevel::Warning);
    assert!(vap_risky.finding.contains("Wildcard"));
    assert!(vap_risky.finding.contains("kube-system"));
    assert!(vap_risky.finding.contains("no CEL validations"));

    let ext = report
        .entries
        .iter()
        .find(|e| e.webhook_name == "validate.external.io")
        .expect("external webhook");
    assert_eq!(ext.risk, WebhookRiskLevel::Healthy);
}

#[test]
fn analyze_webhooks_from_cluster_snapshot() {
    let mut snap = ClusterSnapshot {
        cluster_id: ClusterId::from("snap-1"),
        ..ClusterSnapshot::default()
    };

    push_record(
        &mut snap,
        make_record(
            "snap-1",
            make_kind(
                "admissionregistration.k8s.io",
                "v1",
                "ValidatingWebhookConfiguration",
                "validatingwebhookconfigurations",
                false,
            ),
            None,
            "corp-guard",
            "Active",
            HealthLevel::Healthy,
            json!({
                "webhooks": [{
                    "name": "guard.corp.io",
                    "failurePolicy": "Fail",
                    "clientConfig": {
                        "service": { "namespace": "sec", "name": "guard-svc", "port": 443 }
                    },
                    "rules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "resources": ["pods"],
                        "operations": ["CREATE"]
                    }]
                }]
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "snap-1",
            ResourceKindRef::service(),
            Some("sec"),
            "guard-svc",
            "Active",
            HealthLevel::Healthy,
            json!({ "spec": { "type": "ClusterIP" } }),
        ),
    );
    // Zero ready endpoints in legacy Endpoints
    push_record(
        &mut snap,
        make_record(
            "snap-1",
            make_kind("", "v1", "Endpoints", "endpoints", true),
            Some("sec"),
            "guard-svc",
            "Empty",
            HealthLevel::Warning,
            json!({ "subsets": [{ "notReadyAddresses": [{ "ip": "10.0.0.9" }] }] }),
        ),
    );

    let report = analyze_webhooks(&snap, NOW_MS);
    assert_eq!(report.critical_count, 1);
    assert_eq!(report.warning_count, 0);
    assert_eq!(report.entries[0].config_name, "corp-guard");
    assert!(report.entries[0].finding.contains("0 ready endpoints"));
    assert!(report.entries[0].finding.contains("kube-system"));
}

#[test]
fn operators_empty_snapshot_returns_empty_and_crd_only_is_detected() {
    let empty = ClusterSnapshot::default();
    assert!(detect_operators(&empty, NOW_MS).is_empty());

    let mut crd_only = ClusterSnapshot::default();
    crd_only.discovered_kinds.push(make_kind(
        "cert-manager.io",
        "v1",
        "Certificate",
        "certificates",
        true,
    ));
    let detected = detect_operators(&crd_only, NOW_MS);
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].operator, OperatorKind::CertManager);
    assert_eq!(detected[0].total_resources, 0);
    assert_eq!(detected[0].health, HealthLevel::Unknown);
    assert_eq!(
        detected[0].detected_crds,
        vec!["certificates.cert-manager.io"]
    );
}

#[test]
fn all_eight_ecosystem_operators_are_detected_and_summarized() {
    let mut snap = ClusterSnapshot {
        cluster_id: ClusterId::from("eco-cluster"),
        ..ClusterSnapshot::default()
    };

    // 1. cert-manager (1 healthy, 1 expiring soon -> Warning)
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind("cert-manager.io", "v1", "Certificate", "certificates", true),
            Some("ingress"),
            "api-tls",
            "Ready",
            HealthLevel::Unknown,
            json!({
                "spec": { "secretName": "api-tls-secret", "issuerRef": { "kind": "ClusterIssuer", "name": "letsencrypt" } },
                "status": {
                    "notAfter": "2026-01-01T00:00:00Z",
                    "renewalTime": "2025-12-01T00:00:00Z",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind("cert-manager.io", "v1", "Certificate", "certificates", true),
            Some("ingress"),
            "expiring-tls",
            "Ready",
            HealthLevel::Unknown,
            json!({
                "spec": { "secretName": "exp-secret", "issuerRef": { "kind": "Issuer", "name": "local" } },
                "status": {
                    "notAfter": "2025-10-15T00:00:00Z", // ~5 days after NOW_MS
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }),
        ),
    );

    // 2. KEDA (1 active, 1 paused)
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
            Some("workers"),
            "queue-scaler",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": {
                    "scaleTargetRef": { "name": "worker" },
                    "minReplicaCount": 1,
                    "maxReplicaCount": 20,
                    "triggers": [{ "type": "kafka" }, { "type": "prometheus" }]
                },
                "status": {
                    "conditions": [
                        { "type": "Ready", "status": "True" },
                        { "type": "Active", "status": "True" }
                    ]
                }
            }),
        ),
    );
    let mut paused_keda = make_record(
        "eco-cluster",
        make_kind("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
        Some("workers"),
        "paused-scaler",
        "",
        HealthLevel::Unknown,
        json!({
            "spec": { "scaleTargetRef": { "name": "batch" }, "minReplicaCount": 0, "maxReplicaCount": 5 },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
        }),
    );
    paused_keda
        .annotations
        .insert("autoscaling.keda.sh/paused".to_owned(), "true".to_owned());
    push_record(&mut snap, paused_keda);

    // 3. Karpenter
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind("karpenter.sh", "v1", "NodePool", "nodepools", false),
            None,
            "default-pool",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": {
                    "template": { "spec": { "nodeClassRef": { "name": "default-ec2" } } },
                    "limits": { "cpu": "100", "memory": "400Gi" },
                    "disruption": { "consolidationPolicy": "WhenEmptyOrUnderutilized", "consolidateAfter": "1m" }
                },
                "status": {
                    "resources": { "nodes": 4 },
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            }),
        ),
    );
    let mut node_claim = make_record(
        "eco-cluster",
        make_kind("karpenter.sh", "v1", "NodeClaim", "nodeclaims", false),
        None,
        "nc-1",
        "",
        HealthLevel::Unknown,
        json!({
            "status": {
                "nodeName": "ip-10-0-1-42",
                "capacity": { "cpu": "8", "memory": "32Gi" },
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }),
    );
    node_claim.labels.insert(
        "karpenter.sh/nodepool".to_owned(),
        "default-pool".to_owned(),
    );
    push_record(&mut snap, node_claim);

    // 4. CloudNativePG (CNPG)
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind("postgresql.cnpg.io", "v1", "Cluster", "clusters", true),
            Some("db"),
            "pg-main",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": { "instances": 3, "imageName": "ghcr.io/cloudnative-pg/postgresql:16" },
                "status": {
                    "phase": "Cluster in healthy state",
                    "instances": 3,
                    "readyInstances": 3,
                    "currentPrimary": "pg-main-1"
                }
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "postgresql.cnpg.io",
                "v1",
                "ScheduledBackup",
                "scheduledbackups",
                true,
            ),
            Some("db"),
            "nightly-backup",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": { "schedule": "0 0 2 * * *", "cluster": { "name": "pg-main" }, "suspend": false }
            }),
        ),
    );

    // 5. External Secrets Operator (ESO)
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "external-secrets.io",
                "v1beta1",
                "ExternalSecret",
                "externalsecrets",
                true,
            ),
            Some("payments"),
            "stripe-key",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": {
                    "refreshInterval": "15m",
                    "secretStoreRef": { "kind": "ClusterSecretStore", "name": "vault" },
                    "target": { "name": "stripe-secret" }
                },
                "status": {
                    "refreshTime": "2025-10-09T08:40:00Z",
                    "conditions": [{ "type": "Ready", "status": "True", "reason": "SecretSynced" }]
                }
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "external-secrets.io",
                "v1beta1",
                "ClusterSecretStore",
                "clustersecretstores",
                false,
            ),
            None,
            "vault",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": { "provider": { "vault": { "server": "https://vault.internal" } } },
                "status": { "conditions": [{ "type": "Ready", "status": "False", "reason": "InvalidProviderConfig" }] }
            }),
        ),
    );

    // 6. KubeVirt
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "kubevirt.io",
                "v1",
                "VirtualMachine",
                "virtualmachines",
                true,
            ),
            Some("vms"),
            "win-build-01",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": { "runStrategy": "Always" },
                "status": { "printableStatus": "Running", "nodeName": "node-virt-1" }
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "kubevirt.io",
                "v1",
                "VirtualMachine",
                "virtualmachines",
                true,
            ),
            Some("vms"),
            "ubuntu-dev-02",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": { "runStrategy": "Halted" },
                "status": { "printableStatus": "Stopped" }
            }),
        ),
    );

    // 7. OLM
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "operators.coreos.com",
                "v1alpha1",
                "ClusterServiceVersion",
                "clusterserviceversions",
                true,
            ),
            Some("operators"),
            "my-op.v2.0.0",
            "",
            HealthLevel::Unknown,
            json!({ "spec": { "version": "2.0.0" }, "status": { "phase": "Succeeded" } }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "operators.coreos.com",
                "v1alpha1",
                "Subscription",
                "subscriptions",
                true,
            ),
            Some("operators"),
            "my-op-sub",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": { "channel": "stable" },
                "status": {
                    "state": "UpgradePending",
                    "installedCSV": "my-op.v2.0.0",
                    "currentCSV": "my-op.v2.1.0"
                }
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "operators.coreos.com",
                "v1alpha1",
                "InstallPlan",
                "installplans",
                true,
            ),
            Some("operators"),
            "install-abc",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": { "approved": false },
                "status": { "phase": "RequiresApproval" }
            }),
        ),
    );

    // 8. Prometheus Operator
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "monitoring.coreos.com",
                "v1",
                "Prometheus",
                "prometheuses",
                true,
            ),
            Some("monitoring"),
            "k8s",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": {
                    "replicas": 2,
                    "version": "v2.54.0",
                    "retention": "15d",
                    "serviceMonitorSelector": { "matchLabels": { "release": "prom" } }
                },
                "status": { "availableReplicas": 2 }
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "monitoring.coreos.com",
                "v1",
                "ServiceMonitor",
                "servicemonitors",
                true,
            ),
            Some("monitoring"),
            "api-sm",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": {
                    "selector": { "matchLabels": { "app": "api" } },
                    "endpoints": [{ "port": "metrics" }]
                }
            }),
        ),
    );
    push_record(
        &mut snap,
        make_record(
            "eco-cluster",
            make_kind(
                "monitoring.coreos.com",
                "v1",
                "PrometheusRule",
                "prometheusrules",
                true,
            ),
            Some("monitoring"),
            "slo-rules",
            "",
            HealthLevel::Unknown,
            json!({
                "spec": {
                    "groups": [{ "name": "slo", "rules": [{ "alert": "HighErr" }, { "alert": "SlowP99" }] }]
                }
            }),
        ),
    );

    let summaries = detect_operators(&snap, NOW_MS);
    assert_eq!(summaries.len(), 8);

    // Verify cert-manager
    let cm = extract_operator_summary(OperatorKind::CertManager, &snap, NOW_MS).expect("cm");
    assert_eq!(cm.total_resources, 2);
    assert_eq!(cm.healthy_count, 1);
    assert_eq!(cm.health, HealthLevel::Warning);
    assert!(cm.rows[0].quick_actions.contains(&"renew".to_owned()));

    // Verify KEDA
    let keda = extract_operator_summary(OperatorKind::Keda, &snap, NOW_MS).expect("keda");
    assert_eq!(keda.total_resources, 2);
    assert!(keda.summary.contains("1 paused"));
    let paused_row = keda
        .rows
        .iter()
        .find(|r| r.key.name == "paused-scaler")
        .expect("paused");
    assert!(paused_row.quick_actions.contains(&"resume".to_owned()));

    // Verify Karpenter
    let karp = extract_operator_summary(OperatorKind::Karpenter, &snap, NOW_MS).expect("karp");
    assert_eq!(karp.total_resources, 2);
    assert_eq!(karp.health, HealthLevel::Healthy);

    // Verify CNPG
    let cnpg = extract_operator_summary(OperatorKind::CloudNativePg, &snap, NOW_MS).expect("cnpg");
    assert_eq!(cnpg.total_resources, 2);
    assert_eq!(cnpg.health, HealthLevel::Healthy);
    let cluster_row = cnpg
        .rows
        .iter()
        .find(|r| r.key.name == "pg-main")
        .expect("pg-main");
    assert!(cluster_row.quick_actions.contains(&"switchover".to_owned()));
    assert!(cluster_row.quick_actions.contains(&"backup".to_owned()));

    // Verify ESO
    let eso = extract_operator_summary(OperatorKind::ExternalSecrets, &snap, NOW_MS).expect("eso");
    assert_eq!(eso.total_resources, 2);
    assert_eq!(eso.health, HealthLevel::Error);
    let es_row = eso
        .rows
        .iter()
        .find(|r| r.key.name == "stripe-key")
        .expect("stripe");
    assert!(es_row.quick_actions.contains(&"force-sync".to_owned()));

    // Verify KubeVirt
    let kv = extract_operator_summary(OperatorKind::KubeVirt, &snap, NOW_MS).expect("kv");
    assert_eq!(kv.total_resources, 2);
    let running = kv
        .rows
        .iter()
        .find(|r| r.key.name == "win-build-01")
        .expect("running vm");
    assert_eq!(running.health, HealthLevel::Healthy);
    assert!(running.quick_actions.contains(&"stop".to_owned()));
    assert!(running.quick_actions.contains(&"restart".to_owned()));
    let stopped = kv
        .rows
        .iter()
        .find(|r| r.key.name == "ubuntu-dev-02")
        .expect("stopped vm");
    assert!(stopped.quick_actions.contains(&"start".to_owned()));

    // Verify OLM
    let olm = extract_operator_summary(OperatorKind::Olm, &snap, NOW_MS).expect("olm");
    assert_eq!(olm.total_resources, 3);
    assert_eq!(olm.health, HealthLevel::Warning);
    assert!(olm.summary.contains("upgrade pending"));
    let ip_row = olm
        .rows
        .iter()
        .find(|r| r.key.name == "install-abc")
        .expect("installplan");
    assert!(ip_row.quick_actions.contains(&"approve".to_owned()));

    // Verify Prometheus Operator
    let prom =
        extract_operator_summary(OperatorKind::PrometheusOperator, &snap, NOW_MS).expect("prom");
    assert_eq!(prom.total_resources, 3);
    assert_eq!(prom.health, HealthLevel::Healthy);
    let rule_row = prom
        .rows
        .iter()
        .find(|r| r.key.name == "slo-rules")
        .expect("rules");
    assert!(
        rule_row
            .details
            .iter()
            .any(|(k, v)| k == "Rules" && v == "2")
    );
}

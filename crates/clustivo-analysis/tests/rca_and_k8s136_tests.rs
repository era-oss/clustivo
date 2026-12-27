//! Unit & integration tests for `P0-4` offline RCA playbooks and `P0-5` K8s 1.35–1.36 analyzers
//! (`kueue`, DRA `resourceHealth`/taints/MIG, `PodCertificateRequest`, ecosystem detection, upgrades).

use std::collections::BTreeMap;
use std::sync::Arc;

use clustivo_analysis::{
    KueueJobSetRawInput, RcaAnalysisInput, analyze_device_resources_raw, analyze_kueue_and_jobset,
    analyze_kueue_from_snapshot, analyze_pod_certificate_requests,
    detect_cluster_ecosystem_modules, lookup_deprecation_rule, render_rca_dossier_json,
    render_rca_dossier_markdown, run_rca_playbook,
};
use clustivo_types::{
    ClusterId, ClusterSnapshot, DraDeviceHealth, HealthLevel, KueueWorkloadState, ObjectKey,
    PodCertRequestState, PrometheusAlert, PrometheusAlertState, RcaPlaybookKind,
    RcaPlaybookRequest, RcaStepStatus, ResourceCategory, ResourceKindRef, ResourceRecord,
    ResourceUid,
};
use serde_json::json;

fn cid() -> ClusterId {
    ClusterId::from("test-cluster")
}

fn pod_record(
    name: &str,
    ns: &str,
    phase: &str,
    health: HealthLevel,
    json_val: serde_json::Value,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: cid(),
            kind: ResourceKindRef::pod(),
            namespace: Some(ns.to_owned()),
            name: name.to_owned(),
            uid: ResourceUid::from(format!("uid-{name}")),
        },
        status_phase: phase.to_owned(),
        health,
        restarts: Some(5),
        summary_json: Some(Arc::new(json_val)),
        ..ResourceRecord::default()
    }
}

fn sample_rca_snapshot() -> ClusterSnapshot {
    let mut snap = ClusterSnapshot {
        cluster_id: cid(),
        server_version: Some("v1.35.1".to_owned()),
        namespaces: vec!["payments".to_owned(), "kube-system".to_owned()],
        ..ClusterSnapshot::default()
    };

    let oom_pod = pod_record(
        "checkout-oom-1",
        "payments",
        "CrashLoopBackOff",
        HealthLevel::Error,
        json!({
            "metadata": { "name": "checkout-oom-1", "namespace": "payments" },
            "spec": {
                "containers": [{
                    "name": "api",
                    "image": "ghcr.io/acme/checkout:v2.1.0",
                    "resources": { "limits": { "memory": "128Mi" } }
                }]
            },
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "api",
                    "ready": false,
                    "restartCount": 5,
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                    "lastState": { "terminated": { "reason": "OOMKilled", "exitCode": 137 } }
                }]
            }
        }),
    );

    let bad_node = ResourceRecord {
        key: ObjectKey {
            cluster_id: cid(),
            kind: ResourceKindRef::node(),
            namespace: None,
            name: "worker-gpu-01".to_owned(),
            uid: ResourceUid::from("uid-node-1"),
        },
        status_phase: "NotReady".to_owned(),
        health: HealthLevel::Error,
        summary_json: Some(Arc::new(json!({
            "metadata": { "name": "worker-gpu-01" },
            "status": {
                "allocatable": { "cpu": "8", "memory": "32Gi", "nvidia.com/gpu": "4" },
                "capacity": { "cpu": "8", "memory": "32Gi", "nvidia.com/gpu": "4" },
                "conditions": [
                    { "type": "Ready", "status": "False" },
                    { "type": "MemoryPressure", "status": "True" }
                ]
            }
        }))),
        ..ResourceRecord::default()
    };

    let broken_webhook = ResourceRecord {
        key: ObjectKey {
            cluster_id: cid(),
            kind: ResourceKindRef {
                group: "admissionregistration.k8s.io".to_owned(),
                version: "v1".to_owned(),
                kind: "ValidatingWebhookConfiguration".to_owned(),
                plural: "validatingwebhookconfigurations".to_owned(),
                namespaced: false,
                short_names: Vec::new(),
                category: ResourceCategory::Cluster,
            },
            namespace: None,
            name: "gatekeeper-guard".to_owned(),
            uid: ResourceUid::from("uid-wh-1"),
        },
        summary_json: Some(Arc::new(json!({
            "metadata": { "name": "gatekeeper-guard" },
            "webhooks": [{
                "name": "check.acme.io",
                "failurePolicy": "Fail",
                "timeoutSeconds": 15,
                "clientConfig": {
                    "service": { "namespace": "payments", "name": "missing-webhook-svc", "port": 443 }
                },
                "rules": [{
                    "apiGroups": ["*"],
                    "apiVersions": ["*"],
                    "operations": ["CREATE"],
                    "resources": ["*"]
                }]
            }]
        }))),
        ..ResourceRecord::default()
    };

    snap.resources_by_kind.insert(
        ResourceKindRef::pod().canonical_key(),
        Arc::new(vec![oom_pod]),
    );
    snap.resources_by_kind.insert(
        ResourceKindRef::node().canonical_key(),
        Arc::new(vec![bad_node]),
    );
    snap.resources_by_kind.insert(
        "admissionregistration.k8s.io/v1/ValidatingWebhookConfiguration".to_owned(),
        Arc::new(vec![broken_webhook]),
    );
    snap
}

#[test]
fn rca_all_eight_playbooks_run_offline_and_redact_secrets() {
    let snap = sample_rca_snapshot();
    let now = 1_750_000_000_000i64;
    let target_pod = ObjectKey {
        cluster_id: cid(),
        kind: ResourceKindRef::pod(),
        namespace: Some("payments".to_owned()),
        name: "checkout-oom-1".to_owned(),
        uid: ResourceUid::from("uid-checkout-oom-1"),
    };
    let alerts = vec![PrometheusAlert {
        name: "KubePodCrashLooping".to_owned(),
        severity: "critical".to_owned(),
        state: PrometheusAlertState::Firing,
        namespace: Some("payments".to_owned()),
        pod: Some("checkout-oom-1".to_owned()),
        summary: "Bearer sk-ant-topsecret123456 password=supersecretpass".to_owned(),
        active_at: None,
        labels: BTreeMap::new(),
    }];
    let secret_logs = vec![
        "FATAL OutOfMemoryError connecting to db password=my-raw-db-password".to_owned(),
        "Authorization: Bearer sk-live-9876543210abcdef".to_owned(),
        "-----BEGIN PRIVATE KEY-----".to_owned(),
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj".to_owned(),
        "-----END PRIVATE KEY-----".to_owned(),
        "ERROR dial tcp 10.0.0.2:5432: connection refused".to_owned(),
    ];

    for kind in RcaPlaybookKind::ALL {
        let dossier = run_rca_playbook(&RcaAnalysisInput {
            request: RcaPlaybookRequest {
                cluster_id: cid(),
                playbook: kind,
                target: Some(target_pod.clone()),
                namespace: Some("payments".to_owned()),
                alert_name: Some("OOMKilled".to_owned()),
                incident_id: Some("inc-1".to_owned()),
                max_log_lines: 50,
            },
            snapshot: Some(&snap),
            alerts: &alerts,
            events: &[],
            redacted_logs: &secret_logs,
            logs_rbac_denied: false,
            now_epoch_ms: now,
        });

        assert!(dossier.deterministic_offline);
        assert!(!dossier.steps.is_empty(), "steps empty for {kind:?}");
        assert!(
            !dossier.hypotheses.is_empty(),
            "hypotheses empty for {kind:?}"
        );
        assert_eq!(dossier.hypotheses[0].rank, 1);

        if kind == RcaPlaybookKind::AutoDetect {
            assert_eq!(dossier.resolved_playbook, RcaPlaybookKind::CrashLoopAndOom);
        } else {
            assert_eq!(dossier.resolved_playbook, kind);
        }

        let md = render_rca_dossier_markdown(&dossier);
        let json_out = render_rca_dossier_json(&dossier).expect("dossier JSON serializes");

        for secret in [
            "my-raw-db-password",
            "sk-live-9876543210abcdef",
            "sk-ant-topsecret123456",
            "supersecretpass",
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
        ] {
            assert!(
                !md.contains(secret),
                "markdown leaked secret for {kind:?}: {secret}"
            );
            assert!(
                !json_out.contains(secret),
                "json leaked secret for {kind:?}: {secret}"
            );
        }
    }
}

#[test]
fn rca_handles_rbac_denied_logs_gracefully() {
    let dossier = run_rca_playbook(&RcaAnalysisInput {
        request: RcaPlaybookRequest {
            cluster_id: cid(),
            playbook: RcaPlaybookKind::GenericWorkloadTriage,
            ..RcaPlaybookRequest::default()
        },
        snapshot: None,
        alerts: &[],
        events: &[],
        redacted_logs: &[],
        logs_rbac_denied: true,
        now_epoch_ms: 1_750_000_000_000,
    });
    assert!(
        dossier
            .steps
            .iter()
            .any(|s| s.step_id == "log_signatures" && s.status == RcaStepStatus::SkippedRbac)
    );
}

#[test]
fn kueue_and_jobset_aggregation_computes_quotas_and_explanations() {
    let raw = KueueJobSetRawInput {
        kueue_detected: true,
        jobset_detected: true,
        cluster_queues: vec![json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "metadata": { "name": "gpu-pool-a", "uid": "cq-1" },
            "spec": {
                "cohort": "ml-shared",
                "resourceGroups": [{
                    "flavors": [{
                        "name": "h100",
                        "resources": [
                            { "name": "nvidia.com/gpu", "nominalQuota": "8", "borrowingLimit": "4" },
                            { "name": "cpu", "nominalQuota": "64" }
                        ]
                    }]
                }]
            },
            "status": {
                "admittedWorkloads": 1,
                "pendingWorkloads": 1,
                "reservingWorkloads": 1,
                "conditions": [{ "type": "Active", "status": "True" }],
                "flavorsUsage": [{
                    "name": "h100",
                    "resources": [
                        { "name": "nvidia.com/gpu", "total": "8" },
                        { "name": "cpu", "total": "32" }
                    ]
                }]
            }
        })],
        local_queues: vec![json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "metadata": { "name": "train-lq", "namespace": "ml", "uid": "lq-1" },
            "spec": { "clusterQueue": "gpu-pool-a" },
            "status": { "admittedWorkloads": 1, "pendingWorkloads": 1, "conditions": [{ "type": "Active", "status": "True" }] }
        })],
        workloads: vec![
            json!({
                "apiVersion": "kueue.x-k8s.io/v1beta1",
                "metadata": {
                    "name": "wl-admitted",
                    "namespace": "ml",
                    "uid": "wl-1",
                    "ownerReferences": [{ "kind": "JobSet", "name": "llm-run-1" }]
                },
                "spec": {
                    "queueName": "train-lq",
                    "priority": 100,
                    "podSets": [{
                        "count": 2,
                        "template": { "spec": { "containers": [{ "resources": { "requests": { "nvidia.com/gpu": "4", "cpu": "16", "memory": "64Gi" } } }] } }
                    }]
                },
                "status": {
                    "admission": { "clusterQueue": "gpu-pool-a" },
                    "conditions": [{ "type": "Admitted", "status": "True" }]
                }
            }),
            json!({
                "apiVersion": "kueue.x-k8s.io/v1beta1",
                "metadata": { "name": "wl-pending", "namespace": "ml", "uid": "wl-2" },
                "spec": {
                    "queueName": "train-lq",
                    "priority": 50,
                    "podSets": [{
                        "count": 1,
                        "template": { "spec": { "containers": [{ "resources": { "requests": { "nvidia.com/gpu": "4" } } }] } }
                    }]
                },
                "status": {
                    "conditions": [{
                        "type": "QuotaReserved",
                        "status": "False",
                        "reason": "Pending",
                        "message": "insufficient unused quota for nvidia.com/gpu"
                    }]
                }
            }),
            json!({
                "apiVersion": "kueue.x-k8s.io/v1beta1",
                "metadata": { "name": "wl-preempted", "namespace": "ml", "uid": "wl-3" },
                "spec": { "queueName": "train-lq", "priority": 10 },
                "status": {
                    "conditions": [{
                        "type": "Preempted",
                        "status": "True",
                        "message": "Preempted to accommodate higher-priority workload"
                    }]
                }
            }),
        ],
        resource_flavors: vec![],
        jobsets: vec![json!({
            "apiVersion": "jobset.x-k8s.io/v1alpha2",
            "metadata": {
                "name": "llm-run-1",
                "namespace": "ml",
                "uid": "js-1",
                "labels": { "kueue.x-k8s.io/queue-name": "train-lq" }
            },
            "spec": {
                "suspend": false,
                "replicatedJobs": [
                    { "name": "workers", "replicas": 2 },
                    { "name": "leader", "replicas": 1 }
                ]
            },
            "status": {
                "replicatedJobsStatus": [
                    { "name": "workers", "ready": 2, "succeeded": 0, "failed": 0, "active": 2 },
                    { "name": "leader", "ready": 1, "succeeded": 0, "failed": 0, "active": 1 }
                ]
            }
        })],
    };

    let report = analyze_kueue_and_jobset(&cid(), Some("ml"), &raw, 1_750_000_000_000);
    assert!(report.kueue_detected);
    assert!(report.jobset_detected);
    assert_eq!(report.total_admitted_workloads, 1);
    assert_eq!(report.total_pending_workloads, 1);
    assert_eq!(report.total_evicted_or_preempted, 1);
    assert_eq!(report.total_jobsets, 1);

    let cq = &report.cluster_queues[0];
    let gpu_quota = cq
        .quotas
        .iter()
        .find(|q| q.resource_name == "nvidia.com/gpu")
        .unwrap();
    assert_eq!(gpu_quota.utilization_pct, 100);
    let cpu_quota = cq.quotas.iter().find(|q| q.resource_name == "cpu").unwrap();
    assert_eq!(cpu_quota.utilization_pct, 50);

    let pending = report
        .workloads
        .iter()
        .find(|w| w.state == KueueWorkloadState::Pending)
        .unwrap();
    assert!(
        pending
            .admission_explanation
            .contains("insufficient unused quota")
    );

    let js = &report.jobsets[0];
    assert_eq!(js.status, "Running");
    assert_eq!(js.kueue_queue_name.as_deref(), Some("train-lq"));
    assert_eq!(js.replicated_jobs.len(), 2);

    // Snapshot-based convenience wrapper detects discovered kinds cleanly.
    let mut snap = ClusterSnapshot {
        cluster_id: cid(),
        discovered_kinds: vec![
            ResourceKindRef {
                group: "kueue.x-k8s.io".to_owned(),
                version: "v1beta1".to_owned(),
                kind: "ClusterQueue".to_owned(),
                plural: "clusterqueues".to_owned(),
                namespaced: false,
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
            ResourceKindRef {
                group: "jobset.x-k8s.io".to_owned(),
                version: "v1alpha2".to_owned(),
                kind: "JobSet".to_owned(),
                plural: "jobsets".to_owned(),
                namespaced: true,
                short_names: Vec::new(),
                category: ResourceCategory::Custom,
            },
        ],
        ..ClusterSnapshot::default()
    };
    let snap_report = analyze_kueue_from_snapshot(&snap, None, 1_750_000_000_000);
    assert!(snap_report.kueue_detected);
    assert!(snap_report.jobset_detected);

    let modules = detect_cluster_ecosystem_modules(&snap);
    assert!(modules.kueue);
    assert!(modules.jobset);
    assert!(modules.show_kueue_section());

    snap.discovered_kinds.clear();
    let empty_modules = detect_cluster_ecosystem_modules(&snap);
    assert!(!empty_modules.show_kueue_section());
}

#[test]
fn dra_health_taints_and_mig_partitions_aggregate_properly() {
    let nodes = vec![json!({
        "metadata": { "name": "gpu-node-1", "uid": "n-1" },
        "status": {
            "capacity": { "nvidia.com/gpu": "2" },
            "allocatable": { "nvidia.com/gpu": "2" },
            "conditions": [{ "type": "Ready", "status": "True" }]
        }
    })];
    let pods = vec![json!({
        "metadata": { "name": "train-0", "namespace": "ml", "uid": "p-1" },
        "spec": { "nodeName": "gpu-node-1", "containers": [] },
        "status": {
            "phase": "Running",
            "containerStatuses": [{
                "name": "trainer",
                "allocatedResourcesStatus": [{
                    "name": "gpu",
                    "resources": [{
                        "resourceID": "gpu.nvidia.com/pool-a/gpu-0",
                        "health": "Unhealthy"
                    }]
                }]
            }]
        }
    })];
    let claims = vec![json!({
        "apiVersion": "resource.k8s.io/v1",
        "metadata": { "name": "claim-mig", "namespace": "ml", "uid": "c-1" },
        "status": {
            "allocation": {
                "devices": {
                    "results": [
                        { "driver": "gpu.nvidia.com", "pool": "pool-a", "device": "gpu-0" },
                        { "driver": "gpu.nvidia.com", "pool": "pool-a", "device": "gpu-1" }
                    ]
                }
            },
            "reservedFor": [{ "resource": "pods", "name": "train-0", "uid": "p-1" }],
            "devices": [
                {
                    "driver": "gpu.nvidia.com",
                    "pool": "pool-a",
                    "device": "gpu-1",
                    "conditions": [{ "type": "Healthy", "status": "True" }]
                }
            ]
        }
    })];
    let slices = vec![json!({
        "apiVersion": "resource.k8s.io/v1",
        "metadata": { "name": "slice-a", "uid": "s-1" },
        "spec": {
            "driver": "gpu.nvidia.com",
            "pool": { "name": "pool-a" },
            "nodeName": "gpu-node-1",
            "sharedCounters": [{ "name": "mig-memory-set" }],
            "devices": [
                {
                    "name": "gpu-0",
                    "attributes": { "migProfile": { "string": "1g.10gb" } },
                    "consumesCounters": [{ "counterSet": "mig-memory-set" }],
                    "taints": [{ "key": "nvidia.com/ecc-error", "value": "true", "effect": "NoSchedule" }]
                },
                {
                    "name": "gpu-1",
                    "attributes": { "migProfile": { "string": "1g.10gb" } },
                    "consumesCounters": [{ "counterSet": "mig-memory-set" }]
                }
            ]
        }
    })];

    let report = analyze_device_resources_raw(
        &cid(),
        Some("ml"),
        Some("v1".to_owned()),
        &nodes,
        &pods,
        &claims,
        &[],
        &[],
        &slices,
    );

    assert_eq!(report.unhealthy_devices_count, 1);
    assert_eq!(report.tainted_devices_count, 1);
    assert_eq!(report.mig_partition_count, 1);
    assert_eq!(report.nodes[0].health, HealthLevel::Error);

    let slice = &report.slices[0];
    assert_eq!(slice.shared_counter_sets, 1);
    assert_eq!(slice.mig_partitions[0].profile, "1g.10gb");
    assert_eq!(slice.mig_partitions[0].allocated_count, 2);
    assert_eq!(slice.mig_partitions[0].total_count, 2);
    assert_eq!(slice.devices[0].health, DraDeviceHealth::Unhealthy);
    assert_eq!(slice.devices[0].taints.len(), 1);
    assert_eq!(slice.devices[1].health, DraDeviceHealth::Healthy);
}

#[test]
fn pod_certificate_requests_classify_and_sort_failures_first() {
    let now = 1_750_000_000_000i64;
    let items = vec![
        json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "metadata": { "name": "pcr-issued", "namespace": "app", "uid": "pcr-1" },
            "spec": { "podName": "api-1", "serviceAccountName": "api-sa", "signerName": "spiffe.io/workload" },
            "status": {
                "notBefore": "2025-06-01T00:00:00Z",
                "notAfter": "2099-01-01T00:00:00Z",
                "conditions": [{ "type": "Issued", "status": "True" }]
            }
        }),
        json!({
            "apiVersion": "certificates.k8s.io/v1alpha1",
            "metadata": { "name": "pcr-failed", "namespace": "app", "uid": "pcr-2" },
            "spec": { "podName": "api-2", "signerName": "spiffe.io/workload" },
            "status": { "conditions": [{ "type": "Failed", "status": "True", "message": "signer unreachable" }] }
        }),
        json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "metadata": { "name": "pcr-expired", "namespace": "app", "uid": "pcr-3" },
            "spec": { "podName": "api-3", "signerName": "spiffe.io/workload" },
            "status": {
                "notAfter": "2020-01-01T00:00:00Z",
                "conditions": [{ "type": "Issued", "status": "True" }]
            }
        }),
        json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "metadata": { "name": "pcr-pending", "namespace": "app", "uid": "pcr-4" },
            "spec": { "podName": "api-4", "signerName": "spiffe.io/workload" }
        }),
    ];

    let parsed = analyze_pod_certificate_requests(&cid(), &items, now);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].state, PodCertRequestState::Failed);
    assert_eq!(
        parsed[0].condition_message.as_deref(),
        Some("signer unreachable")
    );
    assert_eq!(parsed[1].state, PodCertRequestState::Expired);
    assert_eq!(parsed[2].state, PodCertRequestState::Pending);
    assert_eq!(parsed[3].state, PodCertRequestState::Issued);

    // K8s 1.35–1.37 deprecation rules
    assert_eq!(
        lookup_deprecation_rule("certificates.k8s.io/v1alpha1", "PodCertificateRequest")
            .map(|r| r.replacement_api),
        Some("certificates.k8s.io/v1beta1")
    );
    assert_eq!(
        lookup_deprecation_rule(
            "admissionregistration.k8s.io/v1alpha1",
            "MutatingAdmissionPolicy"
        )
        .map(|r| r.replacement_api),
        Some("admissionregistration.k8s.io/v1beta1")
    );
}

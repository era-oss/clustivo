use clustivo_analysis::{
    analyze_autoscaling, analyze_autoscaling_raw, analyze_device_resources,
    analyze_device_resources_raw, analyze_external_secrets, analyze_external_secrets_raw,
    detect_cluster_ecosystem_modules,
};
use clustivo_types::{
    AutoScalingOperatorState, AutoScalingOverallStatus, ClusterId, ClusterSnapshot, DraClaimState,
    HealthLevel, NamespaceScope, NodePoolStatus, ObjectKey, ResourceCategory, ResourceKindRef,
    ResourceRecord, ResourceUid, ScalingAttentionCategory,
};
use serde_json::{Value, json};

fn cid() -> ClusterId {
    ClusterId::from("test-cluster")
}

fn kind_ref(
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

fn rec(
    kind: ResourceKindRef,
    ns: Option<&str>,
    name: &str,
    uid: &str,
    summary_json: Option<Value>,
) -> ResourceRecord {
    ResourceRecord {
        key: ObjectKey {
            cluster_id: cid(),
            kind,
            namespace: ns.map(str::to_owned),
            name: name.to_owned(),
            uid: ResourceUid::from(uid),
        },
        summary_json,
        ..ResourceRecord::default()
    }
}

fn push_rec(snapshot: &mut ClusterSnapshot, record: ResourceRecord) {
    let key = record.key.kind.canonical_key();
    snapshot
        .resources_by_kind
        .entry(key)
        .or_default()
        .push(record);
}

#[test]
fn ecosystem_detection_excludes_argo_workflows_from_argocd() {
    let mut snap = ClusterSnapshot {
        cluster_id: cid(),
        discovered_kinds: vec![
            kind_ref("argoproj.io", "v1alpha1", "Workflow", "workflows", true),
            kind_ref(
                "argoproj.io",
                "v1alpha1",
                "CronWorkflow",
                "cronworkflows",
                true,
            ),
            kind_ref(
                "argoproj.io",
                "v1alpha1",
                "WorkflowTemplate",
                "workflowtemplates",
                true,
            ),
            kind_ref(
                "argoproj.io",
                "v1alpha1",
                "ClusterWorkflowTemplate",
                "clusterworkflowtemplates",
                false,
            ),
        ],
        ..ClusterSnapshot::default()
    };

    let flags = detect_cluster_ecosystem_modules(&snap);
    assert!(!flags.argo_cd);
    assert!(!flags.argo_rollouts);
    assert!(!flags.show_argo_cd_section());
    assert!(!flags.flux_cd);
    assert!(!flags.external_secrets);
    assert!(!flags.dra_or_gpu);
    assert!(!flags.keda);
    assert!(!flags.karpenter);
    assert!(!flags.vpa);
    assert!(!flags.cluster_autoscaler);

    // Adding an Argo Rollout activates argo_rollouts (and show_argo_cd_section) without argo_cd.
    snap.discovered_kinds.push(kind_ref(
        "argoproj.io",
        "v1alpha1",
        "Rollout",
        "rollouts",
        true,
    ));
    let flags = detect_cluster_ecosystem_modules(&snap);
    assert!(!flags.argo_cd);
    assert!(flags.argo_rollouts);
    assert!(flags.show_argo_cd_section());

    // Adding Application activates argo_cd.
    snap.discovered_kinds.push(kind_ref(
        "argoproj.io",
        "v1alpha1",
        "Application",
        "applications",
        true,
    ));
    let flags = detect_cluster_ecosystem_modules(&snap);
    assert!(flags.argo_cd);
}

#[test]
fn ecosystem_detection_covers_flux_eso_dra_gpu_and_autoscalers() {
    let mut snap = ClusterSnapshot {
        cluster_id: cid(),
        discovered_kinds: vec![
            kind_ref(
                "kustomize.toolkit.fluxcd.io",
                "v1",
                "Kustomization",
                "kustomizations",
                true,
            ),
            kind_ref(
                "generators.external-secrets.io",
                "v1alpha1",
                "Password",
                "passwords",
                true,
            ),
            kind_ref("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
            kind_ref("karpenter.sh", "v1", "NodePool", "nodepools", false),
            kind_ref(
                "autoscaling.k8s.io",
                "v1",
                "VerticalPodAutoscaler",
                "verticalpodautoscalers",
                true,
            ),
        ],
        ..ClusterSnapshot::default()
    };

    // Node with MIG in extra_columns["Accelerators"] triggers dra_or_gpu.
    let mut mig_node = rec(ResourceKindRef::node(), None, "gpu-mig-1", "uid-mig", None);
    mig_node.extra_columns.insert(
        "Accelerators".to_owned(),
        "2× nvidia.com/mig-1g.5gb".to_owned(),
    );
    push_rec(&mut snap, mig_node);

    // Cluster autoscaler ConfigMap triggers cluster_autoscaler.
    push_rec(
        &mut snap,
        rec(
            kind_ref("", "v1", "ConfigMap", "configmaps", true),
            Some("kube-system"),
            "cluster-autoscaler-status",
            "uid-ca-cm",
            Some(json!({"data": {"status": "Health: Healthy"}})),
        ),
    );

    let flags = detect_cluster_ecosystem_modules(&snap);
    assert!(flags.flux_cd);
    assert!(flags.external_secrets);
    assert!(flags.dra_or_gpu);
    assert!(flags.keda);
    assert!(flags.karpenter);
    assert!(flags.vpa);
    assert!(flags.cluster_autoscaler);
    assert!(!flags.argo_cd);

    // Zero GPU value must NOT trigger dra_or_gpu.
    let mut zero_gpu_snap = ClusterSnapshot {
        cluster_id: cid(),
        ..ClusterSnapshot::default()
    };
    let mut zero_node = rec(
        ResourceKindRef::node(),
        None,
        "cpu-only",
        "uid-cpu",
        Some(json!({
            "status": {
                "allocatable": {"cpu": "4", "nvidia.com/gpu": "0"},
                "capacity": {"cpu": "4", "nvidia.com/gpu": "0"}
            }
        })),
    );
    zero_node
        .extra_columns
        .insert("Accelerators".to_owned(), "0× nvidia.com/gpu".to_owned());
    push_rec(&mut zero_gpu_snap, zero_node);
    assert!(!detect_cluster_ecosystem_modules(&zero_gpu_snap).dra_or_gpu);

    // Raw JSON habana.ai/gaudi triggers dra_or_gpu.
    let mut gaudi_snap = ClusterSnapshot {
        cluster_id: cid(),
        ..ClusterSnapshot::default()
    };
    push_rec(
        &mut gaudi_snap,
        rec(
            ResourceKindRef::node(),
            None,
            "gaudi-1",
            "uid-gaudi",
            Some(json!({"status": {"allocatable": {"habana.ai/gaudi": "8"}}})),
        ),
    );
    assert!(detect_cluster_ecosystem_modules(&gaudi_snap).dra_or_gpu);

    // DRA ResourceSlice triggers dra_or_gpu.
    let mut dra_snap = ClusterSnapshot {
        cluster_id: cid(),
        discovered_kinds: vec![kind_ref(
            "resource.k8s.io",
            "v1",
            "ResourceSlice",
            "resourceslices",
            false,
        )],
        ..ClusterSnapshot::default()
    };
    assert!(detect_cluster_ecosystem_modules(&dra_snap).dra_or_gpu);
    dra_snap.discovered_kinds.clear();
    assert!(!detect_cluster_ecosystem_modules(&dra_snap).dra_or_gpu);
}

#[test]
fn autoscaling_karpenter_limit_drift_expiring_spot_keda_hpa_and_events() {
    // 2026-06-01T12:00:00Z in epoch ms
    let now_ms = 1_780_315_200_000_i64;
    // Created 9 hours ago for a 10h expireAfter -> 10% TTL left -> expiring soon!
    let created_9h_ago = "2026-06-01T03:00:00Z";
    // Created 2 hours ago for a 10h expireAfter -> 80% TTL left -> NOT expiring soon.
    let created_2h_ago = "2026-06-01T10:00:00Z";

    let node_pools = vec![
        json!({
            "metadata": {"name": "general", "uid": "np-1"},
            "spec": {
                "limits": {"cpu": "100"},
                "template": {"spec": {"expireAfter": "10h"}}
            },
            "status": {
                "resources": {"cpu": "98", "memory": "200Gi", "nodes": 4},
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        }),
        json!({
            "metadata": {"name": "gpu", "uid": "np-2"},
            "spec": {
                "limits": {"cpu": "64"},
                "template": {"spec": {"expireAfter": "10h"}}
            },
            "status": {
                "resources": {"cpu": "16", "memory": "64Gi", "nodes": 1},
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        }),
    ];

    let node_claims = vec![
        json!({
            "metadata": {
                "name": "gen-claim-1",
                "uid": "nc-1",
                "creationTimestamp": created_9h_ago,
                "labels": {
                    "karpenter.sh/nodepool": "general",
                    "karpenter.sh/capacity-type": "spot"
                }
            },
            "status": {
                "nodeName": "node-gen-1",
                "conditions": [
                    {"type": "Ready", "status": "True"},
                    {"type": "Drifted", "status": "True", "message": "AMI drift detected"}
                ]
            }
        }),
        json!({
            "metadata": {
                "name": "gpu-claim-1",
                "uid": "nc-2",
                "creationTimestamp": created_2h_ago,
                "labels": {
                    "karpenter.sh/nodepool": "gpu",
                    "karpenter.sh/capacity-type": "on-demand"
                }
            },
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "Unknown", "reason": "Launching"}
                ]
            }
        }),
    ];

    let nodes = vec![json!({
        "metadata": {
            "name": "node-gen-1",
            "labels": {
                "karpenter.sh/nodepool": "general",
                "karpenter.sh/capacity-type": "spot"
            }
        },
        "status": {
            "allocatable": {"cpu": "10", "memory": "32Gi"},
            "conditions": [{"type": "Ready", "status": "True"}]
        }
    })];

    let pods = vec![
        json!({
            "metadata": {"name": "api-1", "namespace": "prod", "uid": "p-1"},
            "spec": {
                "nodeName": "node-gen-1",
                "containers": [{"name": "api", "resources": {"requests": {"cpu": "5"}}}]
            },
            "status": {"phase": "Running"}
        }),
        // Terminal pod MUST be excluded from cpu_requested_pct!
        json!({
            "metadata": {"name": "done-job", "namespace": "prod", "uid": "p-done"},
            "spec": {
                "nodeName": "node-gen-1",
                "containers": [{"name": "job", "resources": {"requests": {"cpu": "4"}}}]
            },
            "status": {"phase": "Succeeded"}
        }),
        // Pending unschedulable nominated pod
        json!({
            "metadata": {"name": "ml-batch", "namespace": "ml", "uid": "p-pend"},
            "spec": {"containers": [{"name": "train"}]},
            "status": {
                "phase": "Pending",
                "nominatedNodeName": "node-gen-1",
                "conditions": [{
                    "type": "PodScheduled",
                    "status": "False",
                    "reason": "Unschedulable",
                    "message": "0/1 nodes are available: Insufficient cpu"
                }]
            }
        }),
        // Controller pods for operator running detection
        json!({
            "metadata": {"name": "keda-operator-abc", "namespace": "keda"},
            "spec": {"containers": [{"name": "keda-operator", "image": "ghcr.io/kedacore/keda:2.15"}]},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
        }),
        json!({
            "metadata": {"name": "karpenter-xyz", "namespace": "karpenter"},
            "spec": {"containers": [{"name": "controller", "image": "public.ecr.aws/karpenter/controller:1.0"}]},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}]}
        }),
    ];

    let hpas = vec![
        json!({
            "metadata": {"name": "web-hpa", "namespace": "prod", "uid": "hpa-1"},
            "spec": {"minReplicas": 2, "maxReplicas": 10},
            "status": {
                "currentReplicas": 10,
                "desiredReplicas": 12,
                "conditions": [{"type": "ScalingLimited", "status": "True"}]
            }
        }),
        json!({
            "metadata": {"name": "worker-hpa", "namespace": "prod", "uid": "hpa-2"},
            "spec": {"minReplicas": 1, "maxReplicas": 20},
            "status": {
                "currentReplicas": 4,
                "desiredReplicas": 4,
                "conditions": [{"type": "ScalingActive", "status": "True"}]
            }
        }),
    ];

    let scaled_objects = vec![
        json!({
            "metadata": {"name": "orders-so", "namespace": "prod", "uid": "so-1"},
            "status": {"conditions": [
                {"type": "Ready", "status": "False", "reason": "ScalerError", "message": "Kafka auth failed"}
            ]}
        }),
        json!({
            "metadata": {
                "name": "email-so",
                "namespace": "prod",
                "uid": "so-2",
                "annotations": {"autoscaling.keda.sh/paused-replicas": "0"}
            },
            "status": {"conditions": [{"type": "Ready", "status": "True"}]}
        }),
        json!({
            "metadata": {"name": "billing-so", "namespace": "prod", "uid": "so-3"},
            "status": {"conditions": [
                {"type": "Ready", "status": "True"},
                {"type": "Active", "status": "True"}
            ]}
        }),
    ];

    let events = vec![
        json!({
            "type": "Normal",
            "reason": "SuccessfulRescale",
            "lastTimestamp": "2026-06-01T11:55:00Z",
            "involvedObject": {"kind": "HorizontalPodAutoscaler", "name": "worker-hpa", "namespace": "prod"},
            "message": "New size: 4",
            "count": 2
        }),
        json!({
            "type": "Warning",
            "reason": "FailedScheduling",
            "lastTimestamp": "2026-06-01T11:59:00Z",
            "involvedObject": {"kind": "Pod", "name": "ml-batch", "namespace": "ml"},
            "message": "Insufficient cpu",
            "count": 5
        }),
        // Non-scaling event should be excluded.
        json!({
            "type": "Normal",
            "reason": "Pulled",
            "lastTimestamp": "2026-06-01T11:58:00Z",
            "involvedObject": {"kind": "Pod", "name": "api-1", "namespace": "prod"},
            "message": "Successfully pulled image"
        }),
    ];

    let report = analyze_autoscaling_raw(
        &cid(),
        None,
        now_ms,
        &hpas,
        &scaled_objects,
        &[],
        &node_pools,
        &node_claims,
        &[],
        None,
        &nodes,
        &pods,
        &events,
    );

    assert_eq!(report.overall_status, AutoScalingOverallStatus::Blocked);
    assert!(report.keda_installed);
    assert!(report.karpenter_installed);

    let keda_op = report.operators.iter().find(|o| o.name == "KEDA").unwrap();
    assert_eq!(keda_op.state, AutoScalingOperatorState::Running);
    let karp_op = report
        .operators
        .iter()
        .find(|o| o.name == "Karpenter")
        .unwrap();
    assert_eq!(karp_op.state, AutoScalingOperatorState::Degraded);
    let vpa_op = report.operators.iter().find(|o| o.name == "VPA").unwrap();
    assert_eq!(vpa_op.state, AutoScalingOperatorState::NotInstalled);

    assert_eq!(report.kpis.scaled_objects_total, 3);
    assert_eq!(report.kpis.scaled_objects_active, 1);
    assert_eq!(report.kpis.scaled_objects_failing, 1);
    assert_eq!(report.kpis.scaled_objects_paused, 1);
    assert_eq!(report.kpis.hpas_total, 2);
    assert_eq!(report.kpis.hpas_at_max, 1);
    assert_eq!(report.kpis.hpas_scaling_freely, 1);
    assert_eq!(report.kpis.pending_pods_total, 1);
    assert_eq!(report.kpis.pending_pods_nominated, 1);
    assert_eq!(report.kpis.node_pools_total, 2);
    assert_eq!(report.kpis.node_pools_at_limit, 1);
    assert_eq!(report.kpis.node_claims_total, 2);
    assert_eq!(report.kpis.node_claims_ready, 1);
    assert_eq!(report.kpis.node_claims_launching, 1);

    let gen_pool = report
        .node_pools
        .iter()
        .find(|p| p.name == "general")
        .unwrap();
    assert!(!gen_pool.is_virtual);
    assert_eq!(gen_pool.status, NodePoolStatus::AtLimit);
    assert!(
        gen_pool
            .message
            .contains("Cannot grow: cpu at its limit of 100 cores"),
        "unexpected message: {}",
        gen_pool.message
    );
    assert_eq!(gen_pool.spot_count, 1);
    assert_eq!(gen_pool.expiring_soon_count, 1);
    assert_eq!(gen_pool.drifted_count, 1);
    assert!((gen_pool.cpu_requested_pct - 50.0).abs() < 0.01);

    // NeedsAttention ordering: Error items (Failing ScaledObject, AtLimit NodePool w/ unschedulable) before Warnings.
    assert_eq!(
        report.needs_attention[0].category,
        ScalingAttentionCategory::Failing
    );
    assert_eq!(report.needs_attention[0].name, "orders-so");
    assert!(report.needs_attention[0].can_pause_keda);
    assert_eq!(report.needs_attention[0].severity, HealthLevel::Error);

    let paused = report
        .needs_attention
        .iter()
        .find(|i| i.category == ScalingAttentionCategory::Paused)
        .unwrap();
    assert!(paused.is_paused);
    assert!(paused.can_pause_keda);

    // Recent scaling activity excludes Pulled and sorts newest-first.
    assert_eq!(report.recent_activity.len(), 2);
    assert_eq!(report.recent_activity[0].reason, "FailedScheduling");
    assert_eq!(report.recent_activity[0].count, 5);
    assert_eq!(report.recent_activity[1].reason, "SuccessfulRescale");
}

#[test]
fn autoscaling_virtual_node_pool_fallback_and_cluster_autoscaler_cm() {
    let nodes = vec![
        json!({
            "metadata": {
                "name": "eks-a-1",
                "labels": {
                    "eks.amazonaws.com/nodegroup": "eks-general-ng",
                    "eks.amazonaws.com/capacityType": "SPOT"
                }
            },
            "status": {
                "allocatable": {"cpu": "4", "memory": "16Gi"},
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        }),
        json!({
            "metadata": {
                "name": "eks-a-2",
                "labels": {
                    "eks.amazonaws.com/nodegroup": "eks-general-ng"
                }
            },
            "status": {
                "allocatable": {"cpu": "4", "memory": "16Gi"},
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        }),
        json!({
            "metadata": {
                "name": "gke-gpu-1",
                "labels": {
                    "cloud.google.com/gke-nodepool": "gke-pool"
                }
            },
            "status": {
                "allocatable": {"cpu": "8", "memory": "32Gi"},
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        }),
    ];

    let ca_cm = json!({
        "metadata": {"name": "cluster-autoscaler-status", "namespace": "kube-system"},
        "data": {
            "status": r#"
Cluster-wide:
  Health:
    Status: Healthy
    NodeCounts:
      registered:
        total: 3
        ready: 3
NodeGroups:
  - Name: eks-general-ng
    Health:
      Status: Healthy
    MaxSize: 2
"#
        }
    });

    let report = analyze_autoscaling_raw(
        &cid(),
        None,
        0,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        Some(&ca_cm),
        &nodes,
        &[],
        &[],
    );

    assert_eq!(report.overall_status, AutoScalingOverallStatus::Healthy);
    assert_eq!(
        report.cluster_autoscaler_summary.as_deref(),
        Some("Health: Healthy (3/3 nodes ready)")
    );
    assert_eq!(report.node_pools.len(), 2);

    let eks = report
        .node_pools
        .iter()
        .find(|p| p.name == "eks-general-ng")
        .unwrap();
    assert!(eks.is_virtual);
    assert_eq!(eks.nodes_total, 2);
    assert_eq!(eks.nodes_max, Some(2));
    assert_eq!(eks.spot_count, 1);
    assert_eq!(eks.status, NodePoolStatus::AtLimit);

    let ca_op = report
        .operators
        .iter()
        .find(|o| o.name == "Cluster Autoscaler")
        .unwrap();
    assert_eq!(ca_op.state, AutoScalingOperatorState::CrdsOnly);
}

#[test]
fn autoscaling_snapshot_wrapper_delegates_and_respects_namespace_scope() {
    let mut snap = ClusterSnapshot {
        cluster_id: cid(),
        discovered_kinds: vec![kind_ref(
            "keda.sh",
            "v1alpha1",
            "ScaledObject",
            "scaledobjects",
            true,
        )],
        ..ClusterSnapshot::default()
    };
    push_rec(
        &mut snap,
        rec(
            kind_ref("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
            Some("team-a"),
            "so-a",
            "uid-so-a",
            Some(json!({
                "metadata": {"name": "so-a", "namespace": "team-a", "uid": "uid-so-a"},
                "status": {"conditions": [{"type": "Ready", "status": "True"}, {"type": "Active", "status": "True"}]}
            })),
        ),
    );
    push_rec(
        &mut snap,
        rec(
            kind_ref("keda.sh", "v1alpha1", "ScaledObject", "scaledobjects", true),
            Some("team-b"),
            "so-b",
            "uid-so-b",
            Some(json!({
                "metadata": {"name": "so-b", "namespace": "team-b", "uid": "uid-so-b"},
                "status": {"conditions": [{"type": "Ready", "status": "False"}]}
            })),
        ),
    );

    let r_a = analyze_autoscaling(&snap, &NamespaceScope::Named("team-a".to_owned()), 0);
    assert_eq!(r_a.kpis.scaled_objects_total, 1);
    assert_eq!(r_a.kpis.scaled_objects_failing, 0);
    assert_eq!(r_a.overall_status, AutoScalingOverallStatus::Healthy);
    assert!(r_a.keda_installed);

    let r_all = analyze_autoscaling(&snap, &NamespaceScope::All, 0);
    assert_eq!(r_all.kpis.scaled_objects_total, 2);
    assert_eq!(r_all.kpis.scaled_objects_failing, 1);
    assert_eq!(r_all.overall_status, AutoScalingOverallStatus::Blocked);
}

#[test]
fn device_resources_gpu_matrix_dra_join_orphans_classes_and_templates() {
    let nodes = vec![
        json!({
            "metadata": {"name": "gpu-node-1", "uid": "n-1"},
            "status": {
                "capacity": {
                    "nvidia.com/gpu": "4",
                    "nvidia.com/mig-1g.5gb": "7"
                },
                "allocatable": {
                    "nvidia.com/gpu": "4",
                    "nvidia.com/mig-1g.5gb": "7"
                },
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        }),
        json!({
            "metadata": {"name": "gaudi-node-2", "uid": "n-2"},
            "status": {
                "capacity": {"habana.ai/gaudi": "8"},
                "allocatable": {"habana.ai/gaudi": "8"},
                "conditions": [{"type": "Ready", "status": "True"}]
            }
        }),
    ];

    let pods = vec![
        json!({
            "metadata": {"name": "trainer", "namespace": "ml", "uid": "pod-1"},
            "spec": {
                "nodeName": "gpu-node-1",
                "containers": [{"name": "c", "resources": {"requests": {"nvidia.com/gpu": "2"}}}]
            },
            "status": {"phase": "Running"}
        }),
        json!({
            "metadata": {"name": "mig-worker", "namespace": "ml", "uid": "pod-2"},
            "spec": {
                "nodeName": "gpu-node-1",
                "containers": [{"name": "c", "resources": {"limits": {"nvidia.com/mig-1g.5gb": "3"}}}]
            },
            "status": {"phase": "Running"}
        }),
        // Terminal pod must not count toward requested GPUs.
        json!({
            "metadata": {"name": "finished", "namespace": "ml", "uid": "pod-done"},
            "spec": {
                "nodeName": "gpu-node-1",
                "containers": [{"name": "c", "resources": {"requests": {"nvidia.com/gpu": "2"}}}]
            },
            "status": {"phase": "Failed"}
        }),
    ];

    let slices = vec![json!({
        "apiVersion": "resource.k8s.io/v1",
        "metadata": {"name": "gpu-node-1-slice", "uid": "rs-1"},
        "spec": {
            "driver": "gpu.nvidia.com",
            "pool": {"name": "pool-a"},
            "nodeName": "gpu-node-1",
            "devices": [{"name": "gpu-0"}, {"name": "gpu-1"}, {"name": "gpu-2"}]
        }
    })];

    let claims = vec![
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "metadata": {"name": "in-use-claim", "namespace": "ml", "uid": "rc-1"},
            "spec": {"devices": {"requests": [{"name": "req0", "deviceClassName": "gpu.nvidia.com"}]}},
            "status": {
                "allocation": {
                    "devices": {
                        "results": [{"driver": "gpu.nvidia.com", "pool": "pool-a", "device": "gpu-0"}]
                    }
                },
                "reservedFor": [{"resource": "pods", "name": "trainer", "uid": "pod-1"}]
            }
        }),
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "metadata": {"name": "orphaned-claim", "namespace": "ml", "uid": "rc-2"},
            "spec": {"devices": {"requests": [{"name": "req0", "deviceClassName": "gpu.nvidia.com"}]}},
            "status": {
                "allocation": {
                    "devices": {
                        "results": [{"driver": "gpu.nvidia.com", "pool": "pool-a", "device": "gpu-1"}]
                    }
                },
                "reservedFor": []
            }
        }),
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "metadata": {"name": "pending-claim", "namespace": "ml", "uid": "rc-3"},
            "spec": {"devices": {"requests": [{"name": "req0", "deviceClassName": "gpu.nvidia.com"}]}},
            "status": {}
        }),
    ];

    let classes = vec![json!({
        "apiVersion": "resource.k8s.io/v1",
        "metadata": {"name": "gpu.nvidia.com", "uid": "dc-1"},
        "spec": {
            "selectors": [
                {"cel": {"expression": "device.driver == \"gpu.nvidia.com\" && device.attributes.type == \"h100\""}},
                {"cel": {"expression": "device.driver == 'gpu.amd.com'"}}
            ]
        }
    })];

    let templates = vec![json!({
        "apiVersion": "resource.k8s.io/v1",
        "metadata": {"name": "gpu-template", "namespace": "ml", "uid": "rct-1"},
        "spec": {
            "spec": {
                "devices": {
                    "requests": [{
                        "name": "r1",
                        "deviceClassName": "gpu.nvidia.com",
                        "allocationMode": "ExactCount"
                    }]
                }
            }
        }
    })];

    let report = analyze_device_resources_raw(
        &cid(),
        None,
        Some("v1".to_owned()),
        &nodes,
        &pods,
        &claims,
        &templates,
        &classes,
        &slices,
    );

    assert_eq!(report.total_gpu_allocatable, 4 + 7 + 8);
    assert_eq!(report.total_gpu_requested, 2 + 3);
    assert_eq!(report.total_dra_devices, 3);
    assert_eq!(report.total_dra_allocated, 2);
    assert_eq!(report.pending_claims_count, 1);
    assert_eq!(report.orphaned_claims_count, 1);

    let slice = &report.slices[0];
    assert_eq!(slice.devices_total, 3);
    assert_eq!(slice.devices_allocated, 2);
    assert_eq!(
        slice.devices[0].allocated_by_claim.as_deref(),
        Some("in-use-claim")
    );
    assert_eq!(
        slice.devices[1].allocated_by_claim.as_deref(),
        Some("orphaned-claim")
    );
    assert!(slice.devices[2].allocated_by_claim.is_none());

    let gpu_node = report
        .nodes
        .iter()
        .find(|n| n.node_name == "gpu-node-1")
        .unwrap();
    assert_eq!(gpu_node.dra_slice_count, 1);
    assert_eq!(gpu_node.dra_devices_allocated, 2);
    assert_eq!(gpu_node.dra_devices_total, 3);

    let orphaned = report
        .claims
        .iter()
        .find(|c| c.name == "orphaned-claim")
        .unwrap();
    assert_eq!(orphaned.state, DraClaimState::Orphaned);
    let in_use = report
        .claims
        .iter()
        .find(|c| c.name == "in-use-claim")
        .unwrap();
    assert_eq!(in_use.state, DraClaimState::AllocatedInUse);
    assert_eq!(
        in_use.consumers[0].pod_key.as_ref().unwrap().name,
        "trainer"
    );
    let pending = report
        .claims
        .iter()
        .find(|c| c.name == "pending-claim")
        .unwrap();
    assert_eq!(pending.state, DraClaimState::Pending);

    assert_eq!(
        report.classes[0].drivers,
        vec!["gpu.amd.com", "gpu.nvidia.com"]
    );
    assert_eq!(report.classes[0].selector_count, 2);
    assert_eq!(report.templates[0].device_classes, vec!["gpu.nvidia.com"]);
    assert_eq!(
        report.templates[0].allocation_mode.as_deref(),
        Some("ExactCount")
    );

    // Snapshot wrapper smoke check
    let mut snap = ClusterSnapshot {
        cluster_id: cid(),
        ..ClusterSnapshot::default()
    };
    push_rec(
        &mut snap,
        rec(
            kind_ref(
                "resource.k8s.io",
                "v1",
                "ResourceSlice",
                "resourceslices",
                false,
            ),
            None,
            "gpu-node-1-slice",
            "rs-1",
            Some(slices[0].clone()),
        ),
    );
    let snap_report = analyze_device_resources(&snap, &NamespaceScope::All);
    assert_eq!(snap_report.slices.len(), 1);
    assert_eq!(snap_report.dra_api_version.as_deref(), Some("v1"));
}

#[test]
fn eso_six_families_consumer_counts_and_strict_redaction() {
    let secret_val = "SUPER_SECRET_VALUE_DO_NOT_LEAK";
    let webhook_token = "WEBHOOK_BEARER_TOKEN_XYZ";

    let external_secrets = vec![
        json!({
            "apiVersion": "external-secrets.io/v1",
            "metadata": {"name": "db-creds", "namespace": "app", "uid": "es-1"},
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": {"kind": "ClusterSecretStore", "name": "aws-prod"},
                "target": {"name": "db-secret"}
            },
            "status": {
                "refreshTime": "2026-06-01T11:00:00Z",
                "conditions": [{"type": "Ready", "status": "True", "reason": "SecretSynced"}]
            }
        }),
        json!({
            "apiVersion": "external-secrets.io/v1",
            "metadata": {"name": "api-key", "namespace": "app", "uid": "es-2"},
            "spec": {
                "secretStoreRef": {"kind": "SecretStore", "name": "vault-app"}
            },
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "status": "False",
                    "reason": "SecretSyncedError",
                    "message": format!("auth failed with Bearer {webhook_token} token=mysecret123")
                }]
            }
        }),
    ];

    let secret_stores = vec![json!({
        "apiVersion": "external-secrets.io/v1",
        "metadata": {"name": "vault-app", "namespace": "app", "uid": "ss-1"},
        "spec": {
            "provider": {
                "vault": {
                    "server": "https://vault.internal",
                    "auth": {"kubernetes": {"role": "app-role"}}
                }
            }
        },
        "status": {
            "conditions": [{
                "type": "Ready",
                "status": "False",
                "message": "InvalidProviderConfig: password=hunter2"
            }]
        }
    })];

    let cluster_secret_stores = vec![json!({
        "apiVersion": "external-secrets.io/v1",
        "metadata": {"name": "aws-prod", "uid": "css-1"},
        "spec": {
            "provider": {
                "aws": {
                    "service": "SecretsManager",
                    "auth": {"jwt": {"serviceAccountRef": {"name": "eso"}}}
                }
            }
        },
        "status": {
            "conditions": [{"type": "Ready", "status": "True", "message": "store validated"}]
        }
    })];

    let cluster_external_secrets = vec![json!({
        "apiVersion": "external-secrets.io/v1",
        "metadata": {"name": "global-tls", "uid": "ces-1"},
        "spec": {
            "externalSecretName": "tls-cert",
            "externalSecretSpec": {
                "secretStoreRef": {"kind": "ClusterSecretStore", "name": "aws-prod"}
            }
        },
        "status": {
            "provisionedNamespaces": ["ns1", "ns2"],
            "failedNamespaces": [],
            "conditions": [{"type": "Ready", "status": "True"}]
        }
    })];

    let push_secrets = vec![json!({
        "apiVersion": "external-secrets.io/v1alpha1",
        "metadata": {"name": "push-app-key", "namespace": "app", "uid": "ps-1"},
        "spec": {
            "selector": {"secret": {"name": "local-key"}},
            "secretStoreRefs": [
                {"kind": "ClusterSecretStore", "name": "aws-prod"},
                {"kind": "SecretStore", "name": "vault-app"}
            ]
        },
        "status": {"conditions": [{"type": "Ready", "status": "True"}]}
    })];

    let generators = vec![
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "Fake",
            "metadata": {"name": "fake-gen", "namespace": "app", "uid": "g-1"},
            "spec": {"data": {"password": secret_val, "token": "TOP_SECRET_2"}}
        }),
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "Webhook",
            "metadata": {"name": "wh-gen", "namespace": "app", "uid": "g-2"},
            "spec": {
                "method": "POST",
                "url": "https://user:pass@secret.example.com/api?key=abc",
                "headers": {"Authorization": format!("Bearer {webhook_token}")}
            }
        }),
    ];

    let report = analyze_external_secrets_raw(
        &cid(),
        None,
        Some("v1".to_owned()),
        &external_secrets,
        &secret_stores,
        &cluster_secret_stores,
        &cluster_external_secrets,
        &push_secrets,
        &generators,
    );

    assert_eq!(report.kpis.external_secrets_total, 2);
    assert_eq!(report.kpis.external_secrets_synced, 1);
    assert_eq!(report.kpis.external_secrets_error, 1);
    assert_eq!(report.kpis.stores_total, 2);
    assert_eq!(report.kpis.stores_valid, 1);
    assert_eq!(report.kpis.stores_invalid, 1);
    assert_eq!(report.kpis.cluster_external_secrets_total, 1);
    assert_eq!(report.kpis.cluster_external_secrets_ready, 1);
    assert_eq!(report.kpis.push_secrets_total, 1);
    assert_eq!(report.kpis.push_secrets_synced, 1);
    assert_eq!(report.kpis.generators_total, 2);

    let aws_store = report.stores.iter().find(|s| s.name == "aws-prod").unwrap();
    assert_eq!(aws_store.provider, "aws.secretsmanager");
    assert_eq!(aws_store.auth_method.as_deref(), Some("jwt"));
    assert_eq!(aws_store.connectivity_status, "Valid");
    assert_eq!(aws_store.consumer_count, 3); // 1 ES + 1 CES + 1 PushSecret

    let vault_store = report
        .stores
        .iter()
        .find(|s| s.name == "vault-app")
        .unwrap();
    assert_eq!(vault_store.provider, "vault");
    assert_eq!(vault_store.auth_method.as_deref(), Some("kubernetes"));
    assert_eq!(vault_store.connectivity_status, "InvalidProviderConfig");
    assert_eq!(vault_store.consumer_count, 2); // 1 ES + 1 PushSecret
    assert!(
        !vault_store
            .message
            .as_deref()
            .unwrap_or("")
            .contains("hunter2")
    );

    // Verify redaction on ExternalSecret error message and generators.
    let err_es = report
        .external_secrets
        .iter()
        .find(|e| e.name == "api-key")
        .unwrap();
    let es_msg = err_es.message.as_deref().unwrap_or("");
    assert!(!es_msg.contains(webhook_token));
    assert!(!es_msg.contains("mysecret123"));

    let fake_gen = report
        .generators
        .iter()
        .find(|g| g.name == "fake-gen")
        .unwrap();
    assert!(!fake_gen.summary.contains(secret_val));
    assert!(!fake_gen.summary.contains("TOP_SECRET_2"));
    assert!(fake_gen.summary.contains("2 keys"));

    let wh_gen = report
        .generators
        .iter()
        .find(|g| g.name == "wh-gen")
        .unwrap();
    assert!(!wh_gen.summary.contains(webhook_token));
    assert!(!wh_gen.summary.contains("user:pass"));
    assert!(!wh_gen.summary.contains("key=abc"));
    assert!(wh_gen.summary.contains("https://secret.example.com"));

    // Snapshot wrapper check
    let mut snap = ClusterSnapshot {
        cluster_id: cid(),
        ..ClusterSnapshot::default()
    };
    push_rec(
        &mut snap,
        rec(
            kind_ref(
                "external-secrets.io",
                "v1",
                "ExternalSecret",
                "externalsecrets",
                true,
            ),
            Some("app"),
            "db-creds",
            "es-1",
            Some(external_secrets[0].clone()),
        ),
    );
    push_rec(
        &mut snap,
        rec(
            kind_ref(
                "generators.external-secrets.io",
                "v1alpha1",
                "Fake",
                "fakes",
                true,
            ),
            Some("app"),
            "fake-gen",
            "g-1",
            Some(generators[0].clone()),
        ),
    );
    let snap_report = analyze_external_secrets(&snap, &NamespaceScope::All);
    assert_eq!(snap_report.external_secrets.len(), 1);
    assert_eq!(snap_report.generators.len(), 1);
    assert_eq!(snap_report.eso_api_version.as_deref(), Some("v1"));
}

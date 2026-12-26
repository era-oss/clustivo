//! Pure-Rust Auto Scaling Dashboard analysis engine (KEDA, HPA, Karpenter, VPA,
//! Cluster Autoscaler, Virtual Node Pools, Pending Pods, and Scaling Activity Events).
//!
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use std::collections::BTreeMap;

use clustivo_types::{
    AutoScalingKpis, AutoScalingOperatorState, AutoScalingOperatorStatus, AutoScalingOverallStatus,
    AutoScalingReport, ClusterId, ClusterSnapshot, CpuMillicores, HealthLevel, MemoryBytes,
    NamespaceScope, NodePoolScalingRow, NodePoolStatus, ObjectKey, ResourceCategory,
    ResourceKindRef, ResourceUid, ScalingActivityEvent, ScalingAttentionCategory,
    ScalingAttentionItem,
};
use serde_json::Value;

use crate::helpers::{
    event_target_obj, extract_event_timestamp_ms, json_at, json_str, json_u64,
    parse_rfc3339_epoch_ms, pluralize_k8s_kind,
};

const AT_LIMIT_RATIO: f64 = 0.98;
const EXPIRING_SOON_REMAINING_RATIO: f64 = 0.20;

const SCALING_EVENT_KINDS: &[&str] = &[
    "ScaledObject",
    "ScaledJob",
    "HorizontalPodAutoscaler",
    "VerticalPodAutoscaler",
    "NodePool",
    "NodeClaim",
];

const SCALING_EVENT_REASONS: &[&str] = &[
    "FailedScheduling",
    "TriggeredScaleUp",
    "NotTriggerScaleUp",
    "ScaleDown",
    "SuccessfulRescale",
    "FailedGetResourceMetric",
    "Nominated",
    "Disrupted",
    "Evicted",
];

#[derive(Clone, Copy, Debug, Default)]
struct CrdHints {
    keda: bool,
    karpenter: bool,
    vpa: bool,
}

/// Analyzes autoscaling health and diagnostics from a [`ClusterSnapshot`].
#[must_use]
pub fn analyze_autoscaling(
    snapshot: &ClusterSnapshot,
    ns_scope: &NamespaceScope,
    now_epoch_ms: i64,
) -> AutoScalingReport {
    let mut hpas = Vec::new();
    let mut scaled_objects = Vec::new();
    let mut scaled_jobs = Vec::new();
    let mut node_pools = Vec::new();
    let mut node_claims = Vec::new();
    let mut vpas = Vec::new();
    let mut cluster_autoscaler_cm: Option<&Value> = None;
    let mut nodes: Vec<&Value> = Vec::new();
    let mut pods: Vec<&Value> = Vec::new();
    let mut events: Vec<&Value> = Vec::new();

    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            let Some(json) = rec.summary_json.as_deref() else {
                continue;
            };
            let kind = rec.key.kind.kind.as_str();
            let ns = rec.key.namespace.as_deref();
            match kind {
                "HorizontalPodAutoscaler" if ns_scope.matches(ns) => hpas.push(json),
                "ScaledObject" if ns_scope.matches(ns) => scaled_objects.push(json),
                "ScaledJob" if ns_scope.matches(ns) => scaled_jobs.push(json),
                "NodePool" => node_pools.push(json),
                "NodeClaim" => node_claims.push(json),
                "VerticalPodAutoscaler" if ns_scope.matches(ns) => vpas.push(json),
                "ConfigMap"
                    if ns == Some("kube-system") && rec.key.name == "cluster-autoscaler-status" =>
                {
                    cluster_autoscaler_cm = Some(json);
                }
                "Node" => nodes.push(json),
                "Pod" => pods.push(json),
                "Event" => {
                    let is_cluster_scaling_kind = event_target_obj(json)
                        .and_then(|o| o.get("kind").and_then(Value::as_str))
                        .is_some_and(|k| matches!(k, "NodePool" | "NodeClaim" | "Node"));
                    if ns_scope.matches(ns) || is_cluster_scaling_kind {
                        events.push(json);
                    }
                }
                _ => {}
            }
        }
    }

    let mut hints = CrdHints::default();
    for kind_ref in &snapshot.discovered_kinds {
        let g = kind_ref.group.to_ascii_lowercase();
        let k = kind_ref.kind.as_str();
        if g == "keda.sh" && matches!(k, "ScaledObject" | "ScaledJob") {
            hints.keda = true;
        }
        if g == "karpenter.sh" && matches!(k, "NodePool" | "NodeClaim") {
            hints.karpenter = true;
        }
        if g == "autoscaling.k8s.io" && k == "VerticalPodAutoscaler" {
            hints.vpa = true;
        }
    }

    let namespace = match ns_scope {
        NamespaceScope::Named(n) => Some(n.as_str()),
        NamespaceScope::All | NamespaceScope::Multiple(_) => None,
    };

    // For `Multiple`, namespaced records are already pre-filtered above; filter pending pods too.
    let pending_filter = if matches!(ns_scope, NamespaceScope::Multiple(_)) {
        Some(ns_scope)
    } else {
        None
    };

    analyze_autoscaling_impl(
        &snapshot.cluster_id,
        namespace,
        now_epoch_ms,
        &hpas,
        &scaled_objects,
        &scaled_jobs,
        &node_pools,
        &node_claims,
        &vpas,
        cluster_autoscaler_cm,
        &nodes,
        &pods,
        &events,
        hints,
        pending_filter,
    )
}

/// Analyzes autoscaling health directly from raw Kubernetes JSON lists.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn analyze_autoscaling_raw(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    now_epoch_ms: i64,
    hpas: &[Value],
    scaled_objects: &[Value],
    scaled_jobs: &[Value],
    node_pools: &[Value],
    node_claims: &[Value],
    vpas: &[Value],
    cluster_autoscaler_cm: Option<&Value>,
    nodes: &[Value],
    pods: &[Value],
    events: &[Value],
) -> AutoScalingReport {
    let hpa_refs: Vec<&Value> = hpas.iter().collect();
    let so_refs: Vec<&Value> = scaled_objects.iter().collect();
    let sj_refs: Vec<&Value> = scaled_jobs.iter().collect();
    let np_refs: Vec<&Value> = node_pools.iter().collect();
    let nc_refs: Vec<&Value> = node_claims.iter().collect();
    let vpa_refs: Vec<&Value> = vpas.iter().collect();
    let node_refs: Vec<&Value> = nodes.iter().collect();
    let pod_refs: Vec<&Value> = pods.iter().collect();
    let event_refs: Vec<&Value> = events.iter().collect();
    analyze_autoscaling_impl(
        cluster_id,
        namespace,
        now_epoch_ms,
        &hpa_refs,
        &so_refs,
        &sj_refs,
        &np_refs,
        &nc_refs,
        &vpa_refs,
        cluster_autoscaler_cm,
        &node_refs,
        &pod_refs,
        &event_refs,
        CrdHints::default(),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn analyze_autoscaling_impl(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    now_epoch_ms: i64,
    hpas: &[&Value],
    scaled_objects: &[&Value],
    scaled_jobs: &[&Value],
    node_pools: &[&Value],
    node_claims: &[&Value],
    vpas: &[&Value],
    cluster_autoscaler_cm: Option<&Value>,
    nodes: &[&Value],
    pods: &[&Value],
    events: &[&Value],
    crd_hints: CrdHints,
    extra_ns_filter: Option<&NamespaceScope>,
) -> AutoScalingReport {
    let matches_ns = |obj_ns: Option<&str>| -> bool {
        if let Some(target) = namespace
            && obj_ns != Some(target)
        {
            return false;
        }
        if let Some(scope) = extra_ns_filter {
            return scope.matches(obj_ns);
        }
        true
    };

    let ca_status = cluster_autoscaler_cm.and_then(parse_cluster_autoscaler_status);

    let keda_has_crds = crd_hints.keda || !scaled_objects.is_empty() || !scaled_jobs.is_empty();
    let karpenter_has_crds =
        crd_hints.karpenter || !node_pools.is_empty() || !node_claims.is_empty();
    let vpa_has_crds = crd_hints.vpa || !vpas.is_empty();

    let operators = detect_operator_statuses(
        pods,
        keda_has_crds,
        karpenter_has_crds,
        vpa_has_crds,
        ca_status.as_ref(),
    );
    let keda_installed = operators
        .iter()
        .any(|o| o.name == "KEDA" && o.state != AutoScalingOperatorState::NotInstalled);
    let karpenter_installed = operators
        .iter()
        .any(|o| o.name == "Karpenter" && o.state != AutoScalingOperatorState::NotInstalled);

    // Index non-terminal pod CPU requests per node.
    let mut cpu_req_by_node_m: BTreeMap<String, u64> = BTreeMap::new();
    let mut pending_pods_total = 0usize;
    let mut pending_pods_nominated = 0usize;
    let mut has_unschedulable_pending = false;
    let mut needs_attention = Vec::new();

    for &pod in pods {
        let phase = json_str(pod, &["status", "phase"]).unwrap_or("");
        let is_terminal = matches!(phase, "Succeeded" | "Failed" | "Completed");

        if !is_terminal
            && let Some(nn) = json_str(pod, &["spec", "nodeName"])
            && !nn.is_empty()
        {
            let req = pod_cpu_request_m(pod);
            *cpu_req_by_node_m.entry(nn.to_owned()).or_insert(0) += req;
        }

        let pod_ns = json_str(pod, &["metadata", "namespace"]);
        if phase.eq_ignore_ascii_case("Pending") && matches_ns(pod_ns) {
            pending_pods_total += 1;
            let nominated =
                json_str(pod, &["status", "nominatedNodeName"]).is_some_and(|s| !s.is_empty());
            if nominated {
                pending_pods_nominated += 1;
            }
            let sched_cond = find_condition(pod, "PodScheduled");
            let unschedulable = matches!(
                sched_cond,
                Some((Some("False"), Some(r), _)) if r.contains("Unschedulable")
            );
            if unschedulable {
                has_unschedulable_pending = true;
            }
            let reason = sched_cond
                .and_then(|(_, r, _)| r)
                .filter(|s| !s.is_empty())
                .unwrap_or("Pending");
            let msg = sched_cond
                .and_then(|(_, _, m)| m)
                .filter(|s| !s.is_empty())
                .unwrap_or("Pod is pending scheduling");
            let name = json_str(pod, &["metadata", "name"]).unwrap_or("unknown");
            let uid = json_str(pod, &["metadata", "uid"]).unwrap_or("");
            needs_attention.push(ScalingAttentionItem {
                severity: HealthLevel::Warning,
                category: ScalingAttentionCategory::Pending,
                kind: "Pod".to_owned(),
                name: name.to_owned(),
                namespace: pod_ns.map(str::to_owned),
                reason: reason.to_owned(),
                message: msg.to_owned(),
                key: make_key(
                    cluster_id,
                    ResourceKindRef::pod(),
                    pod_ns.map(str::to_owned),
                    name,
                    uid,
                ),
                is_paused: false,
                can_pause_keda: false,
            });
        }
    }

    // Build node lookup for CPU allocatable, readiness, and spot flags.
    let node_infos: Vec<NodeInfo> = nodes
        .iter()
        .map(|n| extract_node_info(n, &cpu_req_by_node_m))
        .collect();
    let node_info_by_name: BTreeMap<&str, &NodeInfo> =
        node_infos.iter().map(|i| (i.name.as_str(), i)).collect();

    // NodeClaim counters & drifted attention items.
    let mut node_claims_ready = 0usize;
    let node_claims_total = node_claims.len();
    let mut node_claims_launching = 0usize;
    let mut has_drifted_claim = false;
    let mut claims_by_pool: BTreeMap<String, Vec<&Value>> = BTreeMap::new();

    for &claim in node_claims {
        let ready_cond = find_condition(claim, "Ready");
        let ready_status = ready_cond.and_then(|(s, _, _)| s);
        let is_ready = ready_status == Some("True");
        if is_ready {
            node_claims_ready += 1;
        } else {
            let deleting = json_str(claim, &["metadata", "deletionTimestamp"]).is_some();
            if !deleting && ready_status != Some("False") {
                node_claims_launching += 1;
            }
        }

        let drifted_cond = find_condition(claim, "Drifted");
        if matches!(drifted_cond, Some((Some("True"), _, _))) {
            has_drifted_claim = true;
            let name = json_str(claim, &["metadata", "name"]).unwrap_or("unknown");
            let uid = json_str(claim, &["metadata", "uid"]).unwrap_or("");
            let msg = drifted_cond
                .and_then(|(_, _, m)| m)
                .filter(|s| !s.is_empty())
                .unwrap_or("NodeClaim drifted from NodePool spec");
            needs_attention.push(ScalingAttentionItem {
                severity: HealthLevel::Warning,
                category: ScalingAttentionCategory::Drifted,
                kind: "NodeClaim".to_owned(),
                name: name.to_owned(),
                namespace: None,
                reason: "Drifted".to_owned(),
                message: msg.to_owned(),
                key: make_key(
                    cluster_id,
                    karpenter_kind("NodeClaim", "nodeclaims"),
                    None,
                    name,
                    uid,
                ),
                is_paused: false,
                can_pause_keda: false,
            });
        }

        if let Some(pool) = json_str(claim, &["metadata", "labels", "karpenter.sh/nodepool"])
            && !pool.is_empty()
        {
            claims_by_pool
                .entry(pool.to_owned())
                .or_default()
                .push(claim);
        }
    }

    // NodePool diagnostics (Karpenter NodePools or virtual node pool fallback).
    let mut node_pool_rows = if !node_pools.is_empty() {
        build_karpenter_node_pools(
            cluster_id,
            now_epoch_ms,
            node_pools,
            &claims_by_pool,
            &node_infos,
            &node_info_by_name,
        )
    } else {
        build_virtual_node_pools(&node_infos, ca_status.as_ref())
    };
    node_pool_rows.sort_by(|a, b| {
        node_pool_status_rank(b.status)
            .cmp(&node_pool_status_rank(a.status))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut node_pools_ready = 0usize;
    let mut node_pools_at_limit = 0usize;
    let node_pools_total = node_pool_rows.len();

    for pool in &node_pool_rows {
        match pool.status {
            NodePoolStatus::Ready => node_pools_ready += 1,
            NodePoolStatus::AtLimit => {
                node_pools_at_limit += 1;
                let key = pool.object_key.clone().unwrap_or_else(|| {
                    make_key(
                        cluster_id,
                        karpenter_kind("NodePool", "nodepools"),
                        None,
                        &pool.name,
                        "",
                    )
                });
                needs_attention.push(ScalingAttentionItem {
                    severity: if has_unschedulable_pending {
                        HealthLevel::Error
                    } else {
                        HealthLevel::Warning
                    },
                    category: ScalingAttentionCategory::AtLimit,
                    kind: "NodePool".to_owned(),
                    name: pool.name.clone(),
                    namespace: None,
                    reason: "AtLimit".to_owned(),
                    message: pool.message.clone(),
                    key,
                    is_paused: false,
                    can_pause_keda: false,
                });
            }
            NodePoolStatus::Drifted | NodePoolStatus::Degraded => {}
        }
    }

    // HPAs
    let mut hpas_total = 0usize;
    let mut hpas_scaling_freely = 0usize;
    let mut hpas_at_max = 0usize;

    for &hpa in hpas {
        let ns = json_str(hpa, &["metadata", "namespace"]);
        if !matches_ns(ns) {
            continue;
        }
        hpas_total += 1;
        let max_replicas = json_u64(hpa, &["spec", "maxReplicas"]).unwrap_or(1);
        let current = json_u64(hpa, &["status", "currentReplicas"]).unwrap_or(0);
        let desired = json_u64(hpa, &["status", "desiredReplicas"]).unwrap_or(current);
        let scaling_limited = matches!(
            find_condition(hpa, "ScalingLimited"),
            Some((Some("True"), _, _))
        );
        let scaling_active_false = matches!(
            find_condition(hpa, "ScalingActive"),
            Some((Some("False"), _, _))
        );
        let at_max = max_replicas > 0 && (current >= max_replicas || desired >= max_replicas);

        if at_max || (scaling_limited && desired >= max_replicas) {
            hpas_at_max += 1;
            let name = json_str(hpa, &["metadata", "name"]).unwrap_or("unknown");
            let uid = json_str(hpa, &["metadata", "uid"]).unwrap_or("");
            let msg = format!("{current}/{max_replicas} replicas (desired {desired})");
            needs_attention.push(ScalingAttentionItem {
                severity: HealthLevel::Warning,
                category: ScalingAttentionCategory::AtLimit,
                kind: "HorizontalPodAutoscaler".to_owned(),
                name: name.to_owned(),
                namespace: ns.map(str::to_owned),
                reason: "ScalingLimited".to_owned(),
                message: msg,
                key: make_key(
                    cluster_id,
                    ResourceKindRef {
                        group: "autoscaling".to_owned(),
                        version: "v2".to_owned(),
                        kind: "HorizontalPodAutoscaler".to_owned(),
                        plural: "horizontalpodautoscalers".to_owned(),
                        namespaced: true,
                        short_names: vec!["hpa".to_owned()],
                        category: ResourceCategory::Workloads,
                    },
                    ns.map(str::to_owned),
                    name,
                    uid,
                ),
                is_paused: false,
                can_pause_keda: false,
            });
        } else if !scaling_active_false {
            hpas_scaling_freely += 1;
        }
    }

    // KEDA ScaledObjects
    let mut scaled_objects_total = 0usize;
    let mut scaled_objects_active = 0usize;
    let mut scaled_objects_failing = 0usize;
    let mut scaled_objects_paused = 0usize;

    for &so in scaled_objects {
        let ns = json_str(so, &["metadata", "namespace"]);
        if !matches_ns(ns) {
            continue;
        }
        scaled_objects_total += 1;
        let name = json_str(so, &["metadata", "name"]).unwrap_or("unknown");
        let uid = json_str(so, &["metadata", "uid"]).unwrap_or("");
        let ann = json_at(so, &["metadata", "annotations"]).and_then(Value::as_object);
        let paused_ann = ann.is_some_and(|m| {
            m.contains_key("autoscaling.keda.sh/paused")
                || m.contains_key("autoscaling.keda.sh/paused-replicas")
        });
        let paused_cond = matches!(find_condition(so, "Paused"), Some((Some("True"), _, _)));
        let is_paused = paused_ann || paused_cond;
        let ready_cond = find_condition(so, "Ready");
        let active_cond = find_condition(so, "Active");

        let so_key = make_key(
            cluster_id,
            keda_kind("ScaledObject", "scaledobjects"),
            ns.map(str::to_owned),
            name,
            uid,
        );

        if is_paused {
            scaled_objects_paused += 1;
            let msg = find_condition(so, "Paused")
                .and_then(|(_, _, m)| m)
                .filter(|s| !s.is_empty())
                .unwrap_or("ScaledObject is paused");
            needs_attention.push(ScalingAttentionItem {
                severity: HealthLevel::Warning,
                category: ScalingAttentionCategory::Paused,
                kind: "ScaledObject".to_owned(),
                name: name.to_owned(),
                namespace: ns.map(str::to_owned),
                reason: "Paused".to_owned(),
                message: msg.to_owned(),
                key: so_key,
                is_paused: true,
                can_pause_keda: true,
            });
        } else if matches!(ready_cond, Some((Some("False"), _, _))) {
            scaled_objects_failing += 1;
            let reason = ready_cond
                .and_then(|(_, r, _)| r)
                .filter(|s| !s.is_empty())
                .unwrap_or("NotReady");
            let msg = ready_cond
                .and_then(|(_, _, m)| m)
                .filter(|s| !s.is_empty())
                .unwrap_or("ScaledObject is not ready");
            needs_attention.push(ScalingAttentionItem {
                severity: HealthLevel::Error,
                category: ScalingAttentionCategory::Failing,
                kind: "ScaledObject".to_owned(),
                name: name.to_owned(),
                namespace: ns.map(str::to_owned),
                reason: reason.to_owned(),
                message: msg.to_owned(),
                key: so_key,
                is_paused: false,
                can_pause_keda: true,
            });
        } else if matches!(active_cond, Some((Some("True"), _, _)))
            || (active_cond.is_none() && matches!(ready_cond, Some((Some("True"), _, _))))
        {
            scaled_objects_active += 1;
        }
    }

    // KEDA ScaledJobs failing/paused surface in NeedsAttention without mutating keda ScaledObject flag.
    for &sj in scaled_jobs {
        let ns = json_str(sj, &["metadata", "namespace"]);
        if !matches_ns(ns) {
            continue;
        }
        let ready_cond = find_condition(sj, "Ready");
        if matches!(ready_cond, Some((Some("False"), _, _))) {
            let name = json_str(sj, &["metadata", "name"]).unwrap_or("unknown");
            let uid = json_str(sj, &["metadata", "uid"]).unwrap_or("");
            let reason = ready_cond
                .and_then(|(_, r, _)| r)
                .filter(|s| !s.is_empty())
                .unwrap_or("NotReady");
            let msg = ready_cond
                .and_then(|(_, _, m)| m)
                .filter(|s| !s.is_empty())
                .unwrap_or("ScaledJob is not ready");
            needs_attention.push(ScalingAttentionItem {
                severity: HealthLevel::Error,
                category: ScalingAttentionCategory::Failing,
                kind: "ScaledJob".to_owned(),
                name: name.to_owned(),
                namespace: ns.map(str::to_owned),
                reason: reason.to_owned(),
                message: msg.to_owned(),
                key: make_key(
                    cluster_id,
                    keda_kind("ScaledJob", "scaledjobs"),
                    ns.map(str::to_owned),
                    name,
                    uid,
                ),
                is_paused: false,
                can_pause_keda: false,
            });
        }
    }

    needs_attention.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| category_rank(a.category).cmp(&category_rank(b.category)))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Recent scaling activity events
    let recent_activity = collect_scaling_events(cluster_id, namespace, extra_ns_filter, events);

    let vpa_count = vpas
        .iter()
        .filter(|v| matches_ns(json_str(v, &["metadata", "namespace"])))
        .count();

    let kpis = AutoScalingKpis {
        scaled_objects_active,
        scaled_objects_total,
        scaled_objects_failing,
        scaled_objects_paused,
        hpas_scaling_freely,
        hpas_total,
        hpas_at_max,
        pending_pods_total,
        pending_pods_nominated,
        node_pools_ready,
        node_pools_total,
        node_pools_at_limit,
        node_claims_ready,
        node_claims_total,
        node_claims_launching,
    };

    let overall_status = if (kpis.node_pools_at_limit > 0 && has_unschedulable_pending)
        || kpis.scaled_objects_failing > 0
    {
        AutoScalingOverallStatus::Blocked
    } else if kpis.hpas_at_max > 0
        || kpis.pending_pods_total > 0
        || has_drifted_claim
        || kpis.scaled_objects_paused > 0
    {
        AutoScalingOverallStatus::Degraded
    } else {
        AutoScalingOverallStatus::Healthy
    };

    AutoScalingReport {
        cluster_id: cluster_id.clone(),
        namespace: namespace.map(str::to_owned),
        generated_epoch_ms: now_epoch_ms,
        overall_status,
        operators,
        kpis,
        node_pools: node_pool_rows,
        needs_attention,
        recent_activity,
        vpa_count,
        keda_installed,
        karpenter_installed,
        cluster_autoscaler_summary: ca_status.map(|s| s.summary),
    }
}

struct NodeInfo {
    name: String,
    pool_label: String,
    is_ready: bool,
    is_spot: bool,
    cpu_alloc_m: u64,
    cpu_req_m: u64,
    mem_alloc_gib: f64,
    karpenter_pool: Option<String>,
}

fn extract_node_info(node: &Value, cpu_req_by_node_m: &BTreeMap<String, u64>) -> NodeInfo {
    let name = json_str(node, &["metadata", "name"])
        .unwrap_or("unknown")
        .to_owned();
    let labels = json_at(node, &["metadata", "labels"]).and_then(Value::as_object);
    let get_label = |k: &str| labels.and_then(|m| m.get(k)).and_then(Value::as_str);

    let karpenter_pool = get_label("karpenter.sh/nodepool")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let pool_label = detect_pool_label_from_json(labels);
    let is_ready = matches!(find_condition(node, "Ready"), Some((Some("True"), _, _)));
    let is_spot = [
        ("eks.amazonaws.com/capacityType", "SPOT"),
        ("karpenter.sh/capacity-type", "spot"),
        ("cloud.google.com/gke-spot", "true"),
        ("cloud.google.com/gke-preemptible", "true"),
        ("kubernetes.azure.com/scalesetpriority", "spot"),
        ("node-lifecycle", "spot"),
    ]
    .iter()
    .any(|(k, expected)| get_label(k).is_some_and(|v| v.trim().eq_ignore_ascii_case(expected)));

    let cpu_alloc_m = json_at(node, &["status", "allocatable", "cpu"])
        .and_then(parse_cpu_millicores)
        .unwrap_or(0);
    let mem_alloc_gib = json_at(node, &["status", "allocatable", "memory"])
        .and_then(parse_mem_gib)
        .unwrap_or(0.0);
    let cpu_req_m = cpu_req_by_node_m.get(&name).copied().unwrap_or(0);

    NodeInfo {
        name,
        pool_label,
        is_ready,
        is_spot,
        cpu_alloc_m,
        cpu_req_m,
        mem_alloc_gib,
        karpenter_pool,
    }
}

fn detect_pool_label_from_json(labels: Option<&serde_json::Map<String, Value>>) -> String {
    let Some(map) = labels else {
        return "default-pool".to_owned();
    };
    for key in [
        "eks.amazonaws.com/nodegroup",
        "karpenter.sh/nodepool",
        "cloud.google.com/gke-nodepool",
        "kubernetes.azure.com/agentpool",
        "agentpool",
        "node.clustivo.io/pool",
        "k3s.io/node-pool",
    ] {
        if let Some(v) = map.get(key).and_then(Value::as_str)
            && !v.is_empty()
        {
            return v.to_owned();
        }
    }
    for k in map.keys() {
        if let Some(role) = k.strip_prefix("node-role.kubernetes.io/")
            && !role.is_empty()
        {
            return role.to_owned();
        }
    }
    "default-pool".to_owned()
}

fn build_karpenter_node_pools(
    cluster_id: &ClusterId,
    now_epoch_ms: i64,
    node_pools: &[&Value],
    claims_by_pool: &BTreeMap<String, Vec<&Value>>,
    node_infos: &[NodeInfo],
    node_info_by_name: &BTreeMap<&str, &NodeInfo>,
) -> Vec<NodePoolScalingRow> {
    let mut rows = Vec::with_capacity(node_pools.len());

    for &pool in node_pools {
        let name = json_str(pool, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(pool, &["metadata", "uid"]).unwrap_or("");
        let pool_claims = claims_by_pool.get(&name).map(Vec::as_slice).unwrap_or(&[]);
        let pool_nodes: Vec<&NodeInfo> = node_infos
            .iter()
            .filter(|n| n.karpenter_pool.as_deref() == Some(name.as_str()))
            .collect();

        let (nodes_total, nodes_ready, not_ready_count) = if !pool_nodes.is_empty() {
            let total = pool_nodes.len();
            let ready = pool_nodes.iter().filter(|n| n.is_ready).count();
            (total, ready, total.saturating_sub(ready))
        } else if !pool_claims.is_empty() {
            let total = pool_claims.len();
            let ready = pool_claims
                .iter()
                .filter(|c| matches!(find_condition(c, "Ready"), Some((Some("True"), _, _))))
                .count();
            (total, ready, total.saturating_sub(ready))
        } else {
            let total = json_u64(pool, &["status", "resources", "nodes"])
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            let is_ready = matches!(find_condition(pool, "Ready"), Some((Some("True"), _, _)));
            let ready = if is_ready { total } else { 0 };
            (total, ready, total.saturating_sub(ready))
        };

        let cpu_limit_cores = json_at(pool, &["spec", "limits", "cpu"]).and_then(parse_cpu_cores);
        let mem_limit_gib = json_at(pool, &["spec", "limits", "memory"]).and_then(parse_mem_gib);

        let sum_node_cpu_alloc_m: u64 = pool_nodes.iter().map(|n| n.cpu_alloc_m).sum();
        let sum_node_cpu_req_m: u64 = pool_nodes.iter().map(|n| n.cpu_req_m).sum();
        let sum_node_mem_gib: f64 = pool_nodes.iter().map(|n| n.mem_alloc_gib).sum();

        let cpu_used_cores = json_at(pool, &["status", "resources", "cpu"])
            .and_then(parse_cpu_cores)
            .unwrap_or_else(|| sum_node_cpu_alloc_m as f64 / 1000.0);
        let mem_used_gib = json_at(pool, &["status", "resources", "memory"])
            .and_then(parse_mem_gib)
            .unwrap_or(sum_node_mem_gib);

        let cpu_requested_pct = if sum_node_cpu_alloc_m > 0 {
            (sum_node_cpu_req_m as f64 / sum_node_cpu_alloc_m as f64) * 100.0
        } else {
            0.0
        };

        let mut spot_count = 0usize;
        let mut drifted_count = 0usize;
        let mut expiring_soon_count = 0usize;
        let expire_after_secs = json_str(pool, &["spec", "template", "spec", "expireAfter"])
            .and_then(parse_go_duration_secs);

        if !pool_claims.is_empty() {
            for claim in pool_claims {
                let is_spot =
                    json_str(claim, &["metadata", "labels", "karpenter.sh/capacity-type"])
                        .is_some_and(|v| v.eq_ignore_ascii_case("spot"));
                let node_spot = json_str(claim, &["status", "nodeName"])
                    .and_then(|nn| node_info_by_name.get(nn))
                    .is_some_and(|n| n.is_spot);
                if is_spot || node_spot {
                    spot_count += 1;
                }
                if matches!(find_condition(claim, "Drifted"), Some((Some("True"), _, _))) {
                    drifted_count += 1;
                }
                if let Some(ttl_secs) = expire_after_secs
                    && ttl_secs > 0
                    && let Some(created_ms) = json_str(claim, &["metadata", "creationTimestamp"])
                        .and_then(parse_rfc3339_epoch_ms)
                {
                    let ttl_ms = ttl_secs.saturating_mul(1000);
                    let elapsed_ms = now_epoch_ms.saturating_sub(created_ms);
                    let remaining_ms = ttl_ms.saturating_sub(elapsed_ms);
                    if elapsed_ms >= 0
                        && (remaining_ms as f64) <= (ttl_ms as f64) * EXPIRING_SOON_REMAINING_RATIO
                    {
                        expiring_soon_count += 1;
                    }
                }
            }
        } else {
            spot_count = pool_nodes.iter().filter(|n| n.is_spot).count();
        }

        let cpu_at_limit =
            cpu_limit_cores.is_some_and(|lim| lim > 0.0 && cpu_used_cores >= lim * AT_LIMIT_RATIO);
        let mem_at_limit =
            mem_limit_gib.is_some_and(|lim| lim > 0.0 && mem_used_gib >= lim * AT_LIMIT_RATIO);
        let pool_ready_false = matches!(find_condition(pool, "Ready"), Some((Some("False"), _, _)));

        let (status, mut message) = if cpu_at_limit {
            let lim = cpu_limit_cores.unwrap_or(0.0);
            (
                NodePoolStatus::AtLimit,
                format!(
                    "Cannot grow: cpu at its limit of {} cores",
                    format_limit_num(lim)
                ),
            )
        } else if mem_at_limit {
            let lim = mem_limit_gib.unwrap_or(0.0);
            (
                NodePoolStatus::AtLimit,
                format!(
                    "Cannot grow: memory at its limit of {} GiB",
                    format_limit_num(lim)
                ),
            )
        } else if drifted_count > 0 {
            (NodePoolStatus::Drifted, format!("{drifted_count} drifted"))
        } else if not_ready_count > 0 || pool_ready_false {
            (
                NodePoolStatus::Degraded,
                if not_ready_count > 0 {
                    format!("{not_ready_count} not ready")
                } else {
                    "NodePool NotReady".to_owned()
                },
            )
        } else {
            (NodePoolStatus::Ready, String::new())
        };

        let mut tags = Vec::new();
        if not_ready_count > 0 && status != NodePoolStatus::Degraded {
            tags.push(format!("{not_ready_count} not ready"));
        }
        if expiring_soon_count > 0 {
            tags.push(format!("{expiring_soon_count} expiring soon"));
        }
        if spot_count > 0 {
            tags.push(format!("{spot_count} spot"));
        }
        if !tags.is_empty() {
            let suffix = tags.join(" · ");
            if message.is_empty() {
                message = suffix;
            } else {
                message = format!("{message} · {suffix}");
            }
        }

        rows.push(NodePoolScalingRow {
            name: name.clone(),
            status,
            is_virtual: false,
            nodes_ready,
            nodes_total,
            nodes_max: None,
            cpu_used_cores,
            cpu_limit_cores,
            cpu_requested_pct,
            mem_used_gib,
            mem_limit_gib,
            spot_count,
            expiring_soon_count,
            drifted_count,
            not_ready_count,
            message,
            object_key: Some(make_key(
                cluster_id,
                karpenter_kind("NodePool", "nodepools"),
                None,
                &name,
                uid,
            )),
        });
    }

    rows
}

fn build_virtual_node_pools(
    node_infos: &[NodeInfo],
    ca_status: Option<&ClusterAutoscalerStatus>,
) -> Vec<NodePoolScalingRow> {
    if node_infos.is_empty() {
        return Vec::new();
    }
    let mut groups: BTreeMap<String, Vec<&NodeInfo>> = BTreeMap::new();
    for info in node_infos {
        groups
            .entry(info.pool_label.clone())
            .or_default()
            .push(info);
    }

    let mut rows = Vec::with_capacity(groups.len());
    for (pool_name, members) in groups {
        let nodes_total = members.len();
        let nodes_ready = members.iter().filter(|n| n.is_ready).count();
        let not_ready_count = nodes_total.saturating_sub(nodes_ready);
        let spot_count = members.iter().filter(|n| n.is_spot).count();
        let sum_cpu_alloc_m: u64 = members.iter().map(|n| n.cpu_alloc_m).sum();
        let sum_cpu_req_m: u64 = members.iter().map(|n| n.cpu_req_m).sum();
        let mem_used_gib: f64 = members.iter().map(|n| n.mem_alloc_gib).sum();
        let cpu_used_cores = sum_cpu_alloc_m as f64 / 1000.0;
        let cpu_requested_pct = if sum_cpu_alloc_m > 0 {
            (sum_cpu_req_m as f64 / sum_cpu_alloc_m as f64) * 100.0
        } else {
            0.0
        };

        let ca_ng = ca_status.and_then(|s| {
            s.node_groups
                .iter()
                .find(|ng| ng.name == pool_name || ng.name.contains(&pool_name))
        });
        let nodes_max = ca_ng.and_then(|ng| ng.max_size);

        let (status, mut message) = if let Some(max) = nodes_max
            && max > 0
            && nodes_total >= max
        {
            (
                NodePoolStatus::AtLimit,
                format!("Cannot grow: node group at its max of {max} nodes"),
            )
        } else if not_ready_count > 0 {
            (
                NodePoolStatus::Degraded,
                format!("{not_ready_count} not ready"),
            )
        } else {
            (
                NodePoolStatus::Ready,
                "Virtual pool from node labels".to_owned(),
            )
        };

        if spot_count > 0 {
            message = format!("{message} · {spot_count} spot");
        }

        rows.push(NodePoolScalingRow {
            name: pool_name,
            status,
            is_virtual: true,
            nodes_ready,
            nodes_total,
            nodes_max,
            cpu_used_cores,
            cpu_limit_cores: None,
            cpu_requested_pct,
            mem_used_gib,
            mem_limit_gib: None,
            spot_count,
            expiring_soon_count: 0,
            drifted_count: 0,
            not_ready_count,
            message,
            object_key: None,
        });
    }

    rows
}

fn detect_operator_statuses(
    pods: &[&Value],
    keda_has_crds: bool,
    karpenter_has_crds: bool,
    vpa_has_crds: bool,
    ca_status: Option<&ClusterAutoscalerStatus>,
) -> Vec<AutoScalingOperatorStatus> {
    let mut keda_pods = (0usize, 0usize);
    let mut karpenter_pods = (0usize, 0usize);
    let mut vpa_pods = (0usize, 0usize);
    let mut ca_pods = (0usize, 0usize);

    for &pod in pods {
        let ready = is_pod_ready(pod);
        if is_keda_controller_pod(pod) {
            keda_pods.0 += 1;
            if ready {
                keda_pods.1 += 1;
            }
        }
        if is_karpenter_controller_pod(pod) {
            karpenter_pods.0 += 1;
            if ready {
                karpenter_pods.1 += 1;
            }
        }
        if is_vpa_controller_pod(pod) {
            vpa_pods.0 += 1;
            if ready {
                vpa_pods.1 += 1;
            }
        }
        if is_cluster_autoscaler_pod(pod) {
            ca_pods.0 += 1;
            if ready {
                ca_pods.1 += 1;
            }
        }
    }

    let make_status = |name: &str, counts: (usize, usize), has_crds: bool| {
        let (total, ready) = counts;
        let (state, detail) = if total > 0 && ready == total {
            (
                AutoScalingOperatorState::Running,
                Some(format!("{ready}/{total} pods ready")),
            )
        } else if total > 0 {
            (
                AutoScalingOperatorState::Degraded,
                Some(format!("{ready}/{total} pods ready")),
            )
        } else if has_crds {
            (
                AutoScalingOperatorState::CrdsOnly,
                Some("CRDs detected".to_owned()),
            )
        } else {
            (AutoScalingOperatorState::NotInstalled, None)
        };
        AutoScalingOperatorStatus {
            name: name.to_owned(),
            state,
            detail,
            pod_count: total,
        }
    };

    let ca_entry = {
        let (total, ready) = ca_pods;
        let cm_unhealthy = ca_status.is_some_and(|s| {
            s.health
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case("Unhealthy"))
        });
        let (state, detail) = if total > 0 && ready == total && !cm_unhealthy {
            (
                AutoScalingOperatorState::Running,
                ca_status
                    .map(|s| s.summary.clone())
                    .or_else(|| Some(format!("{ready}/{total} pods ready"))),
            )
        } else if total > 0 {
            (
                AutoScalingOperatorState::Degraded,
                ca_status
                    .map(|s| s.summary.clone())
                    .or_else(|| Some(format!("{ready}/{total} pods ready"))),
            )
        } else if let Some(status) = ca_status {
            (
                if cm_unhealthy {
                    AutoScalingOperatorState::Degraded
                } else {
                    AutoScalingOperatorState::CrdsOnly
                },
                Some(status.summary.clone()),
            )
        } else {
            (AutoScalingOperatorState::NotInstalled, None)
        };
        AutoScalingOperatorStatus {
            name: "Cluster Autoscaler".to_owned(),
            state,
            detail,
            pod_count: total,
        }
    };

    vec![
        make_status("KEDA", keda_pods, keda_has_crds),
        make_status("Karpenter", karpenter_pods, karpenter_has_crds),
        make_status("VPA", vpa_pods, vpa_has_crds),
        ca_entry,
    ]
}

fn is_pod_ready(pod: &Value) -> bool {
    let phase = json_str(pod, &["status", "phase"]).unwrap_or("");
    if phase != "Running" {
        return false;
    }
    if let Some((status, _, _)) = find_condition(pod, "Ready") {
        return status == Some("True");
    }
    json_at(pod, &["status", "containerStatuses"])
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            !arr.is_empty()
                && arr
                    .iter()
                    .all(|cs| cs.get("ready").and_then(Value::as_bool) == Some(true))
        })
}

fn pod_matches_any_token(pod: &Value, tokens: &[&str]) -> bool {
    let name = json_str(pod, &["metadata", "name"])
        .unwrap_or("")
        .to_ascii_lowercase();
    if tokens.iter().any(|t| name.contains(t)) {
        return true;
    }
    if let Some(labels) = json_at(pod, &["metadata", "labels"]).and_then(Value::as_object) {
        for key in [
            "app",
            "app.kubernetes.io/name",
            "app.kubernetes.io/component",
        ] {
            if let Some(v) = labels.get(key).and_then(Value::as_str) {
                let lower = v.to_ascii_lowercase();
                if tokens.iter().any(|t| lower == *t || lower.contains(t)) {
                    return true;
                }
            }
        }
    }
    if let Some(containers) = json_at(pod, &["spec", "containers"]).and_then(Value::as_array) {
        for c in containers {
            let cname = c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let image = c
                .get("image")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if tokens
                .iter()
                .any(|t| cname.contains(t) || image.contains(t))
            {
                return true;
            }
        }
    }
    false
}

fn is_keda_controller_pod(pod: &Value) -> bool {
    pod_matches_any_token(
        pod,
        &[
            "keda-operator",
            "keda-metrics-apiserver",
            "keda-admission-webhooks",
        ],
    )
}

fn is_karpenter_controller_pod(pod: &Value) -> bool {
    pod_matches_any_token(pod, &["karpenter"])
}

fn is_vpa_controller_pod(pod: &Value) -> bool {
    pod_matches_any_token(
        pod,
        &["vpa-recommender", "vpa-updater", "vpa-admission-controller"],
    )
}

pub(crate) fn is_cluster_autoscaler_pod(pod: &Value) -> bool {
    pod_matches_any_token(pod, &["cluster-autoscaler"])
}

#[derive(Clone, Debug, Default)]
struct ClusterAutoscalerNodeGroup {
    name: String,
    max_size: Option<usize>,
}

#[derive(Clone, Debug, Default)]
struct ClusterAutoscalerStatus {
    health: Option<String>,
    summary: String,
    node_groups: Vec<ClusterAutoscalerNodeGroup>,
}

fn parse_cluster_autoscaler_status(cm: &Value) -> Option<ClusterAutoscalerStatus> {
    let text = json_str(cm, &["data", "status"])?;
    let mut health: Option<String> = None;
    let mut registered_total: Option<usize> = None;
    let mut registered_ready: Option<usize> = None;
    let mut node_groups = Vec::new();

    let mut in_cluster_wide = false;
    let mut in_node_groups = false;
    let mut in_registered = false;
    let mut current_ng: Option<ClusterAutoscalerNodeGroup> = None;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.len().saturating_sub(raw_line.trim_start().len());

        if indent == 0 {
            if let Some(ng) = current_ng.take() {
                node_groups.push(ng);
            }
            in_cluster_wide = trimmed.starts_with("Cluster-wide:");
            in_node_groups = trimmed.starts_with("NodeGroups:");
            in_registered = false;
            if let Some(rest) = trimmed.strip_prefix("Health:") {
                let h = rest.split_whitespace().next().unwrap_or("");
                if !h.is_empty() {
                    health = Some(h.to_owned());
                }
            }
            continue;
        }

        if in_cluster_wide {
            if let Some(rest) = trimmed.strip_prefix("Status:")
                && health.is_none()
            {
                health = Some(rest.trim().to_owned());
            } else if trimmed == "registered:" {
                in_registered = true;
            } else if in_registered {
                if let Some(rest) = trimmed.strip_prefix("total:") {
                    registered_total = rest.trim().parse::<usize>().ok();
                } else if let Some(rest) = trimmed.strip_prefix("ready:") {
                    registered_ready = rest.trim().parse::<usize>().ok();
                } else if indent <= 4 {
                    in_registered = false;
                }
            }
            continue;
        }

        if in_node_groups {
            if let Some(rest) = trimmed.strip_prefix("- Name:") {
                if let Some(ng) = current_ng.take() {
                    node_groups.push(ng);
                }
                current_ng = Some(ClusterAutoscalerNodeGroup {
                    name: rest.trim().to_owned(),
                    max_size: None,
                });
            } else if let Some(ng) = current_ng.as_mut() {
                if let Some(rest) = trimmed.strip_prefix("Name:")
                    && ng.name.is_empty()
                {
                    ng.name = rest.trim().to_owned();
                } else if let Some(rest) = trimmed
                    .strip_prefix("MaxSize:")
                    .or_else(|| trimmed.strip_prefix("maxSize:"))
                {
                    ng.max_size = rest.trim().parse::<usize>().ok();
                }
            }
        }
    }

    if let Some(ng) = current_ng {
        node_groups.push(ng);
    }

    let summary = match (&health, registered_ready, registered_total) {
        (Some(h), Some(r), Some(t)) => format!("Health: {h} ({r}/{t} nodes ready)"),
        (Some(h), _, _) => format!("Health: {h}"),
        (None, Some(r), Some(t)) => format!("{r}/{t} nodes ready"),
        (None, _, _) if !node_groups.is_empty() => {
            format!("{} node groups", node_groups.len())
        }
        _ => "Cluster Autoscaler status available".to_owned(),
    };

    Some(ClusterAutoscalerStatus {
        health,
        summary,
        node_groups,
    })
}

fn collect_scaling_events(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    extra_ns_filter: Option<&NamespaceScope>,
    events: &[&Value],
) -> Vec<ScalingActivityEvent> {
    let mut out = Vec::new();
    for &ev in events {
        let target = event_target_obj(ev);
        let involved_kind = target
            .and_then(|o| o.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let reason = json_str(ev, &["reason"]).unwrap_or("");

        let kind_match = SCALING_EVENT_KINDS
            .iter()
            .any(|k| involved_kind.eq_ignore_ascii_case(k));
        let reason_match = SCALING_EVENT_REASONS
            .iter()
            .any(|r| reason.eq_ignore_ascii_case(r));
        if !kind_match && !reason_match {
            continue;
        }

        let involved_ns = target
            .and_then(|o| o.get("namespace"))
            .and_then(Value::as_str)
            .or_else(|| json_str(ev, &["metadata", "namespace"]));
        let is_cluster_kind = matches!(involved_kind, "NodePool" | "NodeClaim" | "Node");
        if !is_cluster_kind {
            if let Some(target_ns) = namespace
                && involved_ns != Some(target_ns)
            {
                continue;
            }
            if let Some(scope) = extra_ns_filter
                && !scope.matches(involved_ns)
            {
                continue;
            }
        }

        let involved_name = target
            .and_then(|o| o.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let involved_uid = target
            .and_then(|o| o.get("uid"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let involved_api_version = target
            .and_then(|o| o.get("apiVersion"))
            .and_then(Value::as_str)
            .unwrap_or("v1");
        let (group, version) = match involved_api_version.split_once('/') {
            Some((g, v)) => (g, v),
            None => ("", involved_api_version),
        };

        let timestamp_epoch_ms = extract_event_timestamp_ms(ev, true).unwrap_or(0);
        let event_type = json_str(ev, &["type"]).unwrap_or("Normal").to_owned();
        let message = json_str(ev, &["message"])
            .or_else(|| json_str(ev, &["note"]))
            .unwrap_or("")
            .to_owned();
        let count = json_u64(ev, &["count"])
            .or_else(|| json_u64(ev, &["series", "count"]))
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(1);

        let involved_key =
            (!involved_kind.is_empty() && !involved_name.is_empty()).then(|| ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: ResourceKindRef {
                    group: group.to_owned(),
                    version: version.to_owned(),
                    kind: involved_kind.to_owned(),
                    plural: pluralize_k8s_kind(involved_kind),
                    namespaced: involved_ns.is_some(),
                    short_names: Vec::new(),
                    category: if is_cluster_kind {
                        ResourceCategory::Cluster
                    } else {
                        ResourceCategory::Workloads
                    },
                },
                namespace: involved_ns.map(str::to_owned),
                name: involved_name.to_owned(),
                uid: ResourceUid::from(involved_uid),
            });

        out.push(ScalingActivityEvent {
            timestamp_epoch_ms,
            event_type,
            reason: reason.to_owned(),
            involved_kind: involved_kind.to_owned(),
            involved_name: involved_name.to_owned(),
            involved_namespace: involved_ns.map(str::to_owned),
            message,
            count,
            involved_key,
        });
    }

    out.sort_by_key(|a| std::cmp::Reverse(a.timestamp_epoch_ms));
    out
}

fn find_condition<'a>(
    obj: &'a Value,
    cond_type: &str,
) -> Option<(Option<&'a str>, Option<&'a str>, Option<&'a str>)> {
    let arr = json_at(obj, &["status", "conditions"])?.as_array()?;
    for c in arr {
        if c.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case(cond_type))
        {
            return Some((
                c.get("status").and_then(Value::as_str),
                c.get("reason").and_then(Value::as_str),
                c.get("message").and_then(Value::as_str),
            ));
        }
    }
    None
}

fn pod_cpu_request_m(pod: &Value) -> u64 {
    let mut sum = 0u64;
    if let Some(containers) = json_at(pod, &["spec", "containers"]).and_then(Value::as_array) {
        for c in containers {
            if let Some(v) = json_at(c, &["resources", "requests", "cpu"])
                && let Some(m) = parse_cpu_millicores(v)
            {
                sum = sum.saturating_add(m);
            }
        }
    }
    sum
}

fn parse_cpu_millicores(val: &Value) -> Option<u64> {
    if let Some(s) = val.as_str() {
        CpuMillicores::parse_k8s(s)
            .ok()
            .map(CpuMillicores::as_millicores)
    } else if let Some(n) = val.as_u64() {
        Some(n.saturating_mul(1000))
    } else {
        val.as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0)
            .map(|f| (f * 1000.0).round() as u64)
    }
}

fn parse_cpu_cores(val: &Value) -> Option<f64> {
    if let Some(s) = val.as_str() {
        CpuMillicores::parse_k8s(s)
            .ok()
            .map(CpuMillicores::as_cores_f64)
    } else {
        val.as_f64().filter(|f| f.is_finite() && *f >= 0.0)
    }
}

fn parse_mem_gib(val: &Value) -> Option<f64> {
    if let Some(s) = val.as_str() {
        MemoryBytes::parse_k8s(s)
            .ok()
            .map(|b| b.as_bytes() as f64 / MemoryBytes::GIB as f64)
    } else {
        val.as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0)
            .map(|b| b / MemoryBytes::GIB as f64)
    }
}

fn parse_go_duration_secs(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("Never") {
        return None;
    }
    let mut total: i64 = 0;
    let mut num_buf = String::new();
    let mut unit_buf = String::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
            continue;
        }
        unit_buf.push(ch);
        while let Some(&next) = chars.peek() {
            if next.is_ascii_digit() {
                break;
            }
            unit_buf.push(next);
            chars.next();
        }
        let n = num_buf.parse::<i64>().ok()?;
        let mult: i64 = match unit_buf.as_str() {
            "h" => 3600,
            "m" => 60,
            "s" => 1,
            "d" => 86_400,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(mult)?)?;
        num_buf.clear();
        unit_buf.clear();
    }
    if !num_buf.is_empty() || total <= 0 {
        return None;
    }
    Some(total)
}

fn format_limit_num(v: f64) -> String {
    if (v - v.round()).abs() < 1e-6 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.1}")
    }
}

fn karpenter_kind(kind: &str, plural: &str) -> ResourceKindRef {
    ResourceKindRef {
        group: "karpenter.sh".to_owned(),
        version: "v1".to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced: false,
        short_names: Vec::new(),
        category: ResourceCategory::Cluster,
    }
}

fn keda_kind(kind: &str, plural: &str) -> ResourceKindRef {
    ResourceKindRef {
        group: "keda.sh".to_owned(),
        version: "v1alpha1".to_owned(),
        kind: kind.to_owned(),
        plural: plural.to_owned(),
        namespaced: true,
        short_names: Vec::new(),
        category: ResourceCategory::Custom,
    }
}

fn make_key(
    cluster_id: &ClusterId,
    kind: ResourceKindRef,
    namespace: Option<String>,
    name: &str,
    uid: &str,
) -> ObjectKey {
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind,
        namespace,
        name: name.to_owned(),
        uid: ResourceUid::from(uid),
    }
}

fn node_pool_status_rank(status: NodePoolStatus) -> u8 {
    match status {
        NodePoolStatus::AtLimit => 3,
        NodePoolStatus::Degraded => 2,
        NodePoolStatus::Drifted => 1,
        NodePoolStatus::Ready => 0,
    }
}

fn severity_rank(health: HealthLevel) -> u8 {
    match health {
        HealthLevel::Error => 4,
        HealthLevel::Warning => 3,
        HealthLevel::Pending => 2,
        HealthLevel::Unknown => 1,
        HealthLevel::Healthy => 0,
    }
}

fn category_rank(cat: ScalingAttentionCategory) -> u8 {
    match cat {
        ScalingAttentionCategory::Failing => 0,
        ScalingAttentionCategory::AtLimit => 1,
        ScalingAttentionCategory::Pending => 2,
        ScalingAttentionCategory::Drifted => 3,
        ScalingAttentionCategory::Paused => 4,
    }
}

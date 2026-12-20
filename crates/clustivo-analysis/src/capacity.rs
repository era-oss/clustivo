//! Unified `kube-capacity` matrix (`Cluster -> NodePool -> Node -> Pod -> Container`),
//! namespace rollups, and local-first rightsizing recommendations with VPA correlation,
//! PDB/single-replica guardrails, PR-ready strategic-merge patches, and configurable pricing.

use std::collections::BTreeMap;

use clustivo_types::{
    CapacityRow, CapacityRowLevel, ClusterSnapshot, CpuMillicores, MemoryBytes, ResourceRecord,
};
pub use clustivo_types::{LocalPricingConfig, RightsizingKind, RightsizingRecommendation};
use serde_json::Value;

use crate::helpers::{json_at, resources_of_kind};
use crate::node_topology::{detect_node_pool, extract_node_allocatable, extract_pod_gpu_request};
use crate::rightsizing::{
    assess_workload_reliability, generate_rightsizing_patch_yaml, index_vpas,
    primary_container_name,
};

/// Aggregates unified `kube-capacity` rows across one or more cluster snapshots.
#[must_use]
pub fn compute_capacity_matrix(snapshots: &[&ClusterSnapshot]) -> Vec<CapacityRow> {
    let mut rows = Vec::new();
    for snap in snapshots {
        append_cluster_capacity(snap, &mut rows);
    }
    rows
}

/// Computes a per-namespace CPU/Memory/Pod rollup for a cluster snapshot.
#[must_use]
pub fn compute_namespace_capacity(snapshot: &ClusterSnapshot) -> Vec<CapacityRow> {
    let pods = resources_of_kind(snapshot, "Pod");
    let mut by_ns: BTreeMap<String, CapacityRow> = BTreeMap::new();

    for pod in pods {
        let ns = pod
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let entry = by_ns.entry(ns.clone()).or_insert_with(|| CapacityRow {
            id: format!("ns:{}:{}", snapshot.cluster_id, ns),
            parent_id: Some(format!("cluster:{}", snapshot.cluster_id)),
            cluster_id: snapshot.cluster_id.clone(),
            level: CapacityRowLevel::NodePool,
            depth: 1,
            name: ns.clone(),
            namespace: Some(ns),
            ..CapacityRow::default()
        });
        entry.cpu_request_m = entry
            .cpu_request_m
            .saturating_add(pod.cpu_request_m.unwrap_or(0));
        entry.cpu_limit_m = entry
            .cpu_limit_m
            .saturating_add(pod.cpu_limit_m.unwrap_or(0));
        if let Some(u) = pod.cpu_usage_m {
            entry.cpu_usage_m = Some(entry.cpu_usage_m.unwrap_or(0).saturating_add(u));
        }
        entry.mem_request_bytes = entry
            .mem_request_bytes
            .saturating_add(pod.mem_request_bytes.unwrap_or(0));
        entry.mem_limit_bytes = entry
            .mem_limit_bytes
            .saturating_add(pod.mem_limit_bytes.unwrap_or(0));
        if let Some(u) = pod.mem_usage_bytes {
            entry.mem_usage_bytes = Some(entry.mem_usage_bytes.unwrap_or(0).saturating_add(u));
        }
        entry.pod_count = entry.pod_count.saturating_add(1);
        let g = extract_pod_gpu_request(pod);
        if g > 0 {
            entry.gpu_count = Some(entry.gpu_count.unwrap_or(0).saturating_add(g));
        }
    }

    let mut out: Vec<CapacityRow> = by_ns.into_values().collect();
    for r in &mut out {
        r.overprovisioned_warning = is_overprovisioned(
            r.cpu_request_m,
            r.cpu_usage_m,
            r.mem_request_bytes,
            r.mem_usage_bytes,
        );
        r.oom_risk_warning = is_oom_risk(r.mem_limit_bytes, r.mem_usage_bytes);
    }
    out
}

/// Computes local-first rightsizing recommendations using live usage metrics, VPA (`autoscaling.k8s.io/v1`)
/// targets, PDB/single-replica reliability guardrails (`F-14.3`), PR-ready strategic-merge YAML patches,
/// and configurable local pricing estimates.
#[must_use]
pub fn compute_rightsizing_recommendations(
    snapshots: &[&ClusterSnapshot],
    pricing: &LocalPricingConfig,
) -> Vec<RightsizingRecommendation> {
    let mut recs = Vec::new();
    for snap in snapshots {
        let vpas = index_vpas(snap);

        for pod in resources_of_kind(snap, "Pod") {
            let phase = pod
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["status", "phase"]))
                .and_then(Value::as_str)
                .unwrap_or(pod.status_phase.as_str());
            if phase.eq_ignore_ascii_case("Succeeded") || phase.eq_ignore_ascii_case("Failed") {
                continue;
            }

            let ns = pod
                .key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned());
            let cpu_req = pod.cpu_request_m.unwrap_or(0);
            let mem_req = pod.mem_request_bytes.unwrap_or(0);
            let mem_lim = pod.mem_limit_bytes.unwrap_or(0);
            let cpu_use = pod.cpu_usage_m;
            let mem_use = pod.mem_usage_bytes;

            let guardrail = assess_workload_reliability(snap, pod);
            let container_name = primary_container_name(pod);
            let vpa = vpas.get(&(
                ns.clone(),
                guardrail.owner_kind.clone(),
                guardrail.owner_name.clone(),
            ));
            let vpa_target_cpu_m = vpa.and_then(|v| v.total_target_cpu_m());
            let vpa_target_mem_bytes = vpa.and_then(|v| v.total_target_mem_bytes());

            // Missing requests
            if cpu_req == 0 && mem_req == 0 {
                let suggested_cpu = vpa_target_cpu_m
                    .or_else(|| cpu_use.map(|u| scale_u64_ratio(u, 5, 4).max(25)))
                    .unwrap_or(100);
                let suggested_mem = vpa_target_mem_bytes
                    .or_else(|| mem_use.map(|u| scale_u64_ratio(u, 5, 4).max(32 * 1024 * 1024)))
                    .unwrap_or(128 * 1024 * 1024);
                let patch_yaml = (guardrail.owner_kind != "Job").then(|| {
                    generate_rightsizing_patch_yaml(
                        &guardrail.owner_kind,
                        &guardrail.owner_name,
                        &ns,
                        &container_name,
                        suggested_cpu,
                        suggested_mem,
                        Some(suggested_cpu.saturating_mul(2)),
                        Some(scale_u64_ratio(suggested_mem, 3, 2)),
                    )
                });
                recs.push(RightsizingRecommendation {
                    cluster_id: snap.cluster_id.clone(),
                    namespace: ns,
                    pod_name: pod.key.name.clone(),
                    kind: RightsizingKind::MissingRequests,
                    current_cpu_request_m: 0,
                    current_mem_request_bytes: 0,
                    observed_cpu_usage_m: cpu_use.unwrap_or(0),
                    observed_mem_usage_bytes: mem_use.unwrap_or(0),
                    suggested_cpu_request_m: suggested_cpu,
                    suggested_mem_request_bytes: suggested_mem,
                    estimated_monthly_savings_usd: 0.0,
                    estimated: true,
                    summary:
                        "No CPU/memory requests set; scheduling efficiency cannot be guaranteed."
                            .to_owned(),
                    vpa_target_cpu_m,
                    vpa_target_mem_bytes,
                    single_replica_risk: guardrail.single_replica_risk,
                    pdb_protected: guardrail.pdb_protected,
                    patch_yaml,
                });
                continue;
            }

            // OOM Risk (when observed memory usage is >=85% of memory limit)
            if let Some(mu) = mem_use
                && is_oom_risk(mem_lim, Some(mu))
            {
                let suggested_cpu = vpa_target_cpu_m.unwrap_or(cpu_req);
                let suggested_mem = vpa_target_mem_bytes
                    .unwrap_or_else(|| {
                        scale_u64_ratio(mu, 3, 2).max(mem_lim.saturating_add(64 * 1024 * 1024))
                    })
                    .max(scale_u64_ratio(mu, 5, 4));
                let suggested_mem_lim = scale_u64_ratio(suggested_mem, 5, 4)
                    .max(mem_lim.saturating_add(64 * 1024 * 1024));
                let patch_yaml = (guardrail.owner_kind != "Job").then(|| {
                    generate_rightsizing_patch_yaml(
                        &guardrail.owner_kind,
                        &guardrail.owner_name,
                        &ns,
                        &container_name,
                        suggested_cpu,
                        suggested_mem,
                        pod.cpu_limit_m,
                        Some(suggested_mem_lim),
                    )
                });
                recs.push(RightsizingRecommendation {
                    cluster_id: snap.cluster_id.clone(),
                    namespace: ns,
                    pod_name: pod.key.name.clone(),
                    kind: RightsizingKind::OomRisk,
                    current_cpu_request_m: cpu_req,
                    current_mem_request_bytes: mem_req,
                    observed_cpu_usage_m: cpu_use.unwrap_or(0),
                    observed_mem_usage_bytes: mu,
                    suggested_cpu_request_m: suggested_cpu,
                    suggested_mem_request_bytes: suggested_mem,
                    estimated_monthly_savings_usd: 0.0,
                    estimated: true,
                    summary: format!(
                        "Memory usage is >=85% of limit ({} / {}).",
                        MemoryBytes(mu).format_binary(),
                        MemoryBytes(mem_lim).format_binary()
                    ),
                    vpa_target_cpu_m,
                    vpa_target_mem_bytes,
                    single_replica_risk: guardrail.single_replica_risk,
                    pdb_protected: guardrail.pdb_protected,
                    patch_yaml,
                });
                continue;
            }

            // Determine effective observed vs target metrics (preferring live usage, falling back to VPA target).
            let (cu, mu, vpa_driven) = match (cpu_use, mem_use) {
                (Some(c), Some(m)) => (c, m, false),
                _ => match (vpa_target_cpu_m, vpa_target_mem_bytes) {
                    (Some(vc), Some(vm)) => (vc, vm, true),
                    _ => continue,
                },
            };

            // Idle or Overprovisioned
            let cpu_ratio = if cpu_req > 0 {
                cu as f64 / cpu_req as f64
            } else {
                1.0
            };
            let mem_ratio = if mem_req > 0 {
                mu as f64 / mem_req as f64
            } else {
                1.0
            };

            let is_idle = !vpa_driven && cpu_ratio < 0.05 && mem_ratio < 0.15;
            let is_over = if vpa_driven {
                cpu_ratio < 0.70 || mem_ratio < 0.70
            } else {
                cpu_ratio < 0.25 || mem_ratio < 0.30
            };

            if is_idle || is_over {
                let heuristic_cpu = ((cu as f64 * 1.35).ceil() as u64).max(10).min(cpu_req);
                let heuristic_mem = ((mu as f64 * 1.30).ceil() as u64)
                    .max(16 * 1024 * 1024)
                    .min(mem_req);
                let suggested_cpu = vpa_target_cpu_m
                    .map(|v| v.max(10).min(cpu_req))
                    .unwrap_or(heuristic_cpu);
                let suggested_mem = vpa_target_mem_bytes
                    .map(|v| v.max(16 * 1024 * 1024).min(mem_req))
                    .unwrap_or(heuristic_mem);

                let cpu_saved_cores = cpu_req.saturating_sub(suggested_cpu) as f64 / 1000.0;
                let mem_saved_gib =
                    mem_req.saturating_sub(suggested_mem) as f64 / (1024.0 * 1024.0 * 1024.0);
                let monthly_savings = (cpu_saved_cores * pricing.cpu_per_core_hour_usd
                    + mem_saved_gib * pricing.memory_per_gib_hour_usd)
                    * pricing.hours_per_month;

                if monthly_savings > 0.01 || is_idle {
                    let kind = if is_idle {
                        RightsizingKind::Idle
                    } else {
                        RightsizingKind::Overprovisioned
                    };
                    let patch_yaml = (guardrail.owner_kind != "Job").then(|| {
                        generate_rightsizing_patch_yaml(
                            &guardrail.owner_kind,
                            &guardrail.owner_name,
                            &ns,
                            &container_name,
                            suggested_cpu,
                            suggested_mem,
                            pod.cpu_limit_m.map(|l| l.max(suggested_cpu)),
                            pod.mem_limit_bytes.map(|l| l.max(suggested_mem)),
                        )
                    });
                    let mut summary = if is_idle {
                        "Pod appears idle (<5% CPU, <15% mem requested).".to_owned()
                    } else if vpa_driven {
                        format!(
                            "VPA recommends lowering requests to {} CPU / {} memory (from {} / {}).",
                            CpuMillicores(suggested_cpu).format_human(),
                            MemoryBytes(suggested_mem).format_binary(),
                            CpuMillicores(cpu_req).format_human(),
                            MemoryBytes(mem_req).format_binary()
                        )
                    } else {
                        format!(
                            "Overprovisioned: using {} of {} CPU, {} of {} memory.",
                            CpuMillicores(cu).format_human(),
                            CpuMillicores(cpu_req).format_human(),
                            MemoryBytes(mu).format_binary(),
                            MemoryBytes(mem_req).format_binary()
                        )
                    };
                    if guardrail.single_replica_risk {
                        summary.push_str(" [Single-replica risk]");
                    }
                    recs.push(RightsizingRecommendation {
                        cluster_id: snap.cluster_id.clone(),
                        namespace: ns,
                        pod_name: pod.key.name.clone(),
                        kind,
                        current_cpu_request_m: cpu_req,
                        current_mem_request_bytes: mem_req,
                        observed_cpu_usage_m: cpu_use.unwrap_or(0),
                        observed_mem_usage_bytes: mem_use.unwrap_or(0),
                        suggested_cpu_request_m: suggested_cpu,
                        suggested_mem_request_bytes: suggested_mem,
                        estimated_monthly_savings_usd: (monthly_savings * 100.0).round() / 100.0,
                        estimated: true,
                        summary,
                        vpa_target_cpu_m,
                        vpa_target_mem_bytes,
                        single_replica_risk: guardrail.single_replica_risk,
                        pdb_protected: guardrail.pdb_protected,
                        patch_yaml,
                    });
                }
            }
        }
    }

    recs.sort_by(|a, b| {
        b.estimated_monthly_savings_usd
            .partial_cmp(&a.estimated_monthly_savings_usd)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.pod_name.cmp(&b.pod_name))
    });
    recs
}

fn append_cluster_capacity(snapshot: &ClusterSnapshot, out: &mut Vec<CapacityRow>) {
    let nodes = resources_of_kind(snapshot, "Node");
    let pods = resources_of_kind(snapshot, "Pod");

    let mut pods_by_node: BTreeMap<String, Vec<&ResourceRecord>> = BTreeMap::new();
    for pod in &pods {
        let nn = pod
            .node_name
            .clone()
            .unwrap_or_else(|| "unscheduled".to_owned());
        pods_by_node.entry(nn).or_default().push(*pod);
    }

    let mut pools: BTreeMap<String, Vec<&ResourceRecord>> = BTreeMap::new();
    for node in &nodes {
        let pool = detect_node_pool(node);
        pools.entry(pool).or_default().push(*node);
    }

    let cluster_id_key = format!("cluster:{}", snapshot.cluster_id);
    let mut cluster_row = CapacityRow {
        id: cluster_id_key.clone(),
        parent_id: None,
        cluster_id: snapshot.cluster_id.clone(),
        level: CapacityRowLevel::Cluster,
        depth: 0,
        name: if snapshot.cluster_name.is_empty() {
            snapshot.cluster_id.as_str().to_owned()
        } else {
            snapshot.cluster_name.clone()
        },
        namespace: None,
        cpu_allocatable_m: Some(0),
        mem_allocatable_bytes: Some(0),
        pod_capacity: Some(0),
        gpu_count: Some(0),
        ..CapacityRow::default()
    };

    let cluster_insert_idx = out.len();
    out.push(cluster_row.clone());

    for (pool_name, mut pool_nodes) in pools {
        pool_nodes.sort_by(|a, b| a.key.name.cmp(&b.key.name));
        let pool_id = format!("pool:{}:{}", snapshot.cluster_id, pool_name);
        let pool_insert_idx = out.len();
        let mut pool_row = CapacityRow {
            id: pool_id.clone(),
            parent_id: Some(cluster_id_key.clone()),
            cluster_id: snapshot.cluster_id.clone(),
            level: CapacityRowLevel::NodePool,
            depth: 1,
            name: pool_name,
            namespace: None,
            cpu_allocatable_m: Some(0),
            mem_allocatable_bytes: Some(0),
            pod_capacity: Some(0),
            gpu_count: Some(0),
            ..CapacityRow::default()
        };
        out.push(pool_row.clone());

        for node in pool_nodes {
            let (cpu_alloc, mem_alloc, pod_cap, gpu_alloc) = extract_node_allocatable(node);
            let node_id = format!("node:{}:{}", snapshot.cluster_id, node.key.name);
            let node_insert_idx = out.len();
            let node_pods = pods_by_node
                .get(&node.key.name)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let mut node_row = CapacityRow {
                id: node_id.clone(),
                parent_id: Some(pool_id.clone()),
                cluster_id: snapshot.cluster_id.clone(),
                level: CapacityRowLevel::Node,
                depth: 2,
                name: node.key.name.clone(),
                namespace: None,
                cpu_allocatable_m: Some(cpu_alloc),
                cpu_usage_m: node.cpu_usage_m,
                mem_allocatable_bytes: Some(mem_alloc),
                mem_usage_bytes: node.mem_usage_bytes,
                pod_capacity: Some(pod_cap),
                gpu_count: if gpu_alloc > 0 { Some(gpu_alloc) } else { None },
                ..CapacityRow::default()
            };
            out.push(node_row.clone());

            let node_had_cpu = node_row.cpu_usage_m.is_some();
            let node_had_mem = node_row.mem_usage_bytes.is_some();

            let mut sorted_pods = node_pods.to_vec();
            sorted_pods.sort_by(|a, b| a.key.name.cmp(&b.key.name));

            for pod in sorted_pods {
                let pod_id = format!("pod:{}:{}", snapshot.cluster_id, pod.key.uid);
                let pod_cpu_req = pod.cpu_request_m.unwrap_or(0);
                let pod_cpu_lim = pod.cpu_limit_m.unwrap_or(0);
                let pod_mem_req = pod.mem_request_bytes.unwrap_or(0);
                let pod_mem_lim = pod.mem_limit_bytes.unwrap_or(0);
                let pod_gpu = extract_pod_gpu_request(pod);

                let pod_row = CapacityRow {
                    id: pod_id.clone(),
                    parent_id: Some(node_id.clone()),
                    cluster_id: snapshot.cluster_id.clone(),
                    level: CapacityRowLevel::Pod,
                    depth: 3,
                    name: pod.key.name.clone(),
                    namespace: pod.key.namespace.clone(),
                    cpu_allocatable_m: None,
                    cpu_request_m: pod_cpu_req,
                    cpu_limit_m: pod_cpu_lim,
                    cpu_usage_m: pod.cpu_usage_m,
                    mem_allocatable_bytes: None,
                    mem_request_bytes: pod_mem_req,
                    mem_limit_bytes: pod_mem_lim,
                    mem_usage_bytes: pod.mem_usage_bytes,
                    pod_count: 1,
                    pod_capacity: None,
                    gpu_count: if pod_gpu > 0 { Some(pod_gpu) } else { None },
                    overprovisioned_warning: is_overprovisioned(
                        pod_cpu_req,
                        pod.cpu_usage_m,
                        pod_mem_req,
                        pod.mem_usage_bytes,
                    ),
                    oom_risk_warning: is_oom_risk(pod_mem_lim, pod.mem_usage_bytes),
                };
                out.push(pod_row);

                // Container breakdown rows when summary_json has spec.containers
                if let Some(containers) = pod
                    .summary_json
                    .as_ref()
                    .and_then(|j| json_at(j, &["spec", "containers"]))
                    .and_then(Value::as_array)
                {
                    for c in containers {
                        let cname = c.get("name").and_then(Value::as_str).unwrap_or("container");
                        let c_cpu_req = parse_res_cpu(c, &["resources", "requests", "cpu"]);
                        let c_cpu_lim = parse_res_cpu(c, &["resources", "limits", "cpu"]);
                        let c_mem_req = parse_res_mem(c, &["resources", "requests", "memory"]);
                        let c_mem_lim = parse_res_mem(c, &["resources", "limits", "memory"]);
                        out.push(CapacityRow {
                            id: format!("{pod_id}:c:{cname}"),
                            parent_id: Some(pod_id.clone()),
                            cluster_id: snapshot.cluster_id.clone(),
                            level: CapacityRowLevel::Container,
                            depth: 4,
                            name: cname.to_owned(),
                            namespace: pod.key.namespace.clone(),
                            cpu_request_m: c_cpu_req,
                            cpu_limit_m: c_cpu_lim,
                            mem_request_bytes: c_mem_req,
                            mem_limit_bytes: c_mem_lim,
                            ..CapacityRow::default()
                        });
                    }
                }

                node_row.cpu_request_m = node_row.cpu_request_m.saturating_add(pod_cpu_req);
                node_row.cpu_limit_m = node_row.cpu_limit_m.saturating_add(pod_cpu_lim);
                node_row.mem_request_bytes = node_row.mem_request_bytes.saturating_add(pod_mem_req);
                node_row.mem_limit_bytes = node_row.mem_limit_bytes.saturating_add(pod_mem_lim);
                node_row.pod_count = node_row.pod_count.saturating_add(1);
                if !node_had_cpu && let Some(u) = pod.cpu_usage_m {
                    node_row.cpu_usage_m =
                        Some(node_row.cpu_usage_m.unwrap_or(0).saturating_add(u));
                }
                if !node_had_mem && let Some(u) = pod.mem_usage_bytes {
                    node_row.mem_usage_bytes =
                        Some(node_row.mem_usage_bytes.unwrap_or(0).saturating_add(u));
                }
            }

            node_row.overprovisioned_warning = is_overprovisioned(
                node_row.cpu_request_m,
                node_row.cpu_usage_m,
                node_row.mem_request_bytes,
                node_row.mem_usage_bytes,
            );
            node_row.oom_risk_warning = is_oom_risk(mem_alloc, node_row.mem_usage_bytes);
            out[node_insert_idx] = node_row.clone();

            pool_row.cpu_allocatable_m = Some(
                pool_row
                    .cpu_allocatable_m
                    .unwrap_or(0)
                    .saturating_add(cpu_alloc),
            );
            pool_row.mem_allocatable_bytes = Some(
                pool_row
                    .mem_allocatable_bytes
                    .unwrap_or(0)
                    .saturating_add(mem_alloc),
            );
            pool_row.pod_capacity =
                Some(pool_row.pod_capacity.unwrap_or(0).saturating_add(pod_cap));
            pool_row.gpu_count = Some(pool_row.gpu_count.unwrap_or(0).saturating_add(gpu_alloc));
            pool_row.cpu_request_m = pool_row
                .cpu_request_m
                .saturating_add(node_row.cpu_request_m);
            pool_row.cpu_limit_m = pool_row.cpu_limit_m.saturating_add(node_row.cpu_limit_m);
            pool_row.mem_request_bytes = pool_row
                .mem_request_bytes
                .saturating_add(node_row.mem_request_bytes);
            pool_row.mem_limit_bytes = pool_row
                .mem_limit_bytes
                .saturating_add(node_row.mem_limit_bytes);
            pool_row.pod_count = pool_row.pod_count.saturating_add(node_row.pod_count);
            if let Some(u) = node_row.cpu_usage_m {
                pool_row.cpu_usage_m = Some(pool_row.cpu_usage_m.unwrap_or(0).saturating_add(u));
            }
            if let Some(u) = node_row.mem_usage_bytes {
                pool_row.mem_usage_bytes =
                    Some(pool_row.mem_usage_bytes.unwrap_or(0).saturating_add(u));
            }
        }

        out[pool_insert_idx] = pool_row.clone();

        cluster_row.cpu_allocatable_m = Some(
            cluster_row
                .cpu_allocatable_m
                .unwrap_or(0)
                .saturating_add(pool_row.cpu_allocatable_m.unwrap_or(0)),
        );
        cluster_row.mem_allocatable_bytes = Some(
            cluster_row
                .mem_allocatable_bytes
                .unwrap_or(0)
                .saturating_add(pool_row.mem_allocatable_bytes.unwrap_or(0)),
        );
        cluster_row.pod_capacity = Some(
            cluster_row
                .pod_capacity
                .unwrap_or(0)
                .saturating_add(pool_row.pod_capacity.unwrap_or(0)),
        );
        cluster_row.gpu_count = Some(
            cluster_row
                .gpu_count
                .unwrap_or(0)
                .saturating_add(pool_row.gpu_count.unwrap_or(0)),
        );
        cluster_row.cpu_request_m = cluster_row
            .cpu_request_m
            .saturating_add(pool_row.cpu_request_m);
        cluster_row.cpu_limit_m = cluster_row.cpu_limit_m.saturating_add(pool_row.cpu_limit_m);
        cluster_row.mem_request_bytes = cluster_row
            .mem_request_bytes
            .saturating_add(pool_row.mem_request_bytes);
        cluster_row.mem_limit_bytes = cluster_row
            .mem_limit_bytes
            .saturating_add(pool_row.mem_limit_bytes);
        cluster_row.pod_count = cluster_row.pod_count.saturating_add(pool_row.pod_count);
        if let Some(u) = pool_row.cpu_usage_m {
            cluster_row.cpu_usage_m = Some(cluster_row.cpu_usage_m.unwrap_or(0).saturating_add(u));
        }
        if let Some(u) = pool_row.mem_usage_bytes {
            cluster_row.mem_usage_bytes =
                Some(cluster_row.mem_usage_bytes.unwrap_or(0).saturating_add(u));
        }
    }

    if let Some(unscheduled_pods) = pods_by_node.get("unscheduled")
        && !unscheduled_pods.is_empty()
    {
        let pool_id = format!("pool:{}:unscheduled", snapshot.cluster_id);
        let pool_insert_idx = out.len();
        let mut pool_row = CapacityRow {
            id: pool_id.clone(),
            parent_id: Some(cluster_id_key.clone()),
            cluster_id: snapshot.cluster_id.clone(),
            level: CapacityRowLevel::NodePool,
            depth: 1,
            name: "unscheduled".to_owned(),
            namespace: None,
            ..CapacityRow::default()
        };
        out.push(pool_row.clone());

        let node_id = format!("node:{}:unscheduled", snapshot.cluster_id);
        let node_insert_idx = out.len();
        let mut node_row = CapacityRow {
            id: node_id.clone(),
            parent_id: Some(pool_id),
            cluster_id: snapshot.cluster_id.clone(),
            level: CapacityRowLevel::Node,
            depth: 2,
            name: "unscheduled".to_owned(),
            namespace: None,
            ..CapacityRow::default()
        };
        out.push(node_row.clone());

        let mut sorted_pods = unscheduled_pods.clone();
        sorted_pods.sort_by(|a, b| a.key.name.cmp(&b.key.name));

        for pod in sorted_pods {
            let pod_id = format!("pod:{}:{}", snapshot.cluster_id, pod.key.uid);
            let pod_cpu_req = pod.cpu_request_m.unwrap_or(0);
            let pod_cpu_lim = pod.cpu_limit_m.unwrap_or(0);
            let pod_mem_req = pod.mem_request_bytes.unwrap_or(0);
            let pod_mem_lim = pod.mem_limit_bytes.unwrap_or(0);
            let pod_gpu = extract_pod_gpu_request(pod);

            out.push(CapacityRow {
                id: pod_id.clone(),
                parent_id: Some(node_id.clone()),
                cluster_id: snapshot.cluster_id.clone(),
                level: CapacityRowLevel::Pod,
                depth: 3,
                name: pod.key.name.clone(),
                namespace: pod.key.namespace.clone(),
                cpu_allocatable_m: None,
                cpu_request_m: pod_cpu_req,
                cpu_limit_m: pod_cpu_lim,
                cpu_usage_m: pod.cpu_usage_m,
                mem_allocatable_bytes: None,
                mem_request_bytes: pod_mem_req,
                mem_limit_bytes: pod_mem_lim,
                mem_usage_bytes: pod.mem_usage_bytes,
                pod_count: 1,
                pod_capacity: None,
                gpu_count: if pod_gpu > 0 { Some(pod_gpu) } else { None },
                overprovisioned_warning: is_overprovisioned(
                    pod_cpu_req,
                    pod.cpu_usage_m,
                    pod_mem_req,
                    pod.mem_usage_bytes,
                ),
                oom_risk_warning: is_oom_risk(pod_mem_lim, pod.mem_usage_bytes),
            });

            if let Some(containers) = pod
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["spec", "containers"]))
                .and_then(Value::as_array)
            {
                for c in containers {
                    let cname = c.get("name").and_then(Value::as_str).unwrap_or("container");
                    let c_cpu_req = parse_res_cpu(c, &["resources", "requests", "cpu"]);
                    let c_cpu_lim = parse_res_cpu(c, &["resources", "limits", "cpu"]);
                    let c_mem_req = parse_res_mem(c, &["resources", "requests", "memory"]);
                    let c_mem_lim = parse_res_mem(c, &["resources", "limits", "memory"]);
                    out.push(CapacityRow {
                        id: format!("{pod_id}:c:{cname}"),
                        parent_id: Some(pod_id.clone()),
                        cluster_id: snapshot.cluster_id.clone(),
                        level: CapacityRowLevel::Container,
                        depth: 4,
                        name: cname.to_owned(),
                        namespace: pod.key.namespace.clone(),
                        cpu_request_m: c_cpu_req,
                        cpu_limit_m: c_cpu_lim,
                        mem_request_bytes: c_mem_req,
                        mem_limit_bytes: c_mem_lim,
                        ..CapacityRow::default()
                    });
                }
            }

            node_row.cpu_request_m = node_row.cpu_request_m.saturating_add(pod_cpu_req);
            node_row.cpu_limit_m = node_row.cpu_limit_m.saturating_add(pod_cpu_lim);
            node_row.mem_request_bytes = node_row.mem_request_bytes.saturating_add(pod_mem_req);
            node_row.mem_limit_bytes = node_row.mem_limit_bytes.saturating_add(pod_mem_lim);
            node_row.pod_count = node_row.pod_count.saturating_add(1);
            if pod_gpu > 0 {
                node_row.gpu_count = Some(node_row.gpu_count.unwrap_or(0).saturating_add(pod_gpu));
            }
            if let Some(u) = pod.cpu_usage_m {
                node_row.cpu_usage_m = Some(node_row.cpu_usage_m.unwrap_or(0).saturating_add(u));
            }
            if let Some(u) = pod.mem_usage_bytes {
                node_row.mem_usage_bytes =
                    Some(node_row.mem_usage_bytes.unwrap_or(0).saturating_add(u));
            }
        }

        out[node_insert_idx] = node_row.clone();

        pool_row.cpu_request_m = node_row.cpu_request_m;
        pool_row.cpu_limit_m = node_row.cpu_limit_m;
        pool_row.mem_request_bytes = node_row.mem_request_bytes;
        pool_row.mem_limit_bytes = node_row.mem_limit_bytes;
        pool_row.pod_count = node_row.pod_count;
        pool_row.gpu_count = node_row.gpu_count;
        pool_row.cpu_usage_m = node_row.cpu_usage_m;
        pool_row.mem_usage_bytes = node_row.mem_usage_bytes;
        out[pool_insert_idx] = pool_row.clone();

        cluster_row.cpu_request_m = cluster_row
            .cpu_request_m
            .saturating_add(pool_row.cpu_request_m);
        cluster_row.cpu_limit_m = cluster_row.cpu_limit_m.saturating_add(pool_row.cpu_limit_m);
        cluster_row.mem_request_bytes = cluster_row
            .mem_request_bytes
            .saturating_add(pool_row.mem_request_bytes);
        cluster_row.mem_limit_bytes = cluster_row
            .mem_limit_bytes
            .saturating_add(pool_row.mem_limit_bytes);
        cluster_row.pod_count = cluster_row.pod_count.saturating_add(pool_row.pod_count);
        if let Some(g) = pool_row.gpu_count {
            cluster_row.gpu_count = Some(cluster_row.gpu_count.unwrap_or(0).saturating_add(g));
        }
        if let Some(u) = pool_row.cpu_usage_m {
            cluster_row.cpu_usage_m = Some(cluster_row.cpu_usage_m.unwrap_or(0).saturating_add(u));
        }
        if let Some(u) = pool_row.mem_usage_bytes {
            cluster_row.mem_usage_bytes =
                Some(cluster_row.mem_usage_bytes.unwrap_or(0).saturating_add(u));
        }
    }

    if cluster_row.gpu_count == Some(0) {
        cluster_row.gpu_count = None;
    }
    out[cluster_insert_idx] = cluster_row;
}

fn scale_u64_ratio(value: u64, num: u64, den: u64) -> u64 {
    let scaled = u128::from(value).saturating_mul(u128::from(num)) / u128::from(den);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

fn is_overprovisioned(
    cpu_req: u64,
    cpu_use: Option<u64>,
    mem_req: u64,
    mem_use: Option<u64>,
) -> bool {
    let cpu_over = cpu_req > 0 && cpu_use.is_some_and(|u| (u as f64) < (cpu_req as f64) * 0.25);
    let mem_over = mem_req > 0 && mem_use.is_some_and(|u| (u as f64) < (mem_req as f64) * 0.25);
    cpu_over || mem_over
}

fn is_oom_risk(mem_lim: u64, mem_use: Option<u64>) -> bool {
    mem_lim > 0 && mem_use.is_some_and(|u| (u as f64) >= (mem_lim as f64) * 0.85)
}

fn parse_res_cpu(val: &Value, path: &[&str]) -> u64 {
    json_at(val, path)
        .and_then(Value::as_str)
        .and_then(|s| CpuMillicores::parse_k8s(s).ok())
        .map_or(0, CpuMillicores::as_millicores)
}

fn parse_res_mem(val: &Value, path: &[&str]) -> u64 {
    json_at(val, path)
        .and_then(Value::as_str)
        .and_then(|s| MemoryBytes::parse_k8s(s).ok())
        .map_or(0, MemoryBytes::as_bytes)
}

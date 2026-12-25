//! Node Topology grouping engine: `Region -> Zone -> Node -> Pods` with
//! allocatable vs requested vs actual CPU/Mem/Pod/GPU/DRA ratios.

use std::collections::BTreeMap;

use clustivo_types::{
    ClusterId, ClusterSnapshot, CpuMillicores, HealthLevel, MemoryBytes, ObjectKey, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{json_at, json_str, json_u64, resources_of_kind};
use crate::upgrade::parse_k8s_version;

/// Allocatable vs requested vs actual utilization ratio for a scalar resource.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ResourceRatio {
    pub allocatable: u64,
    pub requested: u64,
    pub actual: Option<u64>,
    /// `requested / allocatable` clamped to `0.0..=1.0` (or `> 1.0` if overcommitted).
    pub requested_ratio: f32,
    /// `actual / allocatable` when actual metrics are present.
    pub actual_ratio: Option<f32>,
}

impl ResourceRatio {
    fn compute(allocatable: u64, requested: u64, actual: Option<u64>) -> Self {
        let requested_ratio = if allocatable > 0 {
            requested as f32 / allocatable as f32
        } else {
            0.0
        };
        let actual_ratio = actual.map(|a| {
            if allocatable > 0 {
                a as f32 / allocatable as f32
            } else {
                0.0
            }
        });
        Self {
            allocatable,
            requested,
            actual,
            requested_ratio,
            actual_ratio,
        }
    }
}

/// Compact Pod representation inside a [`NodeTopologyCard`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodePodSummary {
    pub key: ObjectKey,
    pub status: String,
    pub health: HealthLevel,
    pub cpu_request_m: u64,
    pub mem_request_bytes: u64,
    pub gpu_request: u32,
}

/// Aggregated Node card inside a availability Zone group.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeTopologyCard {
    pub key: ObjectKey,
    pub node_name: String,
    pub node_pool: String,
    pub zone: String,
    pub arch: Option<String>,
    pub is_spot: bool,
    pub kubelet_version: Option<String>,
    pub kubelet_version_skew: bool,
    pub health: HealthLevel,
    pub status: String,
    pub schedulable: bool,
    pub roles: Vec<String>,
    pub taints: Vec<String>,
    pub cpu: ResourceRatio,
    pub memory: ResourceRatio,
    pub pods_ratio: ResourceRatio,
    pub gpu_allocatable: u32,
    pub gpu_requested: u32,
    pub dra_slices: u32,
    pub dra_devices: u32,
    pub pods: Vec<NodePodSummary>,
}

/// Availability zone containing Node cards.
#[derive(Clone, Debug, PartialEq)]
pub struct ZoneTopologyGroup {
    pub zone: String,
    pub nodes: Vec<NodeTopologyCard>,
}

/// Cloud region containing availability Zone groups.
#[derive(Clone, Debug, PartialEq)]
pub struct RegionTopologyGroup {
    pub region: String,
    pub zones: Vec<ZoneTopologyGroup>,
}

/// Full `Region -> Zone -> Node -> Pods` hierarchy for a cluster.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeTopology {
    pub cluster_id: ClusterId,
    pub regions: Vec<RegionTopologyGroup>,
    pub total_nodes: usize,
    pub total_pods: usize,
    pub total_gpus: u32,
    pub total_dra_devices: u32,
}

/// Builds a hierarchical `Region -> Zone -> Node -> Pods` topology view from `snapshot`.
#[must_use]
pub fn build_node_topology(snapshot: &ClusterSnapshot) -> NodeTopology {
    let nodes = resources_of_kind(snapshot, "Node");
    let pods = resources_of_kind(snapshot, "Pod");
    let dra_slices = resources_of_kind(snapshot, "ResourceSlice");

    // Index pods by node_name
    let mut pods_by_node: BTreeMap<String, Vec<&ResourceRecord>> = BTreeMap::new();
    for pod in pods {
        let nn = pod
            .node_name
            .clone()
            .or_else(|| {
                pod.summary_json
                    .as_ref()
                    .and_then(|j| json_str(j, &["spec", "nodeName"]).map(str::to_owned))
            })
            .unwrap_or_default();
        if !nn.is_empty() {
            pods_by_node.entry(nn).or_default().push(pod);
        }
    }

    // Index DRA ResourceSlices by nodeName
    let mut dra_by_node: BTreeMap<String, (u32, u32)> = BTreeMap::new(); // (slice_count, device_count)
    for slice in dra_slices {
        if let Some(j) = slice.summary_json.as_ref()
            && let Some(nn) = json_str(j, &["spec", "nodeName"])
        {
            let dev_count = json_at(j, &["spec", "devices"])
                .and_then(Value::as_array)
                .map_or(0, |a| u32::try_from(a.len()).unwrap_or(u32::MAX));
            let entry = dra_by_node.entry(nn.to_owned()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(dev_count);
        }
    }

    // Determine reference Kubernetes control-plane version for kubelet version-skew detection.
    let reference_k8s_version = snapshot
        .server_version
        .as_deref()
        .and_then(parse_k8s_version)
        .or_else(|| {
            nodes
                .iter()
                .filter_map(|n| extract_node_kubelet_version(n))
                .filter_map(|v| parse_k8s_version(&v))
                .max()
        });

    // Region -> Zone -> Vec<NodeTopologyCard>
    let mut tree: BTreeMap<String, BTreeMap<String, Vec<NodeTopologyCard>>> = BTreeMap::new();
    let mut total_pods = 0usize;
    let mut total_gpus = 0u32;
    let mut total_dra_devices = 0u32;

    for node in &nodes {
        let region = node
            .labels
            .get("topology.kubernetes.io/region")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/region"))
            .cloned()
            .unwrap_or_else(|| "unknown-region".to_owned());
        let zone = node
            .labels
            .get("topology.kubernetes.io/zone")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/zone"))
            .cloned()
            .unwrap_or_else(|| "unknown-zone".to_owned());

        let node_pool = detect_node_pool(node);
        let arch = extract_node_arch(node);
        let is_spot = is_spot_node(node);
        let kubelet_version = extract_node_kubelet_version(node);
        let kubelet_version_skew = match (
            reference_k8s_version,
            kubelet_version.as_deref().and_then(parse_k8s_version),
        ) {
            (Some(ref_ver), Some(kver)) => {
                kver.major != ref_ver.major
                    || kver.minor > ref_ver.minor
                    || ref_ver.minor.saturating_sub(kver.minor) > 2
            }
            _ => false,
        };
        let roles = extract_node_roles(node);
        let taints = extract_node_taints(node);
        let schedulable = !node
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "unschedulable"]).and_then(Value::as_bool))
            .unwrap_or(false)
            && !node.status_phase.contains("SchedulingDisabled");

        let (cpu_alloc, mem_alloc, pod_alloc, gpu_alloc) = extract_node_allocatable(node);
        let node_pods = pods_by_node
            .get(&node.key.name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut cpu_req_sum = 0u64;
        let mut mem_req_sum = 0u64;
        let mut gpu_req_sum = 0u32;
        let mut active_pod_count = 0u64;
        let mut pod_summaries = Vec::with_capacity(node_pods.len());

        for p in node_pods {
            let terminated = is_terminated_pod(p);
            let cpu_req = p.cpu_request_m.unwrap_or(0);
            let mem_req = p.mem_request_bytes.unwrap_or(0);
            let gpu_req = extract_pod_gpu_request(p);
            if !terminated {
                cpu_req_sum = cpu_req_sum.saturating_add(cpu_req);
                mem_req_sum = mem_req_sum.saturating_add(mem_req);
                gpu_req_sum = gpu_req_sum.saturating_add(gpu_req);
                active_pod_count = active_pod_count.saturating_add(1);
            }

            pod_summaries.push(NodePodSummary {
                key: p.key.clone(),
                status: p.status_phase.clone(),
                health: p.health,
                cpu_request_m: cpu_req,
                mem_request_bytes: mem_req,
                gpu_request: gpu_req,
            });
        }
        pod_summaries.sort_by(|a, b| a.key.name.cmp(&b.key.name));

        let (dra_slice_cnt, dra_dev_cnt) =
            dra_by_node.get(&node.key.name).copied().unwrap_or((0, 0));

        total_pods += pod_summaries.len();
        total_gpus = total_gpus.saturating_add(gpu_alloc);
        total_dra_devices = total_dra_devices.saturating_add(dra_dev_cnt);

        let card = NodeTopologyCard {
            key: node.key.clone(),
            node_name: node.key.name.clone(),
            node_pool,
            zone: zone.clone(),
            arch,
            is_spot,
            kubelet_version,
            kubelet_version_skew,
            health: node.health,
            status: node.status_phase.clone(),
            schedulable,
            roles,
            taints,
            cpu: ResourceRatio::compute(cpu_alloc, cpu_req_sum, node.cpu_usage_m),
            memory: ResourceRatio::compute(mem_alloc, mem_req_sum, node.mem_usage_bytes),
            pods_ratio: ResourceRatio::compute(
                u64::from(pod_alloc),
                active_pod_count,
                Some(active_pod_count),
            ),
            gpu_allocatable: gpu_alloc,
            gpu_requested: gpu_req_sum,
            dra_slices: dra_slice_cnt,
            dra_devices: dra_dev_cnt,
            pods: pod_summaries,
        };

        tree.entry(region)
            .or_default()
            .entry(zone)
            .or_default()
            .push(card);
    }

    let regions = tree
        .into_iter()
        .map(|(region, zones_map)| {
            let zones = zones_map
                .into_iter()
                .map(|(zone, mut zone_nodes)| {
                    zone_nodes.sort_by(|a, b| a.node_name.cmp(&b.node_name));
                    ZoneTopologyGroup {
                        zone,
                        nodes: zone_nodes,
                    }
                })
                .collect();
            RegionTopologyGroup { region, zones }
        })
        .collect();

    NodeTopology {
        cluster_id: snapshot.cluster_id.clone(),
        regions,
        total_nodes: nodes.len(),
        total_pods,
        total_gpus,
        total_dra_devices,
    }
}

fn is_terminated_pod(pod: &ResourceRecord) -> bool {
    let phase = pod
        .summary_json
        .as_ref()
        .and_then(|j| json_str(j, &["status", "phase"]))
        .filter(|s| !s.is_empty())
        .unwrap_or(pod.status_phase.as_str());
    phase.eq_ignore_ascii_case("Succeeded")
        || phase.eq_ignore_ascii_case("Failed")
        || phase.eq_ignore_ascii_case("Completed")
}

pub(crate) fn detect_node_pool(node: &ResourceRecord) -> String {
    for key in [
        "eks.amazonaws.com/nodegroup",
        "karpenter.sh/nodepool",
        "cloud.google.com/gke-nodepool",
        "kubernetes.azure.com/agentpool",
        "agentpool",
        "node.clustivo.io/pool",
    ] {
        if let Some(val) = node.labels.get(key)
            && !val.is_empty()
        {
            return val.clone();
        }
    }
    "default-pool".to_owned()
}

fn extract_node_arch(node: &ResourceRecord) -> Option<String> {
    node.labels
        .get("kubernetes.io/arch")
        .or_else(|| node.labels.get("beta.kubernetes.io/arch"))
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            node.summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["status", "nodeInfo", "architecture"]))
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
}

fn is_spot_node(node: &ResourceRecord) -> bool {
    let label_eq = |k: &str, expected: &str| {
        node.labels
            .get(k)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case(expected))
    };
    label_eq("eks.amazonaws.com/capacityType", "SPOT")
        || label_eq("karpenter.sh/capacity-type", "spot")
        || label_eq("cloud.google.com/gke-spot", "true")
        || label_eq("cloud.google.com/gke-preemptible", "true")
        || label_eq("kubernetes.azure.com/scalesetpriority", "spot")
        || label_eq("node-lifecycle", "spot")
}

fn extract_node_kubelet_version(node: &ResourceRecord) -> Option<String> {
    node.summary_json
        .as_ref()
        .and_then(|j| json_str(j, &["status", "nodeInfo", "kubeletVersion"]))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            node.extra_columns
                .get("Version")
                .or_else(|| node.extra_columns.get("version"))
                .filter(|s| !s.is_empty())
                .cloned()
        })
}

fn extract_node_roles(node: &ResourceRecord) -> Vec<String> {
    let mut roles = Vec::new();
    for k in node.labels.keys() {
        if let Some(role) = k.strip_prefix("node-role.kubernetes.io/")
            && !role.is_empty()
        {
            roles.push(role.to_owned());
        }
    }
    roles.sort();
    roles
}

fn extract_node_taints(node: &ResourceRecord) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(taints) = node
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "taints"]))
        .and_then(Value::as_array)
    {
        for t in taints {
            let key = t.get("key").and_then(Value::as_str).unwrap_or("");
            let effect = t.get("effect").and_then(Value::as_str).unwrap_or("");
            if !key.is_empty() {
                out.push(format!("{key}:{effect}"));
            }
        }
    }
    out
}

pub(crate) fn extract_node_allocatable(node: &ResourceRecord) -> (u64, u64, u32, u32) {
    let mut cpu = node.cpu_limit_m.unwrap_or(0);
    let mut mem = node.mem_limit_bytes.unwrap_or(0);
    let mut pods = 110u32;
    let mut gpus = 0u32;

    if let Some(alloc) = node
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["status", "allocatable"]))
    {
        if cpu == 0
            && let Some(s) = alloc.get("cpu").and_then(Value::as_str)
            && let Ok(parsed) = CpuMillicores::parse_k8s(s)
        {
            cpu = parsed.as_millicores();
        }
        if mem == 0
            && let Some(s) = alloc.get("memory").and_then(Value::as_str)
            && let Ok(parsed) = MemoryBytes::parse_k8s(s)
        {
            mem = parsed.as_bytes();
        }
        if let Some(p) = json_u64(alloc, &["pods"]) {
            pods = u32::try_from(p).unwrap_or(u32::MAX);
        }
        for gpu_key in ["nvidia.com/gpu", "amd.com/gpu", "google.com/tpu"] {
            if let Some(g) = json_u64(alloc, &[gpu_key]) {
                gpus = gpus.saturating_add(u32::try_from(g).unwrap_or(u32::MAX));
            }
        }
    }

    (cpu, mem, pods, gpus)
}

pub(crate) fn extract_pod_gpu_request(pod: &ResourceRecord) -> u32 {
    let mut total = 0u32;
    if let Some(containers) = pod
        .summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "containers"]))
        .and_then(Value::as_array)
    {
        for c in containers {
            for gpu_key in ["nvidia.com/gpu", "amd.com/gpu", "google.com/tpu"] {
                if let Some(g) = json_at(c, &["resources", "requests", gpu_key])
                    .or_else(|| json_at(c, &["resources", "limits", gpu_key]))
                {
                    let val = g
                        .as_u64()
                        .or_else(|| g.as_str().and_then(|s| s.parse::<u64>().ok()))
                        .unwrap_or(0);
                    total = total.saturating_add(u32::try_from(val).unwrap_or(u32::MAX));
                }
            }
        }
    }
    total
}

/// Zone-level node/pod imbalance summary for a region in [`NodeTopology`].
#[derive(Clone, Debug, PartialEq)]
pub struct ZoneBalanceSummary {
    pub region: String,
    pub max_zone: String,
    pub min_zone: String,
    pub max_nodes: usize,
    pub min_nodes: usize,
    /// Percentage skew between largest and smallest zone (`0.0` = balanced).
    pub skew_pct: f64,
}

/// Computes node-count balance skew across availability zones for each multi-zone region.
#[must_use]
pub fn compute_zone_balance_skew(topology: &NodeTopology) -> Vec<ZoneBalanceSummary> {
    let mut out = Vec::new();
    for region in &topology.regions {
        if region.zones.len() < 2 {
            continue;
        }
        let Some(max_z) = region.zones.iter().max_by_key(|z| z.nodes.len()) else {
            continue;
        };
        let Some(min_z) = region.zones.iter().min_by_key(|z| z.nodes.len()) else {
            continue;
        };
        let max_n = max_z.nodes.len();
        let min_n = min_z.nodes.len();
        let skew_pct = if max_n == 0 {
            0.0
        } else {
            ((max_n - min_n) as f64 / max_n as f64) * 100.0
        };
        out.push(ZoneBalanceSummary {
            region: region.region.clone(),
            max_zone: max_z.zone.clone(),
            min_zone: min_z.zone.clone(),
            max_nodes: max_n,
            min_nodes: min_n,
            skew_pct,
        });
    }
    out
}

/// Summarizes degraded node conditions (`Ready!=True`, `*Pressure=True`, `NetworkUnavailable=True`)
/// keyed by node name.
#[must_use]
pub fn summarize_node_conditions(snapshot: &ClusterSnapshot) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for node in resources_of_kind(snapshot, "Node") {
        let Some(conds) = node
            .summary_json
            .as_deref()
            .and_then(|j| json_at(j, &["status", "conditions"]))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let mut issues = Vec::new();
        for c in conds {
            let t = c.get("type").and_then(Value::as_str).unwrap_or("");
            let s = c.get("status").and_then(Value::as_str).unwrap_or("");
            if (t == "Ready" && s != "True")
                || (matches!(
                    t,
                    "DiskPressure" | "MemoryPressure" | "PIDPressure" | "NetworkUnavailable"
                ) && s == "True")
            {
                issues.push(format!("{t}={s}"));
            }
        }
        if !issues.is_empty() {
            out.insert(node.key.name.clone(), issues);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn node_topology_computes_zone_skew_and_degraded_conditions() {
        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let mk_node = |name: &str, zone: &str, conds: Value| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Node".to_owned(),
                    plural: "nodes".to_owned(),
                    namespaced: false,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: None,
                name: name.to_owned(),
                uid: ResourceUid::new(format!("node-{name}")),
            },
            labels: BTreeMap::from([
                (
                    "topology.kubernetes.io/region".to_owned(),
                    "us-east-1".to_owned(),
                ),
                ("topology.kubernetes.io/zone".to_owned(), zone.to_owned()),
            ]),
            summary_json: Some(Arc::new(json!({ "status": { "conditions": conds } }))),
            ..ResourceRecord::default()
        };
        let n1 = mk_node(
            "n1",
            "us-east-1a",
            json!([{ "type": "Ready", "status": "True" }]),
        );
        let n2 = mk_node(
            "n2",
            "us-east-1a",
            json!([{ "type": "DiskPressure", "status": "True" }]),
        );
        let n3 = mk_node(
            "n3",
            "us-east-1b",
            json!([{ "type": "Ready", "status": "True" }]),
        );
        let k = n1.key.kind.canonical_key();
        snap.kind_records_mut(k).extend([n1, n2, n3]);

        let topo = build_node_topology(&snap);
        let skew = compute_zone_balance_skew(&topo);
        assert_eq!(skew.len(), 1);
        assert_eq!(skew[0].max_nodes, 2);
        assert_eq!(skew[0].min_nodes, 1);
        assert!((skew[0].skew_pct - 50.0).abs() < 0.01);

        let conds = summarize_node_conditions(&snap);
        assert_eq!(conds.get("n2"), Some(&vec!["DiskPressure=True".to_owned()]));
        assert!(!conds.contains_key("n1"));
    }
}

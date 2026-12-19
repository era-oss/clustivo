//! Pure-Rust High-Density Pod/Node Tile Heatmap Grouping & Coloring Engine (`F-11.6`).
//!
//! Groups Pods (or Nodes) by Node, Namespace, Availability Zone, or arbitrary Label key and
//! computes normalized heat intensity (`0.0..=1.0`) + severity colored by Health Status,
//! CPU %, Memory %, or Restart Count.

use std::collections::{BTreeMap, HashMap};

use clustivo_types::{ClusterId, ClusterSnapshot, HealthLevel, ObjectKey, ResourceRecord};

use crate::helpers::resources_of_kind;
use crate::node_topology::extract_node_allocatable;

/// Grouping axis for the high-density tile heatmap (`F-11.6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeatmapGroupBy {
    Node,
    Namespace,
    Zone,
    Label(String),
}

/// Metric/color axis for tile coloring (`F-11.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeatmapColorBy {
    Status,
    CpuPercent,
    MemoryPercent,
    Restarts,
}

/// Visual heat bucket mapped to theme tokens by the GUI renderer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HeatmapSeverity {
    Healthy,
    Pending,
    Warning,
    Critical,
    Unknown,
}

/// Single interactive tile inside a [`HeatmapGroup`].
#[derive(Clone, Debug, PartialEq)]
pub struct HeatmapTile {
    pub key: ObjectKey,
    pub name: String,
    pub namespace: Option<String>,
    pub node_name: Option<String>,
    pub group_key: String,
    /// Normalized heat intensity in `0.0..=1.0`.
    pub intensity: f32,
    pub severity: HeatmapSeverity,
    pub display_metric: String,
    pub status_phase: String,
    pub restarts: u32,
    pub cpu_percent: Option<f32>,
    pub mem_percent: Option<f32>,
}

/// Contiguous group of tiles sharing a common [`HeatmapGroupBy`] key.
#[derive(Clone, Debug, PartialEq)]
pub struct HeatmapGroup {
    pub group_key: String,
    pub tiles: Vec<HeatmapTile>,
    pub healthy_count: usize,
    pub warning_count: usize,
    pub critical_count: usize,
}

/// Complete grouped tile heatmap ready for GPU rendering.
#[derive(Clone, Debug, PartialEq)]
pub struct PodHeatmap {
    pub cluster_id: ClusterId,
    pub group_by: HeatmapGroupBy,
    pub color_by: HeatmapColorBy,
    pub groups: Vec<HeatmapGroup>,
    pub total_tiles: usize,
}

/// Builds a grouped & colored Pod tile heatmap from a [`ClusterSnapshot`].
#[must_use]
pub fn build_pod_heatmap(
    snapshot: &ClusterSnapshot,
    group_by: HeatmapGroupBy,
    color_by: HeatmapColorBy,
    namespace_filter: Option<&str>,
) -> PodHeatmap {
    // Index Node -> (zone, cpu_alloc_m, mem_alloc_bytes) for Zone grouping and utilization fallbacks.
    let mut node_zones: HashMap<&str, String> = HashMap::new();
    let mut node_caps: HashMap<&str, (u64, u64)> = HashMap::new();
    for node in resources_of_kind(snapshot, "Node") {
        let zone = node
            .labels
            .get("topology.kubernetes.io/zone")
            .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/zone"))
            .cloned()
            .unwrap_or_else(|| "unknown-zone".to_owned());
        node_zones.insert(node.key.name.as_str(), zone);
        let (cpu_alloc, mem_alloc, _, _) = extract_node_allocatable(node);
        node_caps.insert(node.key.name.as_str(), (cpu_alloc, mem_alloc));
    }

    let mut groups_map: BTreeMap<String, Vec<HeatmapTile>> = BTreeMap::new();

    for pod in resources_of_kind(snapshot, "Pod") {
        if let Some(ns_filter) = namespace_filter
            && pod.key.namespace.as_deref() != Some(ns_filter)
        {
            continue;
        }

        let group_key = match &group_by {
            HeatmapGroupBy::Node => pod
                .node_name
                .clone()
                .unwrap_or_else(|| "unscheduled".to_owned()),
            HeatmapGroupBy::Namespace => pod
                .key
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned()),
            HeatmapGroupBy::Zone => pod
                .node_name
                .as_deref()
                .and_then(|nn| node_zones.get(nn).cloned())
                .unwrap_or_else(|| "unscheduled".to_owned()),
            HeatmapGroupBy::Label(label_key) => pod
                .labels
                .get(label_key)
                .cloned()
                .unwrap_or_else(|| "(unlabeled)".to_owned()),
        };

        let (node_cpu, node_mem) = pod
            .node_name
            .as_deref()
            .and_then(|nn| node_caps.get(nn).copied())
            .unwrap_or((0, 0));

        let cpu_pct = compute_utilization_pct(
            pod.cpu_usage_m,
            pod.cpu_limit_m.filter(|&v| v > 0),
            pod.cpu_request_m.filter(|&v| v > 0),
            (node_cpu > 0).then_some(node_cpu),
        );
        let mem_pct = compute_utilization_pct(
            pod.mem_usage_bytes,
            pod.mem_limit_bytes.filter(|&v| v > 0),
            pod.mem_request_bytes.filter(|&v| v > 0),
            (node_mem > 0).then_some(node_mem),
        );

        let restarts = pod.restarts.unwrap_or(0);
        let (intensity, severity, display_metric) =
            color_tile(pod, color_by, cpu_pct, mem_pct, restarts);

        let tile = HeatmapTile {
            key: pod.key.clone(),
            name: pod.key.name.clone(),
            namespace: pod.key.namespace.clone(),
            node_name: pod.node_name.clone(),
            group_key: group_key.clone(),
            intensity,
            severity,
            display_metric,
            status_phase: pod.status_phase.clone(),
            restarts,
            cpu_percent: cpu_pct,
            mem_percent: mem_pct,
        };

        groups_map.entry(group_key).or_default().push(tile);
    }

    finalize_heatmap(snapshot.cluster_id.clone(), group_by, color_by, groups_map)
}

/// Builds a Node tile heatmap grouped by Zone (or label / flat cluster) and colored by
/// Status, CPU %, or Memory %.
#[must_use]
pub fn build_node_heatmap(
    snapshot: &ClusterSnapshot,
    group_by: HeatmapGroupBy,
    color_by: HeatmapColorBy,
) -> PodHeatmap {
    let mut groups_map: BTreeMap<String, Vec<HeatmapTile>> = BTreeMap::new();

    for node in resources_of_kind(snapshot, "Node") {
        let group_key = match &group_by {
            HeatmapGroupBy::Zone => node
                .labels
                .get("topology.kubernetes.io/zone")
                .or_else(|| node.labels.get("failure-domain.beta.kubernetes.io/zone"))
                .cloned()
                .unwrap_or_else(|| "unknown-zone".to_owned()),
            HeatmapGroupBy::Label(label_key) => node
                .labels
                .get(label_key)
                .cloned()
                .unwrap_or_else(|| "(unlabeled)".to_owned()),
            HeatmapGroupBy::Node | HeatmapGroupBy::Namespace => {
                crate::node_topology::detect_node_pool(node)
            }
        };

        let (cpu_alloc, mem_alloc, _, _) = extract_node_allocatable(node);
        let cpu_pct = compute_utilization_pct(
            node.cpu_usage_m,
            (cpu_alloc > 0).then_some(cpu_alloc),
            None,
            None,
        );
        let mem_pct = compute_utilization_pct(
            node.mem_usage_bytes,
            (mem_alloc > 0).then_some(mem_alloc),
            None,
            None,
        );
        let (intensity, severity, display_metric) = color_tile(node, color_by, cpu_pct, mem_pct, 0);

        let tile = HeatmapTile {
            key: node.key.clone(),
            name: node.key.name.clone(),
            namespace: None,
            node_name: Some(node.key.name.clone()),
            group_key: group_key.clone(),
            intensity,
            severity,
            display_metric,
            status_phase: node.status_phase.clone(),
            restarts: 0,
            cpu_percent: cpu_pct,
            mem_percent: mem_pct,
        };
        groups_map.entry(group_key).or_default().push(tile);
    }

    finalize_heatmap(snapshot.cluster_id.clone(), group_by, color_by, groups_map)
}

fn finalize_heatmap(
    cluster_id: ClusterId,
    group_by: HeatmapGroupBy,
    color_by: HeatmapColorBy,
    groups_map: BTreeMap<String, Vec<HeatmapTile>>,
) -> PodHeatmap {
    let mut groups = Vec::with_capacity(groups_map.len());
    let mut total_tiles = 0usize;

    for (group_key, mut tiles) in groups_map {
        // Sort tiles hottest/worst first inside each group for immediate visual triage.
        tiles.sort_by(|a, b| {
            severity_hotness(b.severity)
                .cmp(&severity_hotness(a.severity))
                .then_with(|| {
                    b.intensity
                        .partial_cmp(&a.intensity)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.name.cmp(&b.name))
        });

        let healthy_count = tiles
            .iter()
            .filter(|t| t.severity == HeatmapSeverity::Healthy)
            .count();
        let warning_count = tiles
            .iter()
            .filter(|t| {
                matches!(
                    t.severity,
                    HeatmapSeverity::Warning | HeatmapSeverity::Pending
                )
            })
            .count();
        let critical_count = tiles
            .iter()
            .filter(|t| t.severity == HeatmapSeverity::Critical)
            .count();

        total_tiles += tiles.len();
        groups.push(HeatmapGroup {
            group_key,
            tiles,
            healthy_count,
            warning_count,
            critical_count,
        });
    }

    PodHeatmap {
        cluster_id,
        group_by,
        color_by,
        groups,
        total_tiles,
    }
}

fn compute_utilization_pct(
    usage: Option<u64>,
    limit: Option<u64>,
    request: Option<u64>,
    fallback_alloc: Option<u64>,
) -> Option<f32> {
    let used = usage?;
    let denom = limit.or(request).or(fallback_alloc)?;
    if denom == 0 {
        return None;
    }
    Some(((used as f64 / denom as f64) * 100.0) as f32)
}

fn color_tile(
    rec: &ResourceRecord,
    color_by: HeatmapColorBy,
    cpu_pct: Option<f32>,
    mem_pct: Option<f32>,
    restarts: u32,
) -> (f32, HeatmapSeverity, String) {
    match color_by {
        HeatmapColorBy::Status => {
            let (intensity, sev) = match rec.health {
                HealthLevel::Healthy => (0.15, HeatmapSeverity::Healthy),
                HealthLevel::Pending => (0.45, HeatmapSeverity::Pending),
                HealthLevel::Warning => (0.70, HeatmapSeverity::Warning),
                HealthLevel::Error => (1.0, HeatmapSeverity::Critical),
                HealthLevel::Unknown => (0.25, HeatmapSeverity::Unknown),
            };
            (intensity, sev, rec.status_phase.clone())
        }
        HeatmapColorBy::CpuPercent => match cpu_pct {
            Some(pct) => {
                let intensity = (pct / 100.0).clamp(0.0, 1.0);
                let sev = pct_to_severity(pct);
                (intensity, sev, format!("{pct:.0}% CPU"))
            }
            None => (0.0, HeatmapSeverity::Unknown, "n/a".to_owned()),
        },
        HeatmapColorBy::MemoryPercent => match mem_pct {
            Some(pct) => {
                let intensity = (pct / 100.0).clamp(0.0, 1.0);
                let sev = pct_to_severity(pct);
                (intensity, sev, format!("{pct:.0}% Mem"))
            }
            None => (0.0, HeatmapSeverity::Unknown, "n/a".to_owned()),
        },
        HeatmapColorBy::Restarts => {
            let intensity = (restarts as f32 / 10.0).clamp(0.0, 1.0);
            let sev = if restarts >= 5 {
                HeatmapSeverity::Critical
            } else if restarts >= 1 {
                HeatmapSeverity::Warning
            } else {
                HeatmapSeverity::Healthy
            };
            (intensity, sev, format!("{restarts} restarts"))
        }
    }
}

fn pct_to_severity(pct: f32) -> HeatmapSeverity {
    if pct >= 90.0 {
        HeatmapSeverity::Critical
    } else if pct >= 75.0 {
        HeatmapSeverity::Warning
    } else {
        HeatmapSeverity::Healthy
    }
}

const fn severity_hotness(s: HeatmapSeverity) -> u8 {
    match s {
        HeatmapSeverity::Critical => 4,
        HeatmapSeverity::Warning => 3,
        HeatmapSeverity::Pending => 2,
        HeatmapSeverity::Unknown => 1,
        HeatmapSeverity::Healthy => 0,
    }
}

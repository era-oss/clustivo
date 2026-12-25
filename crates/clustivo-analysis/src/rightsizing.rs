//! Pure-Rust VPA (`autoscaling.k8s.io/v1`) recommendation parser, PR-ready YAML strategic-merge
//! patch generator, and PDB / single-replica reliability guardrails (`F-14.1`, `F-14.3`).

use std::collections::{BTreeMap, HashMap};

use clustivo_types::{
    ClusterSnapshot, ContainerRoleKind, CpuMillicores, DrainPdbRisk, MemoryBytes, PodResizeStatus,
    ResourceRecord,
};
use serde_json::Value;

pub use crate::triage::classify_container_role;

use crate::helpers::{
    LabelSelectorSpec, extract_workload_selector, is_platform_namespace, json_at, json_i64,
    json_str, owner_ref_tuples, resources_of_kind,
};

/// Parsed container bounds from `VerticalPodAutoscaler.status.recommendation.containerRecommendations`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpaContainerRecommendation {
    pub container_name: String,
    pub lower_cpu_m: Option<u64>,
    pub lower_mem_bytes: Option<u64>,
    pub target_cpu_m: Option<u64>,
    pub target_mem_bytes: Option<u64>,
    pub uncapped_cpu_m: Option<u64>,
    pub uncapped_mem_bytes: Option<u64>,
    pub upper_cpu_m: Option<u64>,
    pub upper_mem_bytes: Option<u64>,
}

/// Parsed `autoscaling.k8s.io/v1` `VerticalPodAutoscaler` resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedVpa {
    pub namespace: String,
    pub name: String,
    pub target_kind: String,
    pub target_name: String,
    pub update_mode: String,
    pub container_recommendations: Vec<VpaContainerRecommendation>,
}

impl ParsedVpa {
    /// Sum of `target` CPU millicores across all container recommendations.
    #[must_use]
    pub fn total_target_cpu_m(&self) -> Option<u64> {
        let mut any = false;
        let mut sum = 0u64;
        for c in &self.container_recommendations {
            if let Some(v) = c.target_cpu_m {
                any = true;
                sum = sum.saturating_add(v);
            }
        }
        any.then_some(sum)
    }

    /// Sum of `target` memory bytes across all container recommendations.
    #[must_use]
    pub fn total_target_mem_bytes(&self) -> Option<u64> {
        let mut any = false;
        let mut sum = 0u64;
        for c in &self.container_recommendations {
            if let Some(v) = c.target_mem_bytes {
                any = true;
                sum = sum.saturating_add(v);
            }
        }
        any.then_some(sum)
    }
}

/// Reliability guardrail assessment for a Pod or owning workload (`F-14.3`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkloadReliabilityGuardrail {
    pub owner_kind: String,
    pub owner_name: String,
    pub replicas: Option<i64>,
    pub single_replica_risk: bool,
    pub pdb_protected: bool,
    pub pdb_name: Option<String>,
    pub pdb_blocks_disruption: bool,
    pub has_pod_anti_affinity: bool,
    pub warnings: Vec<String>,
}

/// Parses all `VerticalPodAutoscaler` (`autoscaling.k8s.io/v1`) objects in a [`ClusterSnapshot`].
#[must_use]
pub fn parse_vpa_recommendations(snapshot: &ClusterSnapshot) -> Vec<ParsedVpa> {
    let mut out = Vec::new();
    for vpa in resources_of_kind(snapshot, "VerticalPodAutoscaler") {
        let Some(j) = vpa.summary_json.as_ref() else {
            continue;
        };
        let ns = vpa
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let target_kind = json_str(j, &["spec", "targetRef", "kind"])
            .unwrap_or("")
            .to_owned();
        let target_name = json_str(j, &["spec", "targetRef", "name"])
            .unwrap_or("")
            .to_owned();
        if target_kind.is_empty() || target_name.is_empty() {
            continue;
        }
        let update_mode = json_str(j, &["spec", "updatePolicy", "updateMode"])
            .unwrap_or("Auto")
            .to_owned();

        let mut container_recommendations = Vec::new();
        if let Some(arr) = json_at(j, &["status", "recommendation", "containerRecommendations"])
            .and_then(Value::as_array)
        {
            for item in arr {
                let cname = item
                    .get("containerName")
                    .and_then(Value::as_str)
                    .unwrap_or("app")
                    .to_owned();
                container_recommendations.push(VpaContainerRecommendation {
                    container_name: cname,
                    lower_cpu_m: parse_cpu_at(item, &["lowerBound", "cpu"]),
                    lower_mem_bytes: parse_mem_at(item, &["lowerBound", "memory"]),
                    target_cpu_m: parse_cpu_at(item, &["target", "cpu"]),
                    target_mem_bytes: parse_mem_at(item, &["target", "memory"]),
                    uncapped_cpu_m: parse_cpu_at(item, &["uncappedTarget", "cpu"]),
                    uncapped_mem_bytes: parse_mem_at(item, &["uncappedTarget", "memory"]),
                    upper_cpu_m: parse_cpu_at(item, &["upperBound", "cpu"]),
                    upper_mem_bytes: parse_mem_at(item, &["upperBound", "memory"]),
                });
            }
        }

        out.push(ParsedVpa {
            namespace: ns,
            name: vpa.key.name.clone(),
            target_kind,
            target_name,
            update_mode,
            container_recommendations,
        });
    }

    out.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// Generates a PR-ready Kubernetes strategic-merge patch YAML snippet for rightsizing container
/// CPU/memory requests and optional limits.
#[must_use]
pub fn generate_rightsizing_patch_yaml(
    target_kind: &str,
    target_name: &str,
    namespace: &str,
    container_name: &str,
    cpu_request_m: u64,
    mem_request_bytes: u64,
    cpu_limit_m: Option<u64>,
    mem_limit_bytes: Option<u64>,
) -> String {
    let api_version = match target_kind {
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => "apps/v1",
        "Job" | "CronJob" => "batch/v1",
        _ => "v1",
    };
    let cpu_req_str = format_k8s_cpu(cpu_request_m);
    let mem_req_str = format_k8s_memory(mem_request_bytes);

    let limits_block = match (cpu_limit_m, mem_limit_bytes) {
        (Some(cl), Some(ml)) => format!(
            "\n          limits:\n            cpu: \"{}\"\n            memory: \"{}\"",
            format_k8s_cpu(cl),
            format_k8s_memory(ml)
        ),
        (None, Some(ml)) => format!(
            "\n          limits:\n            memory: \"{}\"",
            format_k8s_memory(ml)
        ),
        (Some(cl), None) => format!(
            "\n          limits:\n            cpu: \"{}\"",
            format_k8s_cpu(cl)
        ),
        (None, None) => String::new(),
    };

    if target_kind == "Job" {
        return format!(
            "# Job '{target_name}' in namespace '{namespace}' has an immutable spec.template.\n# Update the owning CronJob or recreate the Job with container '{container_name}' requests cpu: \"{cpu_req_str}\", memory: \"{mem_req_str}\".\n"
        );
    }

    if target_kind == "Pod" {
        let pod_limits = limits_block.replace("\n          ", "\n      ");
        return format!(
            "apiVersion: {api_version}\nkind: Pod\nmetadata:\n  name: {target_name}\n  namespace: {namespace}\nspec:\n  containers:\n    - name: {container_name}\n      resources:\n        requests:\n          cpu: \"{cpu_req_str}\"\n          memory: \"{mem_req_str}\"{pod_limits}\n"
        );
    }

    if target_kind == "CronJob" {
        let cj_limits = limits_block.replace("\n          ", "\n                  ");
        return format!(
            "apiVersion: {api_version}\nkind: CronJob\nmetadata:\n  name: {target_name}\n  namespace: {namespace}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: {container_name}\n              resources:\n                requests:\n                  cpu: \"{cpu_req_str}\"\n                  memory: \"{mem_req_str}\"{cj_limits}\n"
        );
    }

    format!(
        "apiVersion: {api_version}\nkind: {target_kind}\nmetadata:\n  name: {target_name}\n  namespace: {namespace}\nspec:\n  template:\n    spec:\n      containers:\n        - name: {container_name}\n          resources:\n            requests:\n              cpu: \"{cpu_req_str}\"\n              memory: \"{mem_req_str}\"{limits_block}\n"
    )
}

/// Resolves the top-level controller `(kind, name, replicas)` for a Pod inside a snapshot.
#[must_use]
pub fn resolve_pod_owner_workload<'a>(
    snapshot: &'a ClusterSnapshot,
    pod: &ResourceRecord,
) -> (String, String, Option<i64>, Option<&'a ResourceRecord>) {
    let ns = pod.key.namespace.as_deref();
    let owners = owner_ref_tuples(pod);

    // Index ReplicaSets, Deployments, StatefulSets, DaemonSets by (ns, name)
    let find_rec = |kind: &str, name: &str| -> Option<&'a ResourceRecord> {
        resources_of_kind(snapshot, kind)
            .into_iter()
            .find(|r| r.key.namespace.as_deref() == ns && r.key.name == name)
    };

    for (_, kind, name) in &owners {
        if kind == "ReplicaSet" {
            if let Some(rs) = find_rec("ReplicaSet", name) {
                for (_, rs_owner_kind, rs_owner_name) in owner_ref_tuples(rs) {
                    if rs_owner_kind == "Deployment" {
                        let deploy = find_rec("Deployment", &rs_owner_name);
                        let replicas = deploy.and_then(extract_desired_replicas);
                        return (rs_owner_kind, rs_owner_name, replicas, deploy);
                    }
                }
                let replicas = extract_desired_replicas(rs);
                return (kind.clone(), name.clone(), replicas, Some(rs));
            }
            // Heuristic fallback if ReplicaSet object isn't cached: trim `-<hash>` suffix
            if let Some((deploy_name, _)) = name.rsplit_once('-')
                && let Some(deploy) = find_rec("Deployment", deploy_name)
            {
                let replicas = extract_desired_replicas(deploy);
                return (
                    "Deployment".to_owned(),
                    deploy_name.to_owned(),
                    replicas,
                    Some(deploy),
                );
            }
        } else if kind == "Job" {
            if let Some(job) = find_rec("Job", name) {
                for (_, job_owner_kind, job_owner_name) in owner_ref_tuples(job) {
                    if job_owner_kind == "CronJob" {
                        let cj = find_rec("CronJob", &job_owner_name);
                        let replicas = cj.and_then(extract_desired_replicas);
                        return (job_owner_kind, job_owner_name, replicas, cj);
                    }
                }
                let replicas = extract_desired_replicas(job);
                return (kind.clone(), name.clone(), replicas, Some(job));
            }
            return (kind.clone(), name.clone(), None, None);
        } else if matches!(kind.as_str(), "Deployment" | "StatefulSet" | "DaemonSet") {
            let rec = find_rec(kind, name);
            let replicas = rec.and_then(extract_desired_replicas);
            return (kind.clone(), name.clone(), replicas, rec);
        }
    }

    ("Pod".to_owned(), pod.key.name.clone(), Some(1), None)
}

struct IndexedPdb<'a> {
    name: &'a str,
    selector: LabelSelectorSpec,
    disruptions_allowed: Option<i64>,
    max_unavail_zero: bool,
    min_avail_pct_100: bool,
    min_avail_num: Option<i64>,
}

/// Pre-indexed workload/PDB/node tables eliminating `O(Pods * (RS + Deploy + PDB))` rescans.
pub(crate) struct ReliabilityIndex<'a> {
    by_kind_ns_name: HashMap<(&'static str, Option<&'a str>, &'a str), &'a ResourceRecord>,
    pdbs_by_ns: HashMap<&'a str, Vec<IndexedPdb<'a>>>,
    total_nodes: usize,
    schedulable_nodes: usize,
}

impl<'a> ReliabilityIndex<'a> {
    pub(crate) fn build(snapshot: &'a ClusterSnapshot) -> Self {
        let mut by_kind_ns_name = HashMap::new();
        for kind in [
            "ReplicaSet",
            "Deployment",
            "StatefulSet",
            "DaemonSet",
            "Job",
            "CronJob",
        ] {
            for r in resources_of_kind(snapshot, kind) {
                by_kind_ns_name.insert((kind, r.key.namespace.as_deref(), r.key.name.as_str()), r);
            }
        }

        let mut pdbs_by_ns: HashMap<&'a str, Vec<IndexedPdb<'a>>> = HashMap::new();
        for pdb in resources_of_kind(snapshot, "PodDisruptionBudget") {
            let Some(ns) = pdb.key.namespace.as_deref() else {
                continue;
            };
            let Some(selector) = extract_workload_selector(pdb) else {
                continue;
            };
            let (disruptions_allowed, max_unavail_zero, min_avail_pct_100, min_avail_num) =
                if let Some(j) = pdb.summary_json.as_ref() {
                    let d = json_i64(j, &["status", "disruptionsAllowed"]);
                    let max_z = match json_at(j, &["spec", "maxUnavailable"]) {
                        Some(Value::Number(n)) => n.as_i64() == Some(0),
                        Some(Value::String(s)) => s.trim() == "0" || s.trim() == "0%",
                        _ => false,
                    };
                    let (min_100, min_n) = match json_at(j, &["spec", "minAvailable"]) {
                        Some(Value::String(s)) => (s.trim() == "100%", None),
                        Some(Value::Number(n)) => (false, n.as_i64()),
                        _ => (false, None),
                    };
                    (d, max_z, min_100, min_n)
                } else {
                    (None, false, false, None)
                };
            pdbs_by_ns.entry(ns).or_default().push(IndexedPdb {
                name: pdb.key.name.as_str(),
                selector,
                disruptions_allowed,
                max_unavail_zero,
                min_avail_pct_100,
                min_avail_num,
            });
        }

        let nodes = resources_of_kind(snapshot, "Node");
        let total_nodes = nodes.len();
        let schedulable_nodes = nodes
            .iter()
            .filter(|n| {
                let unschedulable = n
                    .summary_json
                    .as_ref()
                    .and_then(|j| json_at(j, &["spec", "unschedulable"]).and_then(Value::as_bool))
                    .unwrap_or(false)
                    || n.status_phase.contains("SchedulingDisabled");
                !unschedulable
            })
            .count();

        Self {
            by_kind_ns_name,
            pdbs_by_ns,
            total_nodes,
            schedulable_nodes,
        }
    }

    pub(crate) fn resolve_pod_owner(
        &self,
        pod: &ResourceRecord,
    ) -> (String, String, Option<i64>, Option<&'a ResourceRecord>) {
        let ns = pod.key.namespace.as_deref();
        let owners = owner_ref_tuples(pod);

        for (_, kind, name) in &owners {
            if kind == "ReplicaSet" {
                if let Some(&rs) = self.by_kind_ns_name.get(&("ReplicaSet", ns, name.as_str())) {
                    for (_, rs_owner_kind, rs_owner_name) in owner_ref_tuples(rs) {
                        if rs_owner_kind == "Deployment" {
                            let deploy = self
                                .by_kind_ns_name
                                .get(&("Deployment", ns, rs_owner_name.as_str()))
                                .copied();
                            let replicas = deploy.and_then(extract_desired_replicas);
                            return (rs_owner_kind, rs_owner_name, replicas, deploy);
                        }
                    }
                    let replicas = extract_desired_replicas(rs);
                    return (kind.clone(), name.clone(), replicas, Some(rs));
                }
                if let Some((deploy_name, _)) = name.rsplit_once('-')
                    && let Some(&deploy) =
                        self.by_kind_ns_name.get(&("Deployment", ns, deploy_name))
                {
                    let replicas = extract_desired_replicas(deploy);
                    return (
                        "Deployment".to_owned(),
                        deploy_name.to_owned(),
                        replicas,
                        Some(deploy),
                    );
                }
            } else if kind == "Job" {
                if let Some(&job) = self.by_kind_ns_name.get(&("Job", ns, name.as_str())) {
                    for (_, job_owner_kind, job_owner_name) in owner_ref_tuples(job) {
                        if job_owner_kind == "CronJob" {
                            let cj = self
                                .by_kind_ns_name
                                .get(&("CronJob", ns, job_owner_name.as_str()))
                                .copied();
                            let replicas = cj.and_then(extract_desired_replicas);
                            return (job_owner_kind, job_owner_name, replicas, cj);
                        }
                    }
                    let replicas = extract_desired_replicas(job);
                    return (kind.clone(), name.clone(), replicas, Some(job));
                }
                return (kind.clone(), name.clone(), None, None);
            } else if let Some(static_kind) = match kind.as_str() {
                "Deployment" => Some("Deployment"),
                "StatefulSet" => Some("StatefulSet"),
                "DaemonSet" => Some("DaemonSet"),
                _ => None,
            } {
                let rec = self
                    .by_kind_ns_name
                    .get(&(static_kind, ns, name.as_str()))
                    .copied();
                let replicas = rec.and_then(extract_desired_replicas);
                return (kind.clone(), name.clone(), replicas, rec);
            }
        }

        ("Pod".to_owned(), pod.key.name.clone(), Some(1), None)
    }

    pub(crate) fn assess_pod(&self, pod: &ResourceRecord) -> (WorkloadReliabilityGuardrail, bool) {
        let ns = pod.key.namespace.as_deref().unwrap_or("default");
        let (owner_kind, owner_name, replicas, owner_rec) = self.resolve_pod_owner(pod);

        let is_daemonset = owner_kind == "DaemonSet";
        let single_replica_risk = !is_daemonset && replicas.is_some_and(|r| r <= 1);

        let mut pdb_protected = false;
        let mut pdb_name = None;
        let mut pdb_blocks_disruption = false;

        if let Some(pdbs) = self.pdbs_by_ns.get(ns) {
            for pdb in pdbs {
                if !pdb.selector.matches(&pod.labels) {
                    continue;
                }
                pdb_protected = true;
                if pdb_name.is_none() {
                    pdb_name = Some(pdb.name.to_owned());
                }
                let min_avail_full = pdb.min_avail_pct_100
                    || pdb
                        .min_avail_num
                        .is_some_and(|m| replicas.is_some_and(|r| r > 0 && m >= r));
                if pdb.disruptions_allowed == Some(0) || pdb.max_unavail_zero || min_avail_full {
                    pdb_blocks_disruption = true;
                    pdb_name = Some(pdb.name.to_owned());
                }
            }
        }

        let anti_affinity_val = pod
            .summary_json
            .as_ref()
            .and_then(|j| json_at(j, &["spec", "affinity", "podAntiAffinity"]))
            .or_else(|| {
                owner_rec
                    .and_then(|r| r.summary_json.as_ref())
                    .and_then(|j| {
                        json_at(
                            j,
                            &["spec", "template", "spec", "affinity", "podAntiAffinity"],
                        )
                    })
            });
        let has_pod_anti_affinity = anti_affinity_val.is_some();
        let has_required_anti_affinity = anti_affinity_val
            .and_then(|aa| aa.get("requiredDuringSchedulingIgnoredDuringExecution"))
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty());

        let mut warnings = Vec::new();
        if single_replica_risk {
            warnings.push(format!(
                "Single-replica {owner_kind} '{owner_name}' risks downtime during rolling restart or node drain."
            ));
        }
        if !pdb_protected && !is_daemonset && !is_platform_namespace(ns) {
            warnings.push(format!(
                "No PodDisruptionBudget matches pods of {owner_kind} '{owner_name}'."
            ));
        }
        if pdb_blocks_disruption && let Some(ref p) = pdb_name {
            warnings.push(format!(
                "PodDisruptionBudget '{p}' currently allows 0 disruptions and will block eviction."
            ));
        }
        if has_required_anti_affinity && !is_daemonset {
            if self.schedulable_nodes > 0
                && replicas.is_some_and(|r| r > 0 && self.schedulable_nodes <= r as usize)
            {
                warnings.push(format!(
                    "Hard podAntiAffinity (requiredDuringSchedulingIgnoredDuringExecution) on {owner_kind} '{owner_name}' leaves no spare schedulable node ({} schedulable node(s) for {} replica(s)); drain or rolling update may stall.",
                    self.schedulable_nodes,
                    replicas.unwrap_or(1)
                ));
            } else {
                warnings.push(format!(
                    "Hard podAntiAffinity (requiredDuringSchedulingIgnoredDuringExecution) on {owner_kind} '{owner_name}' constrains rescheduling during node drain."
                ));
            }
        }

        (
            WorkloadReliabilityGuardrail {
                owner_kind,
                owner_name,
                replicas,
                single_replica_risk,
                pdb_protected,
                pdb_name,
                pdb_blocks_disruption,
                has_pod_anti_affinity,
                warnings,
            },
            has_required_anti_affinity,
        )
    }
}

/// Evaluates PDB protection, single-replica risk, and anti-affinity guardrails for a Pod (`F-14.3`).
#[must_use]
pub fn assess_workload_reliability(
    snapshot: &ClusterSnapshot,
    pod: &ResourceRecord,
) -> WorkloadReliabilityGuardrail {
    let idx = ReliabilityIndex::build(snapshot);
    idx.assess_pod(pod).0
}

/// Computes PDB, single-replica, and hard `podAntiAffinity` drain preview risks for every Pod
/// scheduled on `node_name` (`F-14.3`).
#[must_use]
pub fn assess_drain_pdb_risks(snapshot: &ClusterSnapshot, node_name: &str) -> Vec<DrainPdbRisk> {
    let idx = ReliabilityIndex::build(snapshot);
    let mut risks = Vec::new();
    let total_nodes = idx.total_nodes;
    let remaining_schedulable_nodes = count_schedulable_nodes(snapshot, Some(node_name));

    for pod in resources_of_kind(snapshot, "Pod") {
        if pod.node_name.as_deref() != Some(node_name) {
            continue;
        }
        let ns = pod
            .key
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let (guardrail, has_hard_anti_affinity) = idx.assess_pod(pod);

        // Skip DaemonSet pods (normally ignored by drain)
        if guardrail.owner_kind == "DaemonSet" {
            continue;
        }

        let anti_affinity_blocked = has_hard_anti_affinity
            && (total_nodes == 0
                || guardrail
                    .replicas
                    .is_some_and(|r| r > 0 && remaining_schedulable_nodes < r as usize));

        if guardrail.pdb_blocks_disruption {
            risks.push(DrainPdbRisk {
                pod_name: pod.key.name.clone(),
                namespace: ns.clone(),
                pdb_name: guardrail.pdb_name.clone(),
                is_single_replica: guardrail.single_replica_risk,
                reason: format!(
                    "PDB blocks eviction (disruptionsAllowed == 0) for {}/{}",
                    guardrail.owner_kind, guardrail.owner_name
                ),
            });
        } else if guardrail.single_replica_risk {
            risks.push(DrainPdbRisk {
                pod_name: pod.key.name.clone(),
                namespace: ns.clone(),
                pdb_name: guardrail.pdb_name.clone(),
                is_single_replica: true,
                reason: format!(
                    "Single-replica {} '{}' will experience downtime if evicted",
                    guardrail.owner_kind, guardrail.owner_name
                ),
            });
        } else if anti_affinity_blocked {
            risks.push(DrainPdbRisk {
                pod_name: pod.key.name.clone(),
                namespace: ns.clone(),
                pdb_name: guardrail.pdb_name.clone(),
                is_single_replica: false,
                reason: format!(
                    "Hard podAntiAffinity (requiredDuringSchedulingIgnoredDuringExecution) on {} '{}' cannot reschedule onto {remaining_schedulable_nodes} remaining schedulable node(s)",
                    guardrail.owner_kind, guardrail.owner_name
                ),
            });
        } else if !guardrail.pdb_protected && !is_platform_namespace(&ns) {
            risks.push(DrainPdbRisk {
                pod_name: pod.key.name.clone(),
                namespace: ns.clone(),
                pdb_name: None,
                is_single_replica: false,
                reason: format!(
                    "No PDB protects {} '{}'; concurrent drains may cause availability loss",
                    guardrail.owner_kind, guardrail.owner_name
                ),
            });
        }
    }

    risks.sort_by(|a, b| {
        b.pdb_name
            .is_some()
            .cmp(&a.pdb_name.is_some())
            .then_with(|| b.is_single_replica.cmp(&a.is_single_replica))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.pod_name.cmp(&b.pod_name))
    });
    risks
}

/// Indexes parsed VPAs by `(namespace, target_kind, target_name)` for O(1) lookup during rightsizing.
pub(crate) fn index_vpas(
    snapshot: &ClusterSnapshot,
) -> HashMap<(String, String, String), ParsedVpa> {
    let mut map = HashMap::new();
    for vpa in parse_vpa_recommendations(snapshot) {
        map.insert(
            (
                vpa.namespace.clone(),
                vpa.target_kind.clone(),
                vpa.target_name.clone(),
            ),
            vpa,
        );
    }
    map
}

/// Extracts the primary container name of a Pod (falling back to `"app"`).
pub(crate) fn primary_container_name(pod: &ResourceRecord) -> String {
    pod.summary_json
        .as_ref()
        .and_then(|j| json_at(j, &["spec", "containers"]))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("app")
        .to_owned()
}

/// Summarizes reliability guardrail counts across a cluster snapshot (for dashboards).
#[must_use]
pub fn summarize_reliability_guardrails(
    snapshot: &ClusterSnapshot,
) -> BTreeMap<&'static str, usize> {
    let idx = ReliabilityIndex::build(snapshot);
    let mut single_replica = 0usize;
    let mut missing_pdb = 0usize;
    let mut blocking_pdb = 0usize;

    for pod in resources_of_kind(snapshot, "Pod") {
        let (g, _) = idx.assess_pod(pod);
        if g.single_replica_risk {
            single_replica += 1;
        }
        if !g.pdb_protected && g.owner_kind != "DaemonSet" {
            missing_pdb += 1;
        }
        if g.pdb_blocks_disruption {
            blocking_pdb += 1;
        }
    }

    let mut out = BTreeMap::new();
    out.insert("single_replica_pods", single_replica);
    out.insert("unprotected_by_pdb_pods", missing_pdb);
    out.insert("blocking_pdb_pods", blocking_pdb);
    out
}

fn extract_desired_replicas(rec: &ResourceRecord) -> Option<i64> {
    rec.summary_json
        .as_ref()
        .and_then(|j| json_i64(j, &["spec", "replicas"]))
        .or_else(|| rec.ready_ratio.map(|(_, desired)| i64::from(desired)))
}

fn parse_cpu_at(root: &Value, path: &[&str]) -> Option<u64> {
    json_str(root, path)
        .and_then(|s| CpuMillicores::parse_k8s(s).ok())
        .map(CpuMillicores::as_millicores)
}

fn parse_mem_at(root: &Value, path: &[&str]) -> Option<u64> {
    json_str(root, path)
        .and_then(|s| MemoryBytes::parse_k8s(s).ok())
        .map(MemoryBytes::as_bytes)
}

fn format_k8s_cpu(millicores: u64) -> String {
    if millicores == 0 {
        "10m".to_owned()
    } else if millicores.is_multiple_of(1000) {
        format!("{}", millicores / 1000)
    } else {
        format!("{millicores}m")
    }
}

fn format_k8s_memory(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes == 0 {
        return "32Mi".to_owned();
    }
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        return format!("{}Gi", bytes / GIB);
    }
    let mib = bytes.div_ceil(MIB).max(1);
    format!("{mib}Mi")
}

/// Classifies every container (`initContainers`, `containers`, `ephemeralContainers`) on a Pod
/// JSON object into `(container_name, ContainerRoleKind)`, distinguishing Kubernetes 1.33+ GA
/// native sidecars (`initContainers` with `restartPolicy: "Always"`) (`F-20.5`).
#[must_use]
pub fn classify_pod_containers(pod_json: &Value) -> Vec<(String, ContainerRoleKind)> {
    let mut out = Vec::new();
    let Some(spec) = pod_json.get("spec") else {
        return out;
    };

    if let Some(inits) = spec.get("initContainers").and_then(Value::as_array) {
        for c in inits {
            let name = c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("init")
                .to_owned();
            let restart_policy = c.get("restartPolicy").and_then(Value::as_str);
            out.push((name, classify_container_role(true, restart_policy, false)));
        }
    }
    if let Some(containers) = spec.get("containers").and_then(Value::as_array) {
        for c in containers {
            let name = c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("app")
                .to_owned();
            out.push((name, classify_container_role(false, None, false)));
        }
    }
    if let Some(ephemerals) = spec.get("ephemeralContainers").and_then(Value::as_array) {
        for c in ephemerals {
            let name = c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("debug")
                .to_owned();
            out.push((name, classify_container_role(false, None, true)));
        }
    }

    out
}

/// Extracts Kubernetes 1.33–1.35 in-place Pod vertical resize status (`status.resize`,
/// `allocatedResources`, and `PodResize*` conditions) from a Pod [`ResourceRecord`] (`F-20.5`).
#[must_use]
pub fn extract_pod_resize_status(pod: &ResourceRecord) -> Option<PodResizeStatus> {
    let json = pod.summary_json.as_ref()?;
    let status_resize = json_str(json, &["status", "resize"])
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut conditions = Vec::new();
    if let Some(conds) = json_at(json, &["status", "conditions"]).and_then(Value::as_array) {
        for cond in conds {
            let c_type = cond.get("type").and_then(Value::as_str).unwrap_or("");
            if c_type == "PodResizePending" || c_type == "PodResizeInProgress" {
                let c_status = cond.get("status").and_then(Value::as_str).unwrap_or("");
                let c_reason = cond.get("reason").and_then(Value::as_str).unwrap_or("");
                let c_msg = cond.get("message").and_then(Value::as_str).unwrap_or("");
                let mut entry = format!("{c_type}={c_status}");
                if !c_reason.is_empty() {
                    entry.push_str(&format!(" ({c_reason})"));
                }
                if !c_msg.is_empty() {
                    entry.push_str(&format!(": {c_msg}"));
                }
                conditions.push(entry);
            }
        }
    }

    let mut allocated_resources: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for status_field in ["containerStatuses", "initContainerStatuses"] {
        if let Some(statuses) = json_at(json, &["status", status_field]).and_then(Value::as_array) {
            for cs in statuses {
                let Some(cname) = cs.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(alloc) = cs.get("allocatedResources").and_then(Value::as_object) {
                    let mut res_map = BTreeMap::new();
                    for (k, v) in alloc {
                        if let Some(s) = v.as_str() {
                            res_map.insert(k.clone(), s.to_owned());
                        }
                    }
                    if !res_map.is_empty() {
                        allocated_resources.insert(cname.to_owned(), res_map);
                    }
                }
            }
        }
    }

    if status_resize.is_none() && conditions.is_empty() && allocated_resources.is_empty() {
        return None;
    }

    Some(PodResizeStatus {
        key: pod.key.clone(),
        status_resize,
        allocated_resources,
        conditions,
    })
}

fn count_schedulable_nodes(snapshot: &ClusterSnapshot, exclude_node: Option<&str>) -> usize {
    resources_of_kind(snapshot, "Node")
        .into_iter()
        .filter(|n| {
            if exclude_node.is_some_and(|ex| n.key.name == ex) {
                return false;
            }
            let unschedulable = n
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["spec", "unschedulable"]).and_then(Value::as_bool))
                .unwrap_or(false)
                || n.status_phase.contains("SchedulingDisabled");
            !unschedulable
        })
        .count()
}

/// Returns `true` when proposed requests/limits would downgrade a `Guaranteed` QoS container
/// (where requests must equal non-zero limits for both CPU and memory) to `Burstable`.
#[must_use]
pub const fn would_downgrade_guaranteed_qos(
    cpu_request_m: u64,
    mem_request_bytes: u64,
    cpu_limit_m: Option<u64>,
    mem_limit_bytes: Option<u64>,
) -> bool {
    let cpu_ok = matches!(cpu_limit_m, Some(lim) if lim > 0 && lim == cpu_request_m);
    let mem_ok = matches!(mem_limit_bytes, Some(lim) if lim > 0 && lim == mem_request_bytes);
    !(cpu_ok && mem_ok)
}

/// Detects workloads targeted by BOTH a `VerticalPodAutoscaler` (non-`Off` mode) AND a
/// CPU/memory-based `HorizontalPodAutoscaler` or KEDA `ScaledObject` (classic thrashing conflict).
#[must_use]
pub fn detect_hpa_keda_vpa_conflicts(snapshot: &ClusterSnapshot) -> Vec<String> {
    let vpas = parse_vpa_recommendations(snapshot);
    let mut active_vpa_targets: HashMap<(String, String, String), String> = HashMap::new();
    for vpa in vpas {
        if vpa.update_mode.eq_ignore_ascii_case("Off") {
            continue;
        }
        active_vpa_targets.insert(
            (
                vpa.namespace,
                vpa.target_kind.to_ascii_lowercase(),
                vpa.target_name,
            ),
            vpa.name,
        );
    }
    if active_vpa_targets.is_empty() {
        return Vec::new();
    }

    let mut warnings = Vec::new();
    for hpa in resources_of_kind(snapshot, "HorizontalPodAutoscaler") {
        let Some(j) = hpa.summary_json.as_deref() else {
            continue;
        };
        let ns = hpa.key.namespace.as_deref().unwrap_or("default");
        let Some(tk) = json_str(j, &["spec", "scaleTargetRef", "kind"]) else {
            continue;
        };
        let Some(tn) = json_str(j, &["spec", "scaleTargetRef", "name"]) else {
            continue;
        };
        let uses_cpu_mem = json_at(j, &["spec", "metrics"])
            .and_then(Value::as_array)
            .is_some_and(|metrics| {
                metrics
                    .iter()
                    .any(|m| matches!(json_str(m, &["resource", "name"]), Some("cpu" | "memory")))
            })
            || json_i64(j, &["spec", "targetCPUUtilizationPercentage"]).is_some();

        if uses_cpu_mem
            && let Some(vpa_name) =
                active_vpa_targets.get(&(ns.to_owned(), tk.to_ascii_lowercase(), tn.to_owned()))
        {
            warnings.push(format!(
                "VPA '{vpa_name}' conflicts with CPU/memory HPA '{}' on {ns}/{tk}/{tn} (disable VPA Auto/Recreate or switch to Off)",
                hpa.key.name
            ));
        }
    }

    for so in resources_of_kind(snapshot, "ScaledObject") {
        let Some(j) = so.summary_json.as_deref() else {
            continue;
        };
        let ns = so.key.namespace.as_deref().unwrap_or("default");
        let tk = json_str(j, &["spec", "scaleTargetRef", "kind"]).unwrap_or("Deployment");
        let Some(tn) = json_str(j, &["spec", "scaleTargetRef", "name"]) else {
            continue;
        };
        let uses_cpu_mem = json_at(j, &["spec", "triggers"])
            .and_then(Value::as_array)
            .is_some_and(|triggers| {
                triggers.iter().any(|t| {
                    matches!(
                        t.get("type")
                            .and_then(Value::as_str)
                            .map(|s| s.to_ascii_lowercase())
                            .as_deref(),
                        Some("cpu" | "memory")
                    )
                })
            });
        if uses_cpu_mem
            && let Some(vpa_name) =
                active_vpa_targets.get(&(ns.to_owned(), tk.to_ascii_lowercase(), tn.to_owned()))
        {
            warnings.push(format!(
                "VPA '{vpa_name}' conflicts with CPU/memory KEDA ScaledObject '{}' on {ns}/{tk}/{tn}",
                so.key.name
            ));
        }
    }
    warnings.sort();
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::{ClusterId, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid};
    use serde_json::json;
    use std::sync::Arc;

    fn mk(group: &str, kind: &str, name: &str, summary: Value) -> ResourceRecord {
        ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: group.to_owned(),
                    version: "v1".to_owned(),
                    kind: kind.to_owned(),
                    plural: format!("{}s", kind.to_ascii_lowercase()),
                    namespaced: true,
                    category: ResourceCategory::Custom,
                    short_names: Vec::new(),
                },
                namespace: Some("app".to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("{kind}-{name}")),
            },
            summary_json: Some(Arc::new(summary)),
            ..ResourceRecord::default()
        }
    }

    #[test]
    fn rightsizing_detects_hpa_vpa_conflict_and_qos_downgrade() {
        assert!(!would_downgrade_guaranteed_qos(
            500,
            1024,
            Some(500),
            Some(1024)
        ));
        assert!(would_downgrade_guaranteed_qos(
            500,
            1024,
            Some(1000),
            Some(1024)
        ));
        assert!(would_downgrade_guaranteed_qos(500, 1024, None, Some(1024)));

        let mut snap = ClusterSnapshot {
            cluster_id: ClusterId::new("c1"),
            ..ClusterSnapshot::default()
        };
        let vpa = mk(
            "autoscaling.k8s.io",
            "VerticalPodAutoscaler",
            "api-vpa",
            json!({
                "spec": {
                    "targetRef": { "kind": "Deployment", "name": "api" },
                    "updatePolicy": { "updateMode": "Auto" }
                }
            }),
        );
        let hpa = mk(
            "autoscaling",
            "HorizontalPodAutoscaler",
            "api-hpa",
            json!({
                "spec": {
                    "scaleTargetRef": { "kind": "Deployment", "name": "api" },
                    "metrics": [{ "type": "Resource", "resource": { "name": "cpu" } }]
                }
            }),
        );
        for rec in [vpa, hpa] {
            let k = rec.key.kind.canonical_key();
            snap.kind_records_mut(k).push(rec);
        }
        let conflicts = detect_hpa_keda_vpa_conflicts(&snap);
        assert_eq!(conflicts.len(), 1);
        assert!(conflicts[0].contains("api-vpa") && conflicts[0].contains("api-hpa"));
    }
}

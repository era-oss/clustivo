//! Deterministic multi-cluster mock seed dataset powering [`crate::mock::MockCoreBackend`],
//! headless GUI layout audits, and demo/preview mode.

use std::collections::BTreeMap;

use clustivo_types::{
    AppConfig, CapacityRow, CapacityRowLevel, CapiClusterSummary, CapiInventoryReport,
    CapiMachineRow, ClusterCatalogEntry, ClusterConnectionState, ClusterEnvironment, ClusterId,
    ClusterUserSettings, ControlPlaneComponent, ControlPlaneComponentStatus, ControlPlaneHealth,
    DerivedPodHealth, FederatedMemberCluster, FederationBindingRow, FederationControllerKind,
    FederationReport, HealthLevel, HelmHookSummary, HelmReleaseDetail, HelmReleaseSummary,
    HelmStorageDriver, HubbleFlowRecord, HubbleL7Protocol, HubbleVerdict, IdpDeepLinkCard,
    MetricPoint, MetricUnit, MetricsSeries, MetricsSourceKind, ObjectKey, OptimizationCategory,
    OptimizationProposal, PipelineEngineKind, PipelineHubReport, PipelineRunSummary,
    PipelineStepSpan, PodStateBreakdown, PodTriageCard, PodTriageCause, PolicyReportFinding,
    PolicyReportResult, PolicyReportSummary, RbacBindingEntry, RbacEffectiveSummary, RbacRuleEntry,
    RbacSubjectKind, RbacSubjectNode, RbacSubjectTree, ReachabilityCell, ReachabilityMatrix,
    ReachabilityVerdict, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    RuntimeAlertCategory, RuntimeSecurityAlert, RuntimeSecuritySource, SanitizerFinding,
    SanitizerReport, SanitizerSeverity, SecuritySeverity, TeamSyncSpaceSummary,
    TetragonPolicySummary, WasmExtensionSummary,
};
use serde_json::json;

use crate::wasm_abi::CLUSTIVO_WASM_ABI_VERSION;

pub const PROD_CLUSTER_ID: &str = "prod-us-east-eks";
pub const STAGING_CLUSTER_ID: &str = "staging-eu-west-gke";
pub const DEV_CLUSTER_ID: &str = "local-k3d-dev";

/// Seeded in-memory representation of a single mock Kubernetes cluster.
#[derive(Clone, Debug)]
pub struct MockClusterState {
    pub catalog: ClusterCatalogEntry,
    pub namespaces: Vec<String>,
    pub discovered_kinds: Vec<ResourceKindRef>,
    /// Keyed by canonical `group/version/kind`.
    pub resources: BTreeMap<String, Vec<ResourceRecord>>,
    /// Decoded full-object Secret payloads keyed by `ResourceUid`.
    pub secret_raw_data: BTreeMap<ResourceUid, BTreeMap<String, String>>,
    /// Per-object `managedFields` JSON stub included when `strip_managed_fields == false`.
    pub control_plane: ControlPlaneHealth,
    pub rbac_summary: RbacEffectiveSummary,
    pub rbac_tree: RbacSubjectTree,
    /// Helm release revisions keyed by `(namespace, name, revision)`.
    pub helm_revisions: BTreeMap<(String, String, u32), HelmReleaseDetail>,
    pub metrics: Vec<MetricsSeries>,
    pub sanitizer: SanitizerReport,
    pub reachability: BTreeMap<String, ReachabilityMatrix>,
    pub capacity: Vec<CapacityRow>,
}

/// Complete seeded state owned by [`crate::mock::MockCoreBackend`].
#[derive(Clone, Debug)]
pub struct MockWorld {
    pub clusters: BTreeMap<ClusterId, MockClusterState>,
    pub now_epoch_ms: i64,
    pub next_resource_version: u64,
}

/// Standard Base64 encoder (RFC 4648) used for seeded Secret fixtures.
#[must_use]
pub fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Standard Base64 decoder (RFC 4648) used by `RevealSecret`.
pub fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let decode_val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 byte: {}", b as char)),
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let a = decode_val(chunk[0])?;
        let b = decode_val(chunk[1])?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        let c = if pad_c { 0 } else { decode_val(chunk[2])? };
        let d = if pad_d { 0 } else { decode_val(chunk[3])? };
        let n = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((n >> 16) & 0xff) as u8);
        if !pad_c {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad_d {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Default mock [`AppConfig`] matching the 3 seeded clusters (`prod-us-east-eks` is Prod + RO).
#[must_use]
pub fn default_mock_config() -> AppConfig {
    let mut cfg = AppConfig {
        hotbar_cluster_ids: vec![
            ClusterId::from(PROD_CLUSTER_ID),
            ClusterId::from(STAGING_CLUSTER_ID),
            ClusterId::from(DEV_CLUSTER_ID),
        ],
        ..AppConfig::default()
    };
    cfg.cluster_overrides.insert(
        ClusterId::from(PROD_CLUSTER_ID),
        ClusterUserSettings {
            display_name: Some("Prod US-East (EKS)".to_owned()),
            folder: Some("Production".to_owned()),
            environment: ClusterEnvironment::Production,
            accent_hex: Some("#e5484d".to_owned()),
            read_only: true,
            network_profile_id: None,
            prometheus: None,
            ca_bundle_path: None,
            ..ClusterUserSettings::default()
        },
    );
    cfg.cluster_overrides.insert(
        ClusterId::from(STAGING_CLUSTER_ID),
        ClusterUserSettings {
            display_name: Some("Staging EU-West (GKE)".to_owned()),
            folder: Some("Staging".to_owned()),
            environment: ClusterEnvironment::Staging,
            accent_hex: Some("#f5a524".to_owned()),
            read_only: false,
            network_profile_id: None,
            prometheus: None,
            ca_bundle_path: None,
            ..ClusterUserSettings::default()
        },
    );
    cfg.cluster_overrides.insert(
        ClusterId::from(DEV_CLUSTER_ID),
        ClusterUserSettings {
            display_name: Some("Local k3d Dev".to_owned()),
            folder: Some("Local".to_owned()),
            environment: ClusterEnvironment::Development,
            accent_hex: Some("#30a46c".to_owned()),
            read_only: false,
            network_profile_id: None,
            prometheus: None,
            ca_bundle_path: None,
            ..ClusterUserSettings::default()
        },
    );
    cfg
}

/// Builds the full deterministic 3-cluster [`MockWorld`] anchored around `now_epoch_ms`.
#[must_use]
pub fn build_mock_world(now_epoch_ms: i64) -> MockWorld {
    let mut clusters = BTreeMap::new();
    let prod = build_prod_cluster(now_epoch_ms);
    let staging = build_staging_cluster(now_epoch_ms);
    let dev = build_dev_cluster(now_epoch_ms);
    clusters.insert(ClusterId::from(PROD_CLUSTER_ID), prod);
    clusters.insert(ClusterId::from(STAGING_CLUSTER_ID), staging);
    clusters.insert(ClusterId::from(DEV_CLUSTER_ID), dev);
    MockWorld {
        clusters,
        now_epoch_ms,
        next_resource_version: 50_000,
    }
}

/// Derives a deterministic zero-LLM [`PodTriageCard`] for a mock Pod record.
#[must_use]
pub fn mock_triage_for_pod(record: &ResourceRecord) -> Option<PodTriageCard> {
    if record.key.kind.kind != "Pod" {
        return None;
    }
    let container = record
        .summary_json
        .as_ref()
        .and_then(|j| j.pointer("/spec/containers/0/name"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    match record.status_phase.as_str() {
        "CrashLoopBackOff" => Some(PodTriageCard {
            cause: PodTriageCause::CrashLoopBackOff,
            headline: "Container repeatedly crashing after startup".to_owned(),
            explanation: format!(
                "Pod `{}` restarted {} times. Last termination exited with code 1 (stripe webhook signing key mismatch).",
                record.key.display_qualified(),
                record.restarts.unwrap_or(0)
            ),
            exit_code: Some(1),
            container_name: container,
            suggested_actions: vec![
                "Inspect previous container logs (`p`) for startup panic or missing env vars.".to_owned(),
                "Verify referenced Secret `stripe-credentials` matches the active environment.".to_owned(),
                "Trigger a Rollout Restart after updating configuration.".to_owned(),
            ],
        }),
        "OOMKilled" => Some(PodTriageCard {
            cause: PodTriageCause::OomKilled,
            headline: "Container terminated by kernel OOM killer (exit 137)".to_owned(),
            explanation: format!(
                "Pod `{}` hit its memory limit and was killed with SIGKILL (exit code 137).",
                record.key.display_qualified()
            ),
            exit_code: Some(137),
            container_name: container,
            suggested_actions: vec![
                "Raise container memory limits or optimize batch size.".to_owned(),
                "Compare usage vs. limit in the Capacity Matrix (`:cap`).".to_owned(),
            ],
        }),
        "ImagePullBackOff" => Some(PodTriageCard {
            cause: PodTriageCause::ImagePullBackOff,
            headline: "Failed to pull container image from registry".to_owned(),
            explanation: "Registry returned manifest unknown for tag `v4.19.0-hotfix`.".to_owned(),
            exit_code: None,
            container_name: container,
            suggested_actions: vec![
                "Confirm the image tag exists and imagePullSecrets are valid.".to_owned(),
                "Check Events tab for exact registry error message.".to_owned(),
            ],
        }),
        "Pending" => Some(PodTriageCard {
            cause: PodTriageCause::Unschedulable,
            headline: "Pod cannot be scheduled onto any node".to_owned(),
            explanation: "Insufficient `nvidia.com/gpu` capacity or unbound PersistentVolumeClaim `ml-cache-pending`.".to_owned(),
            exit_code: None,
            container_name: container,
            suggested_actions: vec![
                "Inspect PVC binding status in Storage > PersistentVolumeClaims.".to_owned(),
                "Review node allocatable resources and taints.".to_owned(),
            ],
        }),
        _ => Some(PodTriageCard {
            cause: PodTriageCause::Healthy,
            headline: "Pod is healthy and passing probes".to_owned(),
            explanation: "All containers are ready with normal resource utilization.".to_owned(),
            exit_code: None,
            container_name: container,
            suggested_actions: Vec::new(),
        }),
    }
}

/// Computes canonical [`ResourceKindRef`] list served by mock clusters.
#[must_use]
pub fn standard_kinds() -> Vec<ResourceKindRef> {
    vec![
        ResourceKindRef::node(),
        kind(
            "",
            "v1",
            "Namespace",
            "namespaces",
            false,
            &["ns"],
            ResourceCategory::Cluster,
        ),
        ResourceKindRef::pod(),
        ResourceKindRef::deployment(),
        kind(
            "apps",
            "v1",
            "StatefulSet",
            "statefulsets",
            true,
            &["sts"],
            ResourceCategory::Workloads,
        ),
        kind(
            "apps",
            "v1",
            "DaemonSet",
            "daemonsets",
            true,
            &["ds"],
            ResourceCategory::Workloads,
        ),
        kind(
            "apps",
            "v1",
            "ReplicaSet",
            "replicasets",
            true,
            &["rs"],
            ResourceCategory::Workloads,
        ),
        kind(
            "batch",
            "v1",
            "Job",
            "jobs",
            true,
            &[],
            ResourceCategory::Workloads,
        ),
        kind(
            "batch",
            "v1",
            "CronJob",
            "cronjobs",
            true,
            &["cj"],
            ResourceCategory::Workloads,
        ),
        kind(
            "autoscaling",
            "v2",
            "HorizontalPodAutoscaler",
            "horizontalpodautoscalers",
            true,
            &["hpa"],
            ResourceCategory::Workloads,
        ),
        kind(
            "policy",
            "v1",
            "PodDisruptionBudget",
            "poddisruptionbudgets",
            true,
            &["pdb"],
            ResourceCategory::Workloads,
        ),
        ResourceKindRef::service(),
        kind(
            "networking.k8s.io",
            "v1",
            "Ingress",
            "ingresses",
            true,
            &["ing"],
            ResourceCategory::Networking,
        ),
        kind(
            "networking.k8s.io",
            "v1",
            "NetworkPolicy",
            "networkpolicies",
            true,
            &["netpol"],
            ResourceCategory::Networking,
        ),
        kind(
            "gateway.networking.k8s.io",
            "v1",
            "GatewayClass",
            "gatewayclasses",
            false,
            &["gc"],
            ResourceCategory::Networking,
        ),
        kind(
            "gateway.networking.k8s.io",
            "v1",
            "Gateway",
            "gateways",
            true,
            &["gtw"],
            ResourceCategory::Networking,
        ),
        kind(
            "gateway.networking.k8s.io",
            "v1",
            "HTTPRoute",
            "httproutes",
            true,
            &[],
            ResourceCategory::Networking,
        ),
        kind(
            "",
            "v1",
            "ConfigMap",
            "configmaps",
            true,
            &["cm"],
            ResourceCategory::Config,
        ),
        kind(
            "",
            "v1",
            "Secret",
            "secrets",
            true,
            &["sec"],
            ResourceCategory::Config,
        ),
        kind(
            "",
            "v1",
            "PersistentVolumeClaim",
            "persistentvolumeclaims",
            true,
            &["pvc"],
            ResourceCategory::Storage,
        ),
        kind(
            "storage.k8s.io",
            "v1",
            "StorageClass",
            "storageclasses",
            false,
            &["sc"],
            ResourceCategory::Storage,
        ),
        kind(
            "",
            "v1",
            "ServiceAccount",
            "serviceaccounts",
            true,
            &["sa"],
            ResourceCategory::Rbac,
        ),
        kind(
            "rbac.authorization.k8s.io",
            "v1",
            "Role",
            "roles",
            true,
            &[],
            ResourceCategory::Rbac,
        ),
        kind(
            "rbac.authorization.k8s.io",
            "v1",
            "ClusterRole",
            "clusterroles",
            false,
            &[],
            ResourceCategory::Rbac,
        ),
        kind(
            "rbac.authorization.k8s.io",
            "v1",
            "RoleBinding",
            "rolebindings",
            true,
            &[],
            ResourceCategory::Rbac,
        ),
        kind(
            "rbac.authorization.k8s.io",
            "v1",
            "ClusterRoleBinding",
            "clusterrolebindings",
            false,
            &[],
            ResourceCategory::Rbac,
        ),
        kind(
            "events.k8s.io",
            "v1",
            "Event",
            "events",
            true,
            &["ev"],
            ResourceCategory::Cluster,
        ),
        kind(
            "apiextensions.k8s.io",
            "v1",
            "CustomResourceDefinition",
            "customresourcedefinitions",
            false,
            &["crd"],
            ResourceCategory::Custom,
        ),
        kind(
            "argoproj.io",
            "v1alpha1",
            "Application",
            "applications",
            true,
            &["app"],
            ResourceCategory::Custom,
        ),
    ]
}

fn kind(
    group: &str,
    version: &str,
    k: &str,
    plural: &str,
    namespaced: bool,
    short_names: &[&str],
    category: ResourceCategory,
) -> ResourceKindRef {
    ResourceKindRef {
        group: group.to_owned(),
        version: version.to_owned(),
        kind: k.to_owned(),
        plural: plural.to_owned(),
        namespaced,
        short_names: short_names.iter().map(|s| (*s).to_owned()).collect(),
        category,
    }
}

fn push_rec(map: &mut BTreeMap<String, Vec<ResourceRecord>>, rec: ResourceRecord) {
    let key = rec.key.kind.canonical_key();
    map.entry(key).or_default().push(rec);
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn extra(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    labels(pairs)
}

fn key_for(
    cid: &ClusterId,
    k: ResourceKindRef,
    ns: Option<&str>,
    name: &str,
    uid: &str,
) -> ObjectKey {
    ObjectKey {
        cluster_id: cid.clone(),
        kind: k,
        namespace: ns.map(str::to_owned),
        name: name.to_owned(),
        uid: ResourceUid::from(uid),
    }
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;
const DAY: i64 = 24 * HOUR;

#[allow(clippy::too_many_arguments)]
fn make_node(
    cid: &ClusterId,
    name: &str,
    uid: &str,
    zone: &str,
    pool: &str,
    instance: &str,
    status: &str,
    health: HealthLevel,
    cpu_use: u64,
    cpu_alloc: u64,
    mem_use: u64,
    mem_alloc: u64,
    gpu: u32,
    created: i64,
) -> ResourceRecord {
    let mut node_labels = labels(&[
        ("kubernetes.io/os", "linux"),
        ("kubernetes.io/arch", "amd64"),
        ("topology.kubernetes.io/zone", zone),
        ("eks.amazonaws.com/nodegroup", pool),
        ("node.kubernetes.io/instance-type", instance),
    ]);
    if gpu > 0 {
        node_labels.insert("nvidia.com/gpu.present".to_owned(), "true".to_owned());
    }
    let mut extras = extra(&[
        ("ZONE", zone),
        ("POOL", pool),
        ("INSTANCE", instance),
        ("ROLES", "worker"),
    ]);
    if gpu > 0 {
        extras.insert("GPU".to_owned(), format!("nvidia.com/gpu: {gpu}"));
    }
    let disk_cap_gib: u64 = if cpu_alloc >= 16_000 || gpu > 0 {
        200
    } else if mem_alloc <= 8 * GIB {
        80
    } else {
        100
    };
    let disk_alloc_gib = (disk_cap_gib * 92) / 100;
    let pod_cap: u32 = if cpu_alloc >= 16_000 {
        58
    } else if gpu > 0 {
        24
    } else {
        29
    };
    ResourceRecord {
        key: key_for(cid, ResourceKindRef::node(), None, name, uid),
        resource_version: "1001".to_owned(),
        created_at_epoch_ms: created,
        labels: node_labels,
        annotations: BTreeMap::new(),
        owner_uids: Vec::new(),
        status_phase: status.to_owned(),
        health,
        derived_pod_health: None,
        restarts: None,
        node_name: Some(name.to_owned()),
        pod_ip: None,
        ready_ratio: Some((1, 1)),
        cpu_usage_m: Some(cpu_use),
        cpu_request_m: Some(cpu_alloc / 2),
        cpu_limit_m: Some(cpu_alloc),
        mem_usage_bytes: Some(mem_use),
        mem_request_bytes: Some(mem_alloc / 2),
        mem_limit_bytes: Some(mem_alloc),
        extra_columns: extras,
        summary_json: Some(std::sync::Arc::new(json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": name, "uid": uid },
            "status": {
                "nodeInfo": {
                    "kubeletVersion": "v1.31.6-eks",
                    "osImage": "Bottlerocket OS 1.32.0",
                    "containerRuntimeVersion": "containerd://1.7.25",
                    "kernelVersion": "6.1.119-129.201.amzn2023.x86_64"
                },
                "capacity": {
                    "cpu": format!("{cpu_alloc}m"),
                    "memory": format!("{}Mi", mem_alloc / MIB),
                    "ephemeral-storage": format!("{disk_cap_gib}Gi"),
                    "pods": pod_cap.to_string(),
                    "nvidia.com/gpu": gpu.to_string()
                },
                "allocatable": {
                    "cpu": format!("{cpu_alloc}m"),
                    "memory": format!("{}Mi", mem_alloc / MIB),
                    "ephemeral-storage": format!("{disk_alloc_gib}Gi"),
                    "pods": pod_cap.to_string(),
                    "nvidia.com/gpu": gpu.to_string()
                }
            }
        }))),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_pod(
    cid: &ClusterId,
    ns: &str,
    name: &str,
    uid: &str,
    owner_uid: Option<&str>,
    app: &str,
    node: &str,
    ip: &str,
    phase: &str,
    health: HealthLevel,
    ready: (u32, u32),
    restarts: u32,
    cpu_use: u64,
    cpu_req: u64,
    cpu_lim: u64,
    mem_use: u64,
    mem_req: u64,
    mem_lim: u64,
    created: i64,
    refs: &[(&str, &str)], // (kind, name) for ConfigMap/Secret/PVC "used_by"
) -> ResourceRecord {
    let mut volumes = Vec::new();
    for (ref_kind, ref_name) in refs {
        match *ref_kind {
            "ConfigMap" => volumes.push(json!({"name": ref_name, "configMap": {"name": ref_name}})),
            "Secret" => volumes.push(json!({"name": ref_name, "secret": {"secretName": ref_name}})),
            "PVC" => volumes
                .push(json!({"name": ref_name, "persistentVolumeClaim": {"claimName": ref_name}})),
            _ => {}
        }
    }
    ResourceRecord {
        key: key_for(cid, ResourceKindRef::pod(), Some(ns), name, uid),
        resource_version: "2040".to_owned(),
        created_at_epoch_ms: created,
        labels: labels(&[("app", app), ("app.kubernetes.io/name", app)]),
        annotations: BTreeMap::new(),
        owner_uids: owner_uid.into_iter().map(ResourceUid::from).collect(),
        status_phase: phase.to_owned(),
        health,
        derived_pod_health: None,
        restarts: Some(restarts),
        node_name: Some(node.to_owned()),
        pod_ip: Some(ip.to_owned()),
        ready_ratio: Some(ready),
        cpu_usage_m: Some(cpu_use),
        cpu_request_m: Some(cpu_req),
        cpu_limit_m: Some(cpu_lim),
        mem_usage_bytes: Some(mem_use),
        mem_request_bytes: Some(mem_req),
        mem_limit_bytes: Some(mem_lim),
        extra_columns: extra(&[("APP", app), ("CONTAINER", app)]),
        summary_json: Some(std::sync::Arc::new(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": ns,
                "uid": uid,
                "labels": { "app": app }
            },
            "spec": {
                "nodeName": node,
                "serviceAccountName": format!("{app}-sa"),
                "containers": [{
                    "name": app,
                    "image": format!("ghcr.io/clustivo/{app}:v4.19.0"),
                    "resources": {
                        "requests": {
                            "cpu": format!("{cpu_req}m"),
                            "memory": format!("{}Mi", (mem_req / MIB).max(16))
                        },
                        "limits": {
                            "cpu": format!("{cpu_lim}m"),
                            "memory": format!("{}Mi", (mem_lim / MIB).max(32))
                        }
                    },
                    "resizePolicy": [
                        { "resourceName": "cpu", "restartPolicy": "NotRequired" },
                        { "resourceName": "memory", "restartPolicy": "RestartContainer" }
                    ]
                }],
                "volumes": volumes
            },
            "status": {
                "phase": if matches!(phase, "CrashLoopBackOff" | "OOMKilled" | "ImagePullBackOff") { "Running" } else { phase },
                "podIP": ip
            }
        }))),
    }
}

fn build_prod_cluster(now: i64) -> MockClusterState {
    let cid = ClusterId::from(PROD_CLUSTER_ID);
    let mut namespaces = vec![
        "default".to_owned(),
        "payments".to_owned(),
        "kube-system".to_owned(),
        "argocd".to_owned(),
        "monitoring".to_owned(),
        "ingress-nginx".to_owned(),
    ];
    let mut r: BTreeMap<String, Vec<ResourceRecord>> = BTreeMap::new();
    let mut secret_raw_data: BTreeMap<ResourceUid, BTreeMap<String, String>> = BTreeMap::new();

    // Namespaces
    for (i, ns) in namespaces.iter().enumerate() {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "Namespace",
                        "namespaces",
                        false,
                        &["ns"],
                        ResourceCategory::Cluster,
                    ),
                    None,
                    ns,
                    &format!("prod-ns-{i}"),
                ),
                resource_version: "500".to_owned(),
                created_at_epoch_ms: now - 90 * DAY,
                labels: labels(&[("kubernetes.io/metadata.name", ns)]),
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                ..ResourceRecord::default()
            },
        );
    }

    // 4 Nodes across us-east-1a / us-east-1b incl. 1 GPU node
    let n1 = "ip-10-0-12-41.ec2.internal";
    let n2 = "ip-10-0-18-92.ec2.internal";
    let n3 = "ip-10-0-25-17.ec2.internal";
    let n4 = "ip-10-0-44-88.ec2.internal";
    push_rec(
        &mut r,
        make_node(
            &cid,
            n1,
            "prod-node-1",
            "us-east-1a",
            "pool-general",
            "m6i.2xlarge",
            "Ready",
            HealthLevel::Healthy,
            3800,
            8000,
            18 * GIB,
            32 * GIB,
            0,
            now - 64 * DAY,
        ),
    );
    push_rec(
        &mut r,
        make_node(
            &cid,
            n2,
            "prod-node-2",
            "us-east-1b",
            "pool-general",
            "m6i.2xlarge",
            "Ready",
            HealthLevel::Healthy,
            4200,
            8000,
            20 * GIB,
            32 * GIB,
            0,
            now - 64 * DAY,
        ),
    );
    push_rec(
        &mut r,
        make_node(
            &cid,
            n3,
            "prod-node-3",
            "us-east-1a",
            "pool-compute",
            "c6i.4xlarge",
            "Ready (MemoryPressure)",
            HealthLevel::Warning,
            11800,
            16000,
            28 * GIB,
            32 * GIB,
            0,
            now - 21 * DAY,
        ),
    );
    push_rec(
        &mut r,
        make_node(
            &cid,
            n4,
            "prod-node-4",
            "us-east-1b",
            "pool-gpu",
            "g5.2xlarge",
            "Ready",
            HealthLevel::Healthy,
            2600,
            8000,
            14 * GIB,
            32 * GIB,
            1,
            now - 10 * DAY,
        ),
    );

    // Deployments (with DerivedPodHealth)
    type DepSpec<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        HealthLevel,
        (u32, u32),
        Option<DerivedPodHealth>,
    );
    let dep_specs: Vec<DepSpec<'_>> = vec![
        (
            "payments",
            "checkout-api",
            "prod-dep-checkout",
            "CrashLoopBackOff",
            HealthLevel::Error,
            (2, 5),
            Some(DerivedPodHealth {
                worst_state: "CrashLoopBackOff".to_owned(),
                worst_count: 2,
                other_problem_count: 1,
                ready_pods: 2,
                total_pods: 5,
                total_restarts: 34,
                breakdown: vec![
                    PodStateBreakdown {
                        state: "CrashLoopBackOff".to_owned(),
                        count: 2,
                        health: HealthLevel::Error,
                    },
                    PodStateBreakdown {
                        state: "OOMKilled".to_owned(),
                        count: 1,
                        health: HealthLevel::Error,
                    },
                    PodStateBreakdown {
                        state: "Running".to_owned(),
                        count: 2,
                        health: HealthLevel::Healthy,
                    },
                ],
            }),
        ),
        (
            "payments",
            "billing-worker",
            "prod-dep-billing",
            "OOMKilled",
            HealthLevel::Error,
            (2, 3),
            Some(DerivedPodHealth {
                worst_state: "OOMKilled".to_owned(),
                worst_count: 1,
                other_problem_count: 0,
                ready_pods: 2,
                total_pods: 3,
                total_restarts: 9,
                breakdown: vec![
                    PodStateBreakdown {
                        state: "OOMKilled".to_owned(),
                        count: 1,
                        health: HealthLevel::Error,
                    },
                    PodStateBreakdown {
                        state: "Running".to_owned(),
                        count: 2,
                        health: HealthLevel::Healthy,
                    },
                ],
            }),
        ),
        (
            "default",
            "web-frontend",
            "prod-dep-web",
            "Running",
            HealthLevel::Healthy,
            (3, 3),
            Some(DerivedPodHealth {
                worst_state: "Running".to_owned(),
                worst_count: 3,
                other_problem_count: 0,
                ready_pods: 3,
                total_pods: 3,
                total_restarts: 0,
                breakdown: vec![PodStateBreakdown {
                    state: "Running".to_owned(),
                    count: 3,
                    health: HealthLevel::Healthy,
                }],
            }),
        ),
        (
            "default",
            "search-indexer",
            "prod-dep-search",
            "ImagePullBackOff",
            HealthLevel::Warning,
            (0, 2),
            Some(DerivedPodHealth {
                worst_state: "ImagePullBackOff".to_owned(),
                worst_count: 2,
                other_problem_count: 0,
                ready_pods: 0,
                total_pods: 2,
                total_restarts: 0,
                breakdown: vec![PodStateBreakdown {
                    state: "ImagePullBackOff".to_owned(),
                    count: 2,
                    health: HealthLevel::Warning,
                }],
            }),
        ),
        (
            "argocd",
            "argocd-server",
            "prod-dep-argocd",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            None,
        ),
        (
            "ingress-nginx",
            "ingress-nginx-controller",
            "prod-dep-ing",
            "Running",
            HealthLevel::Healthy,
            (2, 2),
            None,
        ),
    ];

    for (ns, name, uid, phase, health, ratio, derived) in dep_specs {
        let mut dep_labels = labels(&[("app", name)]);
        if name == "billing-worker" {
            dep_labels.insert(
                "kustomize.toolkit.fluxcd.io/name".to_owned(),
                "apps".to_owned(),
            );
            dep_labels.insert(
                "kustomize.toolkit.fluxcd.io/namespace".to_owned(),
                "payments".to_owned(),
            );
        } else if name == "checkout-api" {
            dep_labels.insert(
                "argocd.argoproj.io/instance".to_owned(),
                "checkout".to_owned(),
            );
        }
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(&cid, ResourceKindRef::deployment(), Some(ns), name, uid),
                resource_version: "1800".to_owned(),
                created_at_epoch_ms: now - 30 * DAY,
                labels: dep_labels,
                annotations: labels(&[("deployment.kubernetes.io/revision", "12")]),
                status_phase: phase.to_owned(),
                health,
                derived_pod_health: derived,
                ready_ratio: Some(ratio),
                extra_columns: extra(&[
                    ("REPLICAS", &format!("{}/{}", ratio.0, ratio.1)),
                    ("STRATEGY", "RollingUpdate"),
                ]),
                summary_json: Some(std::sync::Arc::new(json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": { "name": name, "namespace": ns, "uid": uid },
                    "spec": {
                        "replicas": ratio.1,
                        "selector": { "matchLabels": { "app": name } },
                        "template": {
                            "metadata": { "labels": { "app": name } },
                            "spec": {
                                "serviceAccountName": format!("{name}-sa"),
                                "containers": [{
                                    "name": name,
                                    "image": format!("ghcr.io/clustivo/{name}:v4.19.0")
                                }]
                            }
                        }
                    },
                    "status": { "readyReplicas": ratio.0, "replicas": ratio.1 }
                }))),
                ..ResourceRecord::default()
            },
        );
    }

    // ReplicaSets
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "apps",
                    "v1",
                    "ReplicaSet",
                    "replicasets",
                    true,
                    &["rs"],
                    ResourceCategory::Workloads,
                ),
                Some("payments"),
                "checkout-api-7f9b8c",
                "prod-rs-checkout-cur",
            ),
            resource_version: "1810".to_owned(),
            created_at_epoch_ms: now - 2 * HOUR,
            labels: labels(&[("app", "checkout-api"), ("pod-template-hash", "7f9b8c")]),
            owner_uids: vec![ResourceUid::from("prod-dep-checkout")],
            status_phase: "Progressing".to_owned(),
            health: HealthLevel::Error,
            ready_ratio: Some((2, 5)),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "apps",
                    "v1",
                    "ReplicaSet",
                    "replicasets",
                    true,
                    &["rs"],
                    ResourceCategory::Workloads,
                ),
                Some("payments"),
                "checkout-api-5d1a2e",
                "prod-rs-checkout-prev",
            ),
            resource_version: "1790".to_owned(),
            created_at_epoch_ms: now - 5 * DAY,
            labels: labels(&[("app", "checkout-api"), ("pod-template-hash", "5d1a2e")]),
            owner_uids: vec![ResourceUid::from("prod-dep-checkout")],
            status_phase: "ScaledDown".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((0, 0)),
            ..ResourceRecord::default()
        },
    );

    // StatefulSets
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "apps",
                    "v1",
                    "StatefulSet",
                    "statefulsets",
                    true,
                    &["sts"],
                    ResourceCategory::Workloads,
                ),
                Some("payments"),
                "postgres-primary",
                "prod-sts-pg",
            ),
            resource_version: "1900".to_owned(),
            created_at_epoch_ms: now - 60 * DAY,
            labels: labels(&[("app", "postgres-primary")]),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((3, 3)),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "apps",
                    "v1",
                    "StatefulSet",
                    "statefulsets",
                    true,
                    &["sts"],
                    ResourceCategory::Workloads,
                ),
                Some("monitoring"),
                "prometheus-stack",
                "prod-sts-prom",
            ),
            resource_version: "1901".to_owned(),
            created_at_epoch_ms: now - 45 * DAY,
            labels: labels(&[("app", "prometheus-stack")]),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((2, 2)),
            ..ResourceRecord::default()
        },
    );

    // DaemonSets
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "apps",
                    "v1",
                    "DaemonSet",
                    "daemonsets",
                    true,
                    &["ds"],
                    ResourceCategory::Workloads,
                ),
                Some("kube-system"),
                "aws-node",
                "prod-ds-cni",
            ),
            resource_version: "1200".to_owned(),
            created_at_epoch_ms: now - 90 * DAY,
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((4, 4)),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "apps",
                    "v1",
                    "DaemonSet",
                    "daemonsets",
                    true,
                    &["ds"],
                    ResourceCategory::Workloads,
                ),
                Some("monitoring"),
                "node-exporter",
                "prod-ds-exp",
            ),
            resource_version: "1205".to_owned(),
            created_at_epoch_ms: now - 45 * DAY,
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((4, 4)),
            ..ResourceRecord::default()
        },
    );

    // Jobs & CronJobs
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "batch",
                    "v1",
                    "Job",
                    "jobs",
                    true,
                    &[],
                    ResourceCategory::Workloads,
                ),
                Some("payments"),
                "ledger-backfill",
                "prod-job-ledger",
            ),
            resource_version: "2010".to_owned(),
            created_at_epoch_ms: now - 3 * HOUR,
            status_phase: "Complete".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((1, 1)),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "batch",
                    "v1",
                    "Job",
                    "jobs",
                    true,
                    &[],
                    ResourceCategory::Workloads,
                ),
                Some("default"),
                "schema-migrate-v42",
                "prod-job-migrate",
            ),
            resource_version: "2015".to_owned(),
            created_at_epoch_ms: now - 40 * MIN,
            status_phase: "Failed".to_owned(),
            health: HealthLevel::Error,
            ready_ratio: Some((0, 1)),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "batch",
                    "v1",
                    "CronJob",
                    "cronjobs",
                    true,
                    &["cj"],
                    ResourceCategory::Workloads,
                ),
                Some("payments"),
                "settlement-nightly",
                "prod-cj-settle",
            ),
            resource_version: "2020".to_owned(),
            created_at_epoch_ms: now - 30 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            extra_columns: extra(&[("SCHEDULE", "0 2 * * *")]),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "batch",
                    "v1",
                    "CronJob",
                    "cronjobs",
                    true,
                    &["cj"],
                    ResourceCategory::Workloads,
                ),
                Some("monitoring"),
                "backup-verify",
                "prod-cj-backup",
            ),
            resource_version: "2021".to_owned(),
            created_at_epoch_ms: now - 30 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            extra_columns: extra(&[("SCHEDULE", "*/30 * * * *")]),
            ..ResourceRecord::default()
        },
    );

    // 26 Pods across default, payments, kube-system, argocd, monitoring, ingress-nginx
    let pods = vec![
        // payments / checkout-api (2 Running, 2 CrashLoopBackOff, 1 OOMKilled)
        make_pod(
            &cid,
            "payments",
            "checkout-api-7f9b8c-a1",
            "prod-pod-co-1",
            Some("prod-rs-checkout-cur"),
            "checkout-api",
            n1,
            "10.244.1.12",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            240,
            250,
            1000,
            310 * MIB,
            512 * MIB,
            GIB,
            now - 2 * HOUR,
            &[
                ("ConfigMap", "checkout-config"),
                ("Secret", "stripe-credentials"),
            ],
        ),
        make_pod(
            &cid,
            "payments",
            "checkout-api-7f9b8c-b2",
            "prod-pod-co-2",
            Some("prod-rs-checkout-cur"),
            "checkout-api",
            n2,
            "10.244.2.15",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            1,
            280,
            250,
            1000,
            340 * MIB,
            512 * MIB,
            GIB,
            now - 2 * HOUR,
            &[
                ("ConfigMap", "checkout-config"),
                ("Secret", "stripe-credentials"),
            ],
        ),
        make_pod(
            &cid,
            "payments",
            "checkout-api-7f9b8c-c3",
            "prod-pod-co-3",
            Some("prod-rs-checkout-cur"),
            "checkout-api",
            n1,
            "10.244.1.19",
            "CrashLoopBackOff",
            HealthLevel::Error,
            (0, 1),
            14,
            15,
            250,
            1000,
            180 * MIB,
            512 * MIB,
            GIB,
            now - 35 * MIN,
            &[
                ("ConfigMap", "checkout-config"),
                ("Secret", "stripe-credentials"),
            ],
        ),
        make_pod(
            &cid,
            "payments",
            "checkout-api-7f9b8c-d4",
            "prod-pod-co-4",
            Some("prod-rs-checkout-cur"),
            "checkout-api",
            n3,
            "10.244.3.22",
            "CrashLoopBackOff",
            HealthLevel::Error,
            (0, 1),
            12,
            12,
            250,
            1000,
            165 * MIB,
            512 * MIB,
            GIB,
            now - 28 * MIN,
            &[
                ("ConfigMap", "checkout-config"),
                ("Secret", "stripe-credentials"),
            ],
        ),
        make_pod(
            &cid,
            "payments",
            "checkout-api-7f9b8c-e5",
            "prod-pod-co-5",
            Some("prod-rs-checkout-cur"),
            "checkout-api",
            n3,
            "10.244.3.25",
            "OOMKilled",
            HealthLevel::Error,
            (0, 1),
            7,
            90,
            250,
            1000,
            1020 * MIB,
            512 * MIB,
            GIB,
            now - 14 * MIN,
            &[
                ("ConfigMap", "checkout-config"),
                ("Secret", "stripe-credentials"),
            ],
        ),
        // payments / billing-worker
        make_pod(
            &cid,
            "payments",
            "billing-worker-6c4d-x1",
            "prod-pod-bw-1",
            Some("prod-dep-billing"),
            "billing-worker",
            n2,
            "10.244.2.40",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            310,
            500,
            2000,
            620 * MIB,
            GIB,
            2 * GIB,
            now - 6 * HOUR,
            &[("Secret", "postgres-auth")],
        ),
        make_pod(
            &cid,
            "payments",
            "billing-worker-6c4d-x2",
            "prod-pod-bw-2",
            Some("prod-dep-billing"),
            "billing-worker",
            n3,
            "10.244.3.41",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            1,
            410,
            500,
            2000,
            1450 * MIB,
            GIB,
            2 * GIB,
            now - 6 * HOUR,
            &[("Secret", "postgres-auth")],
        ),
        make_pod(
            &cid,
            "payments",
            "billing-worker-6c4d-x3",
            "prod-pod-bw-3",
            Some("prod-dep-billing"),
            "billing-worker",
            n3,
            "10.244.3.42",
            "OOMKilled",
            HealthLevel::Error,
            (0, 1),
            8,
            50,
            500,
            2000,
            2040 * MIB,
            GIB,
            2 * GIB,
            now - 18 * MIN,
            &[("Secret", "postgres-auth")],
        ),
        // payments / postgres-primary
        make_pod(
            &cid,
            "payments",
            "postgres-primary-0",
            "prod-pod-pg-0",
            Some("prod-sts-pg"),
            "postgres-primary",
            n1,
            "10.244.1.60",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            950,
            1000,
            4000,
            6 * GIB,
            8 * GIB,
            12 * GIB,
            now - 60 * DAY,
            &[("PVC", "pg-data-0"), ("Secret", "postgres-auth")],
        ),
        make_pod(
            &cid,
            "payments",
            "postgres-primary-1",
            "prod-pod-pg-1",
            Some("prod-sts-pg"),
            "postgres-primary",
            n2,
            "10.244.2.61",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            420,
            1000,
            4000,
            4 * GIB,
            8 * GIB,
            12 * GIB,
            now - 60 * DAY,
            &[("Secret", "postgres-auth")],
        ),
        make_pod(
            &cid,
            "payments",
            "postgres-primary-2",
            "prod-pod-pg-2",
            Some("prod-sts-pg"),
            "postgres-primary",
            n3,
            "10.244.3.62",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            390,
            1000,
            4000,
            4 * GIB,
            8 * GIB,
            12 * GIB,
            now - 60 * DAY,
            &[("Secret", "postgres-auth")],
        ),
        make_pod(
            &cid,
            "payments",
            "ledger-backfill-991a",
            "prod-pod-job-1",
            Some("prod-job-ledger"),
            "ledger-backfill",
            n1,
            "10.244.1.80",
            "Succeeded",
            HealthLevel::Healthy,
            (0, 1),
            0,
            0,
            200,
            500,
            64 * MIB,
            256 * MIB,
            512 * MIB,
            now - 3 * HOUR,
            &[],
        ),
        // default
        make_pod(
            &cid,
            "default",
            "web-frontend-88f-1",
            "prod-pod-web-1",
            Some("prod-dep-web"),
            "web-frontend",
            n1,
            "10.244.1.101",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            180,
            200,
            1000,
            220 * MIB,
            256 * MIB,
            512 * MIB,
            now - 4 * DAY,
            &[("ConfigMap", "web-config"), ("Secret", "tls-app-cert")],
        ),
        make_pod(
            &cid,
            "default",
            "web-frontend-88f-2",
            "prod-pod-web-2",
            Some("prod-dep-web"),
            "web-frontend",
            n2,
            "10.244.2.102",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            165,
            200,
            1000,
            210 * MIB,
            256 * MIB,
            512 * MIB,
            now - 4 * DAY,
            &[("ConfigMap", "web-config"), ("Secret", "tls-app-cert")],
        ),
        make_pod(
            &cid,
            "default",
            "web-frontend-88f-3",
            "prod-pod-web-3",
            Some("prod-dep-web"),
            "web-frontend",
            n3,
            "10.244.3.103",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            195,
            200,
            1000,
            235 * MIB,
            256 * MIB,
            512 * MIB,
            now - 4 * DAY,
            &[("ConfigMap", "web-config"), ("Secret", "tls-app-cert")],
        ),
        make_pod(
            &cid,
            "default",
            "search-indexer-2a1-m1",
            "prod-pod-srch-1",
            Some("prod-dep-search"),
            "search-indexer",
            n2,
            "",
            "ImagePullBackOff",
            HealthLevel::Warning,
            (0, 1),
            0,
            0,
            500,
            2000,
            0,
            GIB,
            2 * GIB,
            now - 22 * MIN,
            &[],
        ),
        make_pod(
            &cid,
            "default",
            "search-indexer-2a1-m2",
            "prod-pod-srch-2",
            Some("prod-dep-search"),
            "search-indexer",
            n4,
            "",
            "ImagePullBackOff",
            HealthLevel::Warning,
            (0, 1),
            0,
            0,
            500,
            2000,
            0,
            GIB,
            2 * GIB,
            now - 22 * MIN,
            &[],
        ),
        make_pod(
            &cid,
            "default",
            "ml-inference-gpu-0",
            "prod-pod-ml-0",
            None,
            "ml-inference",
            n4,
            "",
            "Pending",
            HealthLevel::Pending,
            (0, 1),
            0,
            0,
            2000,
            4000,
            0,
            8 * GIB,
            16 * GIB,
            now - 9 * MIN,
            &[("PVC", "ml-cache-pending")],
        ),
        // kube-system
        make_pod(
            &cid,
            "kube-system",
            "coredns-5d78c9869d-a",
            "prod-pod-dns-1",
            None,
            "coredns",
            n1,
            "10.244.1.2",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            45,
            100,
            500,
            85 * MIB,
            128 * MIB,
            256 * MIB,
            now - 90 * DAY,
            &[("ConfigMap", "coredns")],
        ),
        make_pod(
            &cid,
            "kube-system",
            "coredns-5d78c9869d-b",
            "prod-pod-dns-2",
            None,
            "coredns",
            n2,
            "10.244.2.2",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            40,
            100,
            500,
            82 * MIB,
            128 * MIB,
            256 * MIB,
            now - 90 * DAY,
            &[("ConfigMap", "coredns")],
        ),
        make_pod(
            &cid,
            "kube-system",
            "aws-node-x1k9",
            "prod-pod-cni-1",
            Some("prod-ds-cni"),
            "aws-node",
            n1,
            "10.0.12.41",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            60,
            50,
            250,
            110 * MIB,
            128 * MIB,
            256 * MIB,
            now - 64 * DAY,
            &[],
        ),
        make_pod(
            &cid,
            "kube-system",
            "kube-proxy-m7z2",
            "prod-pod-kp-1",
            None,
            "kube-proxy",
            n2,
            "10.0.18.92",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            25,
            50,
            200,
            60 * MIB,
            64 * MIB,
            128 * MIB,
            now - 64 * DAY,
            &[],
        ),
        // argocd
        make_pod(
            &cid,
            "argocd",
            "argocd-server-5b9-p1",
            "prod-pod-argo-1",
            Some("prod-dep-argocd"),
            "argocd-server",
            n1,
            "10.244.1.140",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            110,
            250,
            1000,
            340 * MIB,
            512 * MIB,
            GIB,
            now - 15 * DAY,
            &[],
        ),
        // monitoring
        make_pod(
            &cid,
            "monitoring",
            "prometheus-stack-0",
            "prod-pod-prom-0",
            Some("prod-sts-prom"),
            "prometheus-stack",
            n2,
            "10.244.2.200",
            "Running",
            HealthLevel::Healthy,
            (2, 2),
            0,
            880,
            1000,
            4000,
            5 * GIB,
            6 * GIB,
            8 * GIB,
            now - 45 * DAY,
            &[("PVC", "prom-tsdb-0"), ("ConfigMap", "grafana-dashboards")],
        ),
        make_pod(
            &cid,
            "monitoring",
            "node-exporter-9k2a",
            "prod-pod-nexp-1",
            Some("prod-ds-exp"),
            "node-exporter",
            n3,
            "10.0.25.17",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            15,
            50,
            200,
            32 * MIB,
            64 * MIB,
            128 * MIB,
            now - 21 * DAY,
            &[],
        ),
        // ingress-nginx
        make_pod(
            &cid,
            "ingress-nginx",
            "ingress-nginx-controller-4f2",
            "prod-pod-ing-1",
            Some("prod-dep-ing"),
            "ingress-nginx-controller",
            n1,
            "10.244.1.220",
            "Running",
            HealthLevel::Healthy,
            (1, 1),
            0,
            210,
            200,
            1000,
            280 * MIB,
            256 * MIB,
            512 * MIB,
            now - 30 * DAY,
            &[],
        ),
    ];
    for p in pods {
        push_rec(&mut r, p);
    }

    // Services (incl. 0-endpoint Service)
    for (ns, name, uid, svc_type, port, endpoints, health) in [
        (
            "payments",
            "checkout-svc",
            "prod-svc-co",
            "ClusterIP",
            "8080/TCP",
            "2/5",
            HealthLevel::Warning,
        ),
        (
            "payments",
            "postgres-primary",
            "prod-svc-pg",
            "ClusterIP",
            "5432/TCP",
            "3/3",
            HealthLevel::Healthy,
        ),
        (
            "payments",
            "legacy-fraud-svc",
            "prod-svc-fraud",
            "ClusterIP",
            "9090/TCP",
            "0/0",
            HealthLevel::Error,
        ),
        (
            "default",
            "web-frontend",
            "prod-svc-web",
            "ClusterIP",
            "80/TCP",
            "3/3",
            HealthLevel::Healthy,
        ),
        (
            "monitoring",
            "prometheus-operated",
            "prod-svc-prom",
            "ClusterIP",
            "9090/TCP",
            "2/2",
            HealthLevel::Healthy,
        ),
        (
            "ingress-nginx",
            "ingress-nginx-controller",
            "prod-svc-ing",
            "LoadBalancer",
            "443/TCP",
            "2/2",
            HealthLevel::Healthy,
        ),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(&cid, ResourceKindRef::service(), Some(ns), name, uid),
                resource_version: "3100".to_owned(),
                created_at_epoch_ms: now - 30 * DAY,
                labels: labels(&[("app", name)]),
                status_phase: if endpoints == "0/0" {
                    "NoEndpoints".to_owned()
                } else {
                    "Active".to_owned()
                },
                health,
                extra_columns: extra(&[
                    ("TYPE", svc_type),
                    ("PORTS", port),
                    ("ENDPOINTS", endpoints),
                ]),
                summary_json: Some(std::sync::Arc::new(json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": { "name": name, "namespace": ns, "uid": uid, "labels": { "app": name } },
                    "spec": {
                        "type": svc_type,
                        "selector": {
                            "app": if name == "checkout-svc" { "checkout-api" } else { name }
                        }
                    }
                }))),
                ..ResourceRecord::default()
            },
        );
    }

    // Ingresses & NetworkPolicies & Gateway API
    for (ns, name, uid, host) in [
        (
            "default",
            "web-ingress",
            "prod-ing-web",
            "shop.clustivo.example",
        ),
        (
            "payments",
            "api-ingress",
            "prod-ing-api",
            "api.clustivo.example",
        ),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "networking.k8s.io",
                        "v1",
                        "Ingress",
                        "ingresses",
                        true,
                        &["ing"],
                        ResourceCategory::Networking,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "3200".to_owned(),
                created_at_epoch_ms: now - 25 * DAY,
                status_phase: "Ready".to_owned(),
                health: HealthLevel::Healthy,
                extra_columns: extra(&[("HOSTS", host), ("CLASS", "nginx")]),
                summary_json: Some(std::sync::Arc::new(json!({
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "Ingress",
                    "metadata": { "name": name, "namespace": ns, "uid": uid },
                    "spec": {
                        "ingressClassName": "nginx",
                        "rules": [{
                            "host": host,
                            "http": {
                                "paths": [{
                                    "path": "/",
                                    "pathType": "Prefix",
                                    "backend": {
                                        "service": {
                                            "name": if name == "api-ingress" { "checkout-svc" } else { "web-frontend" },
                                            "port": { "number": if name == "api-ingress" { 8080 } else { 80 } }
                                        }
                                    }
                                }]
                            }
                        }]
                    }
                }))),
                ..ResourceRecord::default()
            },
        );
    }
    for (ns, name, uid) in [
        ("payments", "allow-checkout-to-pg", "prod-np-1"),
        ("default", "default-deny-ingress", "prod-np-2"),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "networking.k8s.io",
                        "v1",
                        "NetworkPolicy",
                        "networkpolicies",
                        true,
                        &["netpol"],
                        ResourceCategory::Networking,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "3210".to_owned(),
                created_at_epoch_ms: now - 20 * DAY,
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                ..ResourceRecord::default()
            },
        );
    }
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "gateway.networking.k8s.io",
                    "v1",
                    "GatewayClass",
                    "gatewayclasses",
                    false,
                    &["gc"],
                    ResourceCategory::Networking,
                ),
                None,
                "cilium",
                "prod-gc-1",
            ),
            resource_version: "3300".to_owned(),
            created_at_epoch_ms: now - 40 * DAY,
            status_phase: "Accepted".to_owned(),
            health: HealthLevel::Healthy,
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "gateway.networking.k8s.io",
                    "v1",
                    "Gateway",
                    "gateways",
                    true,
                    &["gtw"],
                    ResourceCategory::Networking,
                ),
                Some("ingress-nginx"),
                "edge-gateway",
                "prod-gtw-1",
            ),
            resource_version: "3301".to_owned(),
            created_at_epoch_ms: now - 40 * DAY,
            status_phase: "Programmed".to_owned(),
            health: HealthLevel::Healthy,
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "gateway.networking.k8s.io",
                    "v1",
                    "HTTPRoute",
                    "httproutes",
                    true,
                    &[],
                    ResourceCategory::Networking,
                ),
                Some("payments"),
                "checkout-route",
                "prod-hr-1",
            ),
            resource_version: "3302".to_owned(),
            created_at_epoch_ms: now - 12 * DAY,
            status_phase: "Accepted".to_owned(),
            health: HealthLevel::Healthy,
            ..ResourceRecord::default()
        },
    );

    // ConfigMaps (active + seeded orphan + kor/used kept resource for F-20.2)
    for (ns, name, uid, extra_annos) in [
        ("payments", "checkout-config", "prod-cm-co", &[][..]),
        ("default", "web-config", "prod-cm-web", &[][..]),
        ("monitoring", "grafana-dashboards", "prod-cm-graf", &[][..]),
        ("kube-system", "coredns", "prod-cm-dns", &[][..]),
        (
            "payments",
            "legacy-checkout-v1-config",
            "prod-cm-orphan-1",
            &[][..],
        ),
        (
            "default",
            "shared-banner-config",
            "prod-cm-kept-1",
            &[("kor/used", "true")][..],
        ),
    ] {
        let annos = labels(extra_annos);
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "ConfigMap",
                        "configmaps",
                        true,
                        &["cm"],
                        ResourceCategory::Config,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "4000".to_owned(),
                created_at_epoch_ms: now - 30 * DAY,
                annotations: annos.clone(),
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                extra_columns: extra(&[("DATA", "3")]),
                summary_json: Some(std::sync::Arc::new(json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": name,
                        "namespace": ns,
                        "uid": uid,
                        "annotations": annos
                    },
                    "data": { "LOG_LEVEL": "info", "ENVIRONMENT": "production", "TIMEOUT_MS": "2500" }
                }))),
                ..ResourceRecord::default()
            },
        );
    }

    // Secrets (real base64 encoded payloads stored in `secret_raw_data`, redacted in list summary!)
    let secrets = vec![
        (
            "payments",
            "stripe-credentials",
            "prod-sec-stripe",
            "Opaque",
            vec![
                ("STRIPE_API_KEY", "sk_live_mock_51N9xClustivoDemoKey0001"),
                (
                    "STRIPE_WEBHOOK_SECRET",
                    "whsec_mock_clustivo_demo_webhook_9988",
                ),
            ],
        ),
        (
            "payments",
            "postgres-auth",
            "prod-sec-pg",
            "Opaque",
            vec![
                ("username", "checkout_svc"),
                ("password", "Pr0d-M0ck-P@ssw0rd-NotReal!"),
            ],
        ),
        (
            "default",
            "tls-app-cert",
            "prod-sec-tls",
            "kubernetes.io/tls",
            vec![
                (
                    "tls.crt",
                    "-----BEGIN CERTIFICATE-----\nMIIBMockCertClustivoDemo\n-----END CERTIFICATE-----",
                ),
                (
                    "tls.key",
                    "-----BEGIN PRIVATE KEY-----\nMIIBMockKeyClustivoDemo\n-----END PRIVATE KEY-----",
                ),
            ],
        ),
    ];
    for (ns, name, uid, sec_type, kvs) in secrets {
        let mut b64_map = BTreeMap::new();
        let mut redacted_map = serde_json::Map::new();
        for (k, v) in kvs {
            b64_map.insert(k.to_owned(), b64_encode(v.as_bytes()));
            redacted_map.insert(k.to_owned(), json!("[REDACTED]"));
        }
        secret_raw_data.insert(ResourceUid::from(uid), b64_map);
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "Secret",
                        "secrets",
                        true,
                        &["sec"],
                        ResourceCategory::Config,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "4100".to_owned(),
                created_at_epoch_ms: now - 30 * DAY,
                status_phase: sec_type.to_owned(),
                health: HealthLevel::Healthy,
                extra_columns: extra(&[
                    ("TYPE", sec_type),
                    ("KEYS", &redacted_map.len().to_string()),
                ]),
                summary_json: Some(std::sync::Arc::new(json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "type": sec_type,
                    "metadata": { "name": name, "namespace": ns, "uid": uid },
                    "data": redacted_map
                }))),
                ..ResourceRecord::default()
            },
        );
    }

    // PVCs & StorageClasses (incl. unused PVC for F-20.2 Orphan Sweeper + VAC metadata for F-20.5/F-20.7)
    for (ns, name, uid, phase, health, cap, sc, vac) in [
        (
            "payments",
            "pg-data-0",
            "prod-pvc-pg",
            "Bound",
            HealthLevel::Healthy,
            "200Gi",
            "io2-prod",
            Some("gold-iops"),
        ),
        (
            "monitoring",
            "prom-tsdb-0",
            "prod-pvc-prom",
            "Bound",
            HealthLevel::Healthy,
            "500Gi",
            "gp3",
            None,
        ),
        (
            "default",
            "ml-cache-pending",
            "prod-pvc-ml",
            "Pending",
            HealthLevel::Pending,
            "100Gi",
            "gp3",
            None,
        ),
        (
            "payments",
            "archived-ledger-2025",
            "prod-pvc-orphan-1",
            "Bound",
            HealthLevel::Warning,
            "50Gi",
            "gp3",
            None,
        ),
    ] {
        let mut spec_obj = serde_json::Map::new();
        spec_obj.insert("storageClassName".to_owned(), json!(sc));
        spec_obj.insert("accessModes".to_owned(), json!(["ReadWriteOnce"]));
        spec_obj.insert(
            "resources".to_owned(),
            json!({ "requests": { "storage": cap } }),
        );
        if let Some(vac_name) = vac {
            spec_obj.insert("volumeAttributesClassName".to_owned(), json!(vac_name));
        }
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "PersistentVolumeClaim",
                        "persistentvolumeclaims",
                        true,
                        &["pvc"],
                        ResourceCategory::Storage,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "4200".to_owned(),
                created_at_epoch_ms: now - 10 * DAY,
                status_phase: phase.to_owned(),
                health,
                extra_columns: extra(&[("CAPACITY", cap), ("STORAGECLASS", sc), ("ACCESS", "RWO")]),
                summary_json: Some(std::sync::Arc::new(json!({
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": { "name": name, "namespace": ns, "uid": uid },
                    "spec": serde_json::Value::Object(spec_obj),
                    "status": {
                        "phase": phase,
                        "capacity": { "storage": cap }
                    }
                }))),
                ..ResourceRecord::default()
            },
        );
    }
    for (name, uid, default_sc) in [
        ("gp3", "prod-sc-gp3", true),
        ("io2-prod", "prod-sc-io2", false),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "storage.k8s.io",
                        "v1",
                        "StorageClass",
                        "storageclasses",
                        false,
                        &["sc"],
                        ResourceCategory::Storage,
                    ),
                    None,
                    name,
                    uid,
                ),
                resource_version: "4210".to_owned(),
                created_at_epoch_ms: now - 90 * DAY,
                status_phase: if default_sc {
                    "Default".to_owned()
                } else {
                    "Available".to_owned()
                },
                health: HealthLevel::Healthy,
                extra_columns: extra(&[("PROVISIONER", "ebs.csi.aws.com"), ("EXPAND", "true")]),
                summary_json: Some(std::sync::Arc::new(json!({
                    "apiVersion": "storage.k8s.io/v1",
                    "kind": "StorageClass",
                    "metadata": { "name": name, "uid": uid },
                    "provisioner": "ebs.csi.aws.com",
                    "allowVolumeExpansion": true
                }))),
                ..ResourceRecord::default()
            },
        );
    }

    // HPAs & PDBs
    for (ns, name, uid, target) in [
        (
            "payments",
            "checkout-api",
            "prod-hpa-co",
            "Deployment/checkout-api",
        ),
        (
            "default",
            "web-frontend",
            "prod-hpa-web",
            "Deployment/web-frontend",
        ),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "autoscaling",
                        "v2",
                        "HorizontalPodAutoscaler",
                        "horizontalpodautoscalers",
                        true,
                        &["hpa"],
                        ResourceCategory::Workloads,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "4300".to_owned(),
                created_at_epoch_ms: now - 20 * DAY,
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                extra_columns: extra(&[("REFERENCE", target), ("MIN/MAX", "2/10")]),
                ..ResourceRecord::default()
            },
        );
    }
    for (ns, name, uid) in [
        ("payments", "postgres-pdb", "prod-pdb-pg"),
        ("default", "web-frontend-pdb", "prod-pdb-web"),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "policy",
                        "v1",
                        "PodDisruptionBudget",
                        "poddisruptionbudgets",
                        true,
                        &["pdb"],
                        ResourceCategory::Workloads,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "4310".to_owned(),
                created_at_epoch_ms: now - 20 * DAY,
                status_phase: "Healthy".to_owned(),
                health: HealthLevel::Healthy,
                extra_columns: extra(&[("MIN AVAILABLE", "2"), ("ALLOWED DISRUPTIONS", "1")]),
                ..ResourceRecord::default()
            },
        );
    }

    // CRDs & ArgoCD Applications
    for (name, uid, grp) in [
        ("applications.argoproj.io", "prod-crd-argo", "argoproj.io"),
        (
            "httproutes.gateway.networking.k8s.io",
            "prod-crd-hr",
            "gateway.networking.k8s.io",
        ),
        (
            "certificates.cert-manager.io",
            "prod-crd-cert",
            "cert-manager.io",
        ),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "apiextensions.k8s.io",
                        "v1",
                        "CustomResourceDefinition",
                        "customresourcedefinitions",
                        false,
                        &["crd"],
                        ResourceCategory::Custom,
                    ),
                    None,
                    name,
                    uid,
                ),
                resource_version: "4400".to_owned(),
                created_at_epoch_ms: now - 90 * DAY,
                status_phase: "Established".to_owned(),
                health: HealthLevel::Healthy,
                extra_columns: extra(&[("GROUP", grp)]),
                ..ResourceRecord::default()
            },
        );
    }
    for (name, uid, sync, argo_health, health_lvl) in [
        (
            "payments-prod",
            "prod-argo-pay",
            "Synced",
            "Degraded",
            HealthLevel::Error,
        ),
        (
            "web-frontend-prod",
            "prod-argo-web",
            "Synced",
            "Healthy",
            HealthLevel::Healthy,
        ),
        (
            "observability-stack",
            "prod-argo-obs",
            "OutOfSync",
            "Progressing",
            HealthLevel::Warning,
        ),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "argoproj.io",
                        "v1alpha1",
                        "Application",
                        "applications",
                        true,
                        &["app"],
                        ResourceCategory::Custom,
                    ),
                    Some("argocd"),
                    name,
                    uid,
                ),
                resource_version: "4500".to_owned(),
                created_at_epoch_ms: now - 30 * DAY,
                status_phase: format!("{sync}/{argo_health}"),
                health: health_lvl,
                extra_columns: extra(&[("SYNC", sync), ("HEALTH", argo_health)]),
                ..ResourceRecord::default()
            },
        );
    }

    // RBAC objects
    for (ns, name, uid) in [
        ("payments", "checkout-api-sa", "prod-sa-co"),
        ("payments", "billing-worker-sa", "prod-sa-bw"),
        ("default", "web-frontend-sa", "prod-sa-web"),
        ("monitoring", "prometheus-sa", "prod-sa-prom"),
    ] {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "ServiceAccount",
                        "serviceaccounts",
                        true,
                        &["sa"],
                        ResourceCategory::Rbac,
                    ),
                    Some(ns),
                    name,
                    uid,
                ),
                resource_version: "4600".to_owned(),
                created_at_epoch_ms: now - 30 * DAY,
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                ..ResourceRecord::default()
            },
        );
    }
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "rbac.authorization.k8s.io",
                    "v1",
                    "Role",
                    "roles",
                    true,
                    &[],
                    ResourceCategory::Rbac,
                ),
                Some("payments"),
                "payments-reader",
                "prod-role-1",
            ),
            resource_version: "4610".to_owned(),
            created_at_epoch_ms: now - 30 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "rbac.authorization.k8s.io",
                    "v1",
                    "ClusterRole",
                    "clusterroles",
                    false,
                    &[],
                    ResourceCategory::Rbac,
                ),
                None,
                "cluster-admin",
                "prod-cr-1",
            ),
            resource_version: "4611".to_owned(),
            created_at_epoch_ms: now - 90 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "rbac.authorization.k8s.io",
                    "v1",
                    "RoleBinding",
                    "rolebindings",
                    true,
                    &[],
                    ResourceCategory::Rbac,
                ),
                Some("payments"),
                "checkout-read-binding",
                "prod-rb-1",
            ),
            resource_version: "4612".to_owned(),
            created_at_epoch_ms: now - 30 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "rbac.authorization.k8s.io",
                    "v1",
                    "ClusterRoleBinding",
                    "clusterrolebindings",
                    false,
                    &[],
                    ResourceCategory::Rbac,
                ),
                None,
                "platform-admins",
                "prod-crb-1",
            ),
            resource_version: "4613".to_owned(),
            created_at_epoch_ms: now - 90 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            ..ResourceRecord::default()
        },
    );

    // Events
    let ev_kind = kind(
        "events.k8s.io",
        "v1",
        "Event",
        "events",
        true,
        &["ev"],
        ResourceCategory::Cluster,
    );
    for (i, (ns, reason, ev_type, health, msg, ago)) in [
        ("payments", "BackOff", "Warning", HealthLevel::Error, "Back-off restarting failed container checkout-api in pod checkout-api-7f9b8c-c3", 2 * MIN),
        ("payments", "OOMKilling", "Warning", HealthLevel::Error, "Memory cgroup out of memory: Killed process 42 (billing-worker)", 14 * MIN),
        ("default", "FailedScheduling", "Warning", HealthLevel::Pending, "0/4 nodes are available: 1 node(s) didn't have free nvidia.com/gpu, PVC ml-cache-pending unbound", 9 * MIN),
        ("default", "Failed", "Warning", HealthLevel::Warning, "Failed to pull image ghcr.io/clustivo/search-indexer:v4.19.0-hotfix: manifest unknown", 19 * MIN),
        ("payments", "ScalingReplicaSet", "Normal", HealthLevel::Healthy, "Scaled up replica set checkout-api-7f9b8c to 5", 2 * HOUR),
        ("payments", "SuccessfulCreate", "Normal", HealthLevel::Healthy, "Created pod: checkout-api-7f9b8c-e5", 14 * MIN),
        ("monitoring", "Started", "Normal", HealthLevel::Healthy, "Started container prometheus", 45 * DAY),
        ("default", "NoEndpoints", "Warning", HealthLevel::Warning, "Service payments/legacy-fraud-svc has 0 ready endpoints", 5 * MIN),
    ]
    .into_iter()
    .enumerate()
    {
        push_rec(&mut r, ResourceRecord {
            key: key_for(&cid, ev_kind.clone(), Some(ns), &format!("event-{i}"), &format!("prod-ev-{i}")),
            resource_version: format!("{}", 4800 + i),
            created_at_epoch_ms: now - ago,
            status_phase: ev_type.to_owned(),
            health,
            extra_columns: extra(&[("REASON", reason), ("MESSAGE", msg)]),
            ..ResourceRecord::default()
        });
    }

    // Helm v3 releases (checkout-api has 3 revisions!)
    let mut helm_revisions = BTreeMap::new();
    for rev in 1..=3_u32 {
        let img_tag = match rev {
            1 => "v4.17.2",
            2 => "v4.18.0",
            _ => "v4.19.0",
        };
        let replicas = match rev {
            1 => 3,
            2 => 4,
            _ => 5,
        };
        let status = if rev == 3 { "deployed" } else { "superseded" };
        let detail = HelmReleaseDetail {
            summary: HelmReleaseSummary {
                cluster_id: cid.clone(),
                namespace: "payments".to_owned(),
                name: "checkout-api".to_owned(),
                revision: rev,
                status: status.to_owned(),
                chart_name: "checkout-api".to_owned(),
                chart_version: format!("2.{rev}.0"),
                app_version: img_tag.to_owned(),
                updated_epoch_ms: now - i64::from(4 - rev) * DAY,
                storage_driver: HelmStorageDriver::Secret,
            },
            description: format!("Release revision {rev} rolling out {img_tag}"),
            notes: "Checkout API is available internally at http://checkout-svc.payments:8080"
                .to_owned(),
            first_deployed: "2025-10-01T10:00:00Z".to_owned(),
            last_deployed: format!("2026-12-1{}T12:00:00Z", rev + 5),
            user_values_yaml: format!(
                "replicaCount: {replicas}\nimage:\n  repository: ghcr.io/clustivo/checkout-api\n  tag: {img_tag}\nresources:\n  limits:\n    memory: 1Gi\n"
            ),
            default_values_yaml: "replicaCount: 2\nservice:\n  port: 8080\n".to_owned(),
            computed_values_yaml: format!(
                "replicaCount: {replicas}\nimage:\n  repository: ghcr.io/clustivo/checkout-api\n  tag: {img_tag}\nservice:\n  port: 8080\n"
            ),
            manifest_yaml: format!(
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n  namespace: payments\nspec:\n  replicas: {replicas}\n  template:\n    spec:\n      containers:\n        - name: checkout-api\n          image: ghcr.io/clustivo/checkout-api:{img_tag}\n"
            ),
            hooks: vec![HelmHookSummary {
                name: "checkout-db-check".to_owned(),
                kind: "Job".to_owned(),
                path: "templates/pre-upgrade-job.yaml".to_owned(),
                events: vec!["pre-upgrade".to_owned()],
                weight: -5,
            }],
            available_revisions: vec![1, 2, 3],
        };
        helm_revisions.insert(
            ("payments".to_owned(), "checkout-api".to_owned(), rev),
            detail,
        );
    }
    for rev in 1..=2_u32 {
        helm_revisions.insert(
            (
                "monitoring".to_owned(),
                "kube-prometheus-stack".to_owned(),
                rev,
            ),
            HelmReleaseDetail {
                summary: HelmReleaseSummary {
                    cluster_id: cid.clone(),
                    namespace: "monitoring".to_owned(),
                    name: "kube-prometheus-stack".to_owned(),
                    revision: rev,
                    status: if rev == 2 { "deployed" } else { "superseded" }.to_owned(),
                    chart_name: "kube-prometheus-stack".to_owned(),
                    chart_version: format!("65.{rev}.0"),
                    app_version: "v0.77.1".to_owned(),
                    updated_epoch_ms: now - i64::from(15 - rev * 5) * DAY,
                    storage_driver: HelmStorageDriver::Secret,
                },
                description: "Cluster observability stack".to_owned(),
                notes: "Prometheus UI available on svc/prometheus-operated:9090".to_owned(),
                user_values_yaml: format!(
                    "prometheus:\n  retention: {}d\n",
                    if rev == 1 { 7 } else { 15 }
                ),
                default_values_yaml: "prometheus:\n  retention: 10d\n".to_owned(),
                computed_values_yaml: format!(
                    "prometheus:\n  retention: {}d\n",
                    if rev == 1 { 7 } else { 15 }
                ),
                manifest_yaml:
                    "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: prometheus-stack\n"
                        .to_owned(),
                available_revisions: vec![1, 2],
                ..HelmReleaseDetail::default()
            },
        );
    }
    helm_revisions.insert(
        ("ingress-nginx".to_owned(), "ingress-nginx".to_owned(), 1),
        HelmReleaseDetail {
            summary: HelmReleaseSummary {
                cluster_id: cid.clone(),
                namespace: "ingress-nginx".to_owned(),
                name: "ingress-nginx".to_owned(),
                revision: 1,
                status: "deployed".to_owned(),
                chart_name: "ingress-nginx".to_owned(),
                chart_version: "4.11.3".to_owned(),
                app_version: "1.11.3".to_owned(),
                updated_epoch_ms: now - 30 * DAY,
                storage_driver: HelmStorageDriver::Secret,
            },
            description: "NGINX edge ingress controller".to_owned(),
            user_values_yaml: "controller:\n  replicaCount: 2\n".to_owned(),
            manifest_yaml: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ingress-nginx-controller\n".to_owned(),
            available_revisions: vec![1],
            ..HelmReleaseDetail::default()
        },
    );

    // Control plane health strip (EKS managed control plane components are NotVisible!)
    let control_plane = ControlPlaneHealth {
        api_server_url: "https://prod-us-east.eks.clustivo.example".to_owned(),
        version: "v1.31.6-eks-a1b2c3d".to_owned(),
        livez_ok: true,
        readyz_ok: true,
        livez_state: None,
        readyz_state: None,
        failing_checks: Vec::new(),
        components: vec![
            ControlPlaneComponent {
                name: "apiserver".to_owned(),
                status: ControlPlaneComponentStatus::Healthy,
                detail: Some("livez + readyz OK (14ms)".to_owned()),
            },
            ControlPlaneComponent {
                name: "etcd".to_owned(),
                status: ControlPlaneComponentStatus::NotVisible,
                detail: Some("Managed by AWS EKS".to_owned()),
            },
            ControlPlaneComponent {
                name: "kube-scheduler".to_owned(),
                status: ControlPlaneComponentStatus::NotVisible,
                detail: Some("Managed by AWS EKS".to_owned()),
            },
            ControlPlaneComponent {
                name: "kube-controller-manager".to_owned(),
                status: ControlPlaneComponentStatus::NotVisible,
                detail: Some("Managed by AWS EKS".to_owned()),
            },
            ControlPlaneComponent {
                name: "coredns".to_owned(),
                status: ControlPlaneComponentStatus::Healthy,
                detail: Some("2/2 pods ready".to_owned()),
            },
            ControlPlaneComponent {
                name: "kube-proxy".to_owned(),
                status: ControlPlaneComponentStatus::Healthy,
                detail: Some("4/4 nodes synced".to_owned()),
            },
        ],
    };

    let rbac_summary = RbacEffectiveSummary {
        is_cluster_admin: false,
        can_list_namespaces: true,
        can_read_secrets: true,
        can_exec_pods: true,
        can_port_forward: true,
        can_mutate_workloads: false,
        checked_namespace: None,
        denied_resources: vec!["clusterroles".to_owned(), "nodes/proxy".to_owned()],
    };

    let rbac_tree = RbacSubjectTree {
        cluster_id: cid.clone(),
        subjects: vec![
            RbacSubjectNode {
                kind: RbacSubjectKind::Group,
                name: "platform-sre".to_owned(),
                namespace: None,
                has_cluster_admin: true,
                bindings: vec![RbacBindingEntry {
                    binding_name: "platform-admins".to_owned(),
                    binding_namespace: None,
                    role_kind: "ClusterRole".to_owned(),
                    role_name: "cluster-admin".to_owned(),
                    rules: std::sync::Arc::from([RbacRuleEntry {
                        api_groups: vec!["*".to_owned()],
                        resources: vec!["*".to_owned()],
                        verbs: vec!["*".to_owned()],
                        resource_names: Vec::new(),
                        is_wildcard: true,
                    }]),
                }],
            },
            RbacSubjectNode {
                kind: RbacSubjectKind::ServiceAccount,
                name: "checkout-api-sa".to_owned(),
                namespace: Some("payments".to_owned()),
                has_cluster_admin: false,
                bindings: vec![RbacBindingEntry {
                    binding_name: "checkout-read-binding".to_owned(),
                    binding_namespace: Some("payments".to_owned()),
                    role_kind: "Role".to_owned(),
                    role_name: "payments-reader".to_owned(),
                    rules: std::sync::Arc::from([RbacRuleEntry {
                        api_groups: vec!["".to_owned()],
                        resources: vec!["configmaps".to_owned(), "secrets".to_owned()],
                        verbs: vec!["get".to_owned(), "list".to_owned()],
                        resource_names: Vec::new(),
                        is_wildcard: false,
                    }]),
                }],
            },
        ],
    };

    let sanitizer = SanitizerReport {
        cluster_id: cid.clone(),
        score: 78,
        grade: 'C',
        category_scores: BTreeMap::from([
            ("Workloads".to_owned(), 72),
            ("Networking".to_owned(), 68),
            ("Security".to_owned(), 84),
            ("Storage".to_owned(), 88),
        ]),
        findings: vec![
            SanitizerFinding {
                rule_id: "CLV-101".to_owned(),
                category: "Workloads".to_owned(),
                severity: SanitizerSeverity::Error,
                target: key_for(
                    &cid,
                    ResourceKindRef::deployment(),
                    Some("payments"),
                    "checkout-api",
                    "prod-dep-checkout",
                ),
                message: "2 pods in CrashLoopBackOff and 1 pod OOMKilled".to_owned(),
                remediation:
                    "Inspect previous container logs and verify stripe-credentials Secret."
                        .to_owned(),
            },
            SanitizerFinding {
                rule_id: "CLV-204".to_owned(),
                category: "Networking".to_owned(),
                severity: SanitizerSeverity::Error,
                target: key_for(
                    &cid,
                    ResourceKindRef::service(),
                    Some("payments"),
                    "legacy-fraud-svc",
                    "prod-svc-fraud",
                ),
                message: "Service has 0 ready endpoints".to_owned(),
                remediation: "Update selector labels or remove the orphaned Service.".to_owned(),
            },
            SanitizerFinding {
                rule_id: "CLV-112".to_owned(),
                category: "Workloads".to_owned(),
                severity: SanitizerSeverity::Warn,
                target: key_for(
                    &cid,
                    ResourceKindRef::deployment(),
                    Some("default"),
                    "search-indexer",
                    "prod-dep-search",
                ),
                message: "Image tag `v4.19.0-hotfix` failed to pull".to_owned(),
                remediation: "Pin a valid image digest or fix imagePullSecrets.".to_owned(),
            },
            SanitizerFinding {
                rule_id: "CLV-305".to_owned(),
                category: "Storage".to_owned(),
                severity: SanitizerSeverity::Warn,
                target: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "PersistentVolumeClaim",
                        "persistentvolumeclaims",
                        true,
                        &["pvc"],
                        ResourceCategory::Storage,
                    ),
                    Some("default"),
                    "ml-cache-pending",
                    "prod-pvc-ml",
                ),
                message: "PVC has remained Pending for over 10 days".to_owned(),
                remediation: "Check StorageClass provisioner logs and zone affinity.".to_owned(),
            },
            SanitizerFinding {
                rule_id: "CLV-402".to_owned(),
                category: "Security".to_owned(),
                severity: SanitizerSeverity::Warn,
                target: key_for(
                    &cid,
                    kind(
                        "rbac.authorization.k8s.io",
                        "v1",
                        "ClusterRoleBinding",
                        "clusterrolebindings",
                        false,
                        &[],
                        ResourceCategory::Rbac,
                    ),
                    None,
                    "platform-admins",
                    "prod-crb-1",
                ),
                message: "Wildcard `*/*` cluster-admin role binding detected".to_owned(),
                remediation: "Scope privileges to least-required namespaces where possible."
                    .to_owned(),
            },
            SanitizerFinding {
                rule_id: "CLV-119".to_owned(),
                category: "Workloads".to_owned(),
                severity: SanitizerSeverity::Info,
                target: key_for(
                    &cid,
                    ResourceKindRef::pod(),
                    Some("default"),
                    "web-frontend-88f-1",
                    "prod-pod-web-1",
                ),
                message: "Missing startupProbe definition".to_owned(),
                remediation:
                    "Add startupProbe to prevent premature liveness kills during cold starts."
                        .to_owned(),
            },
        ],
        suppressed_count: 2,
        scanned_at_epoch_ms: now,
    };

    let mut reachability = BTreeMap::new();
    reachability.insert(
        "payments".to_owned(),
        ReachabilityMatrix {
            cluster_id: cid.clone(),
            namespace: "payments".to_owned(),
            workloads: vec![
                "checkout-api".to_owned(),
                "billing-worker".to_owned(),
                "postgres-primary".to_owned(),
                "legacy-fraud-svc".to_owned(),
            ],
            cells: vec![
                ReachabilityCell {
                    src_idx: 0,
                    dst_idx: 2,
                    verdict: ReachabilityVerdict::Allow,
                    ports: vec!["5432/TCP".to_owned()],
                    http_rules: Vec::new(),
                    policies: vec!["allow-checkout-to-pg".to_owned()],
                },
                ReachabilityCell {
                    src_idx: 1,
                    dst_idx: 2,
                    verdict: ReachabilityVerdict::Allow,
                    ports: vec!["5432/TCP".to_owned()],
                    http_rules: Vec::new(),
                    policies: vec!["allow-checkout-to-pg".to_owned()],
                },
                ReachabilityCell {
                    src_idx: 0,
                    dst_idx: 3,
                    verdict: ReachabilityVerdict::Deny,
                    ports: vec!["9090/TCP".to_owned()],
                    http_rules: Vec::new(),
                    policies: vec!["default-deny-ingress".to_owned()],
                },
                ReachabilityCell {
                    src_idx: 3,
                    dst_idx: 2,
                    verdict: ReachabilityVerdict::Deny,
                    ports: vec!["5432/TCP".to_owned()],
                    http_rules: Vec::new(),
                    policies: vec!["default-deny-ingress".to_owned()],
                },
                ReachabilityCell {
                    src_idx: 0,
                    dst_idx: 1,
                    verdict: ReachabilityVerdict::Partial,
                    ports: vec!["8081/TCP".to_owned()],
                    http_rules: vec!["POST /v1/charge".to_owned()],
                    policies: vec!["allow-checkout-to-pg".to_owned()],
                },
            ],
        },
    );

    let capacity = vec![
        CapacityRow {
            id: "cap-prod".to_owned(),
            parent_id: None,
            cluster_id: cid.clone(),
            level: CapacityRowLevel::Cluster,
            depth: 0,
            name: PROD_CLUSTER_ID.to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(40_000),
            cpu_request_m: 18_500,
            cpu_limit_m: 38_000,
            cpu_usage_m: Some(22_400),
            mem_allocatable_bytes: Some(128 * GIB),
            mem_request_bytes: 58 * GIB,
            mem_limit_bytes: 96 * GIB,
            mem_usage_bytes: Some(80 * GIB),
            pod_count: 26,
            pod_capacity: Some(140),
            gpu_count: Some(1),
            overprovisioned_warning: false,
            oom_risk_warning: true,
        },
        CapacityRow {
            id: "cap-pool-gen".to_owned(),
            parent_id: Some("cap-prod".to_owned()),
            cluster_id: cid.clone(),
            level: CapacityRowLevel::NodePool,
            depth: 1,
            name: "pool-general".to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(16_000),
            cpu_request_m: 7_800,
            cpu_limit_m: 15_000,
            cpu_usage_m: Some(8_000),
            mem_allocatable_bytes: Some(64 * GIB),
            mem_request_bytes: 28 * GIB,
            mem_limit_bytes: 46 * GIB,
            mem_usage_bytes: Some(38 * GIB),
            pod_count: 14,
            pod_capacity: Some(58),
            gpu_count: None,
            overprovisioned_warning: false,
            oom_risk_warning: false,
        },
        CapacityRow {
            id: "cap-pool-cmp".to_owned(),
            parent_id: Some("cap-prod".to_owned()),
            cluster_id: cid.clone(),
            level: CapacityRowLevel::NodePool,
            depth: 1,
            name: "pool-compute".to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(16_000),
            cpu_request_m: 8_200,
            cpu_limit_m: 15_000,
            cpu_usage_m: Some(11_800),
            mem_allocatable_bytes: Some(32 * GIB),
            mem_request_bytes: 20 * GIB,
            mem_limit_bytes: 30 * GIB,
            mem_usage_bytes: Some(28 * GIB),
            pod_count: 9,
            pod_capacity: Some(58),
            gpu_count: None,
            overprovisioned_warning: false,
            oom_risk_warning: true,
        },
        CapacityRow {
            id: "cap-pool-gpu".to_owned(),
            parent_id: Some("cap-prod".to_owned()),
            cluster_id: cid.clone(),
            level: CapacityRowLevel::NodePool,
            depth: 1,
            name: "pool-gpu".to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(8_000),
            cpu_request_m: 2_500,
            cpu_limit_m: 8_000,
            cpu_usage_m: Some(2_600),
            mem_allocatable_bytes: Some(32 * GIB),
            mem_request_bytes: 10 * GIB,
            mem_limit_bytes: 20 * GIB,
            mem_usage_bytes: Some(14 * GIB),
            pod_count: 3,
            pod_capacity: Some(24),
            gpu_count: Some(1),
            overprovisioned_warning: true,
            oom_risk_warning: false,
        },
        CapacityRow {
            id: "cap-n1".to_owned(),
            parent_id: Some("cap-pool-gen".to_owned()),
            cluster_id: cid.clone(),
            level: CapacityRowLevel::Node,
            depth: 2,
            name: n1.to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(8_000),
            cpu_request_m: 3_900,
            cpu_limit_m: 7_500,
            cpu_usage_m: Some(3_800),
            mem_allocatable_bytes: Some(32 * GIB),
            mem_request_bytes: 14 * GIB,
            mem_limit_bytes: 23 * GIB,
            mem_usage_bytes: Some(18 * GIB),
            pod_count: 8,
            pod_capacity: Some(29),
            gpu_count: None,
            overprovisioned_warning: false,
            oom_risk_warning: false,
        },
        CapacityRow {
            id: "cap-n3".to_owned(),
            parent_id: Some("cap-pool-cmp".to_owned()),
            cluster_id: cid.clone(),
            level: CapacityRowLevel::Node,
            depth: 2,
            name: n3.to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(16_000),
            cpu_request_m: 8_200,
            cpu_limit_m: 15_000,
            cpu_usage_m: Some(11_800),
            mem_allocatable_bytes: Some(32 * GIB),
            mem_request_bytes: 20 * GIB,
            mem_limit_bytes: 30 * GIB,
            mem_usage_bytes: Some(28 * GIB),
            pod_count: 9,
            pod_capacity: Some(58),
            gpu_count: None,
            overprovisioned_warning: false,
            oom_risk_warning: true,
        },
    ];

    let metrics = build_metrics_series(now, 22_400.0, 80.0 * GIB as f64);
    let mut discovered_kinds = standard_kinds();
    seed_lens_2026_ecosystem(
        &cid,
        &mut r,
        &mut discovered_kinds,
        &mut namespaces,
        now,
        true,
    );

    MockClusterState {
        catalog: ClusterCatalogEntry {
            cluster_id: cid,
            context_name: PROD_CLUSTER_ID.to_owned(),
            cluster_name: "arn:aws:eks:us-east-1:123456789012:cluster/prod-us-east-eks".to_owned(),
            display_name: "Prod US-East (EKS)".to_owned(),
            server_url: "https://prod-us-east.eks.clustivo.example".to_owned(),
            kubeconfig_path: "~/.kube/config".to_owned(),
            default_namespace: Some("payments".to_owned()),
            auth_provider: Some("aws".to_owned()),
            insecure_skip_tls_verify: false,
            connection_state: ClusterConnectionState::Connected,
            server_version: Some("v1.31.6-eks-a1b2c3d".to_owned()),
            read_only: true,
            is_current_context: true,
        },
        namespaces,
        discovered_kinds,
        resources: r,
        secret_raw_data,
        control_plane,
        rbac_summary,
        rbac_tree,
        helm_revisions,
        metrics,
        sanitizer,
        reachability,
        capacity,
    }
}

fn build_staging_cluster(now: i64) -> MockClusterState {
    let cid = ClusterId::from(STAGING_CLUSTER_ID);
    let mut namespaces = vec![
        "default".to_owned(),
        "payments".to_owned(),
        "kube-system".to_owned(),
    ];
    let mut r = BTreeMap::new();
    let mut secret_raw_data = BTreeMap::new();

    for (i, ns) in namespaces.iter().enumerate() {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "Namespace",
                        "namespaces",
                        false,
                        &["ns"],
                        ResourceCategory::Cluster,
                    ),
                    None,
                    ns,
                    &format!("stg-ns-{i}"),
                ),
                resource_version: "100".to_owned(),
                created_at_epoch_ms: now - 50 * DAY,
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                ..ResourceRecord::default()
            },
        );
    }

    let n1 = "gke-staging-eu-pool-a1";
    let n2 = "gke-staging-eu-pool-b2";
    push_rec(
        &mut r,
        make_node(
            &cid,
            n1,
            "stg-node-1",
            "europe-west1-b",
            "default-pool",
            "e2-standard-4",
            "Ready",
            HealthLevel::Healthy,
            1400,
            4000,
            7 * GIB,
            16 * GIB,
            0,
            now - 40 * DAY,
        ),
    );
    push_rec(
        &mut r,
        make_node(
            &cid,
            n2,
            "stg-node-2",
            "europe-west1-c",
            "default-pool",
            "e2-standard-4",
            "Ready",
            HealthLevel::Healthy,
            1650,
            4000,
            8 * GIB,
            16 * GIB,
            0,
            now - 40 * DAY,
        ),
    );

    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                ResourceKindRef::deployment(),
                Some("payments"),
                "checkout-api",
                "stg-dep-co",
            ),
            resource_version: "200".to_owned(),
            created_at_epoch_ms: now - 14 * DAY,
            labels: labels(&[("app", "checkout-api")]),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((2, 2)),
            extra_columns: extra(&[("REPLICAS", "2/2")]),
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": { "name": "checkout-api", "namespace": "payments", "uid": "stg-dep-co" },
                "spec": {
                    "replicas": 2,
                    "selector": { "matchLabels": { "app": "checkout-api" } },
                    "template": {
                        "metadata": { "labels": { "app": "checkout-api" } },
                        "spec": {
                            "serviceAccountName": "checkout-api-sa",
                            "containers": [{
                                "name": "checkout-api",
                                "image": "ghcr.io/clustivo/checkout-api:v4.20.0-rc2",
                                "resources": {
                                    "requests": { "cpu": "200m", "memory": "256Mi" },
                                    "limits": { "cpu": "500m", "memory": "512Mi" }
                                }
                            }]
                        }
                    }
                },
                "status": { "readyReplicas": 2, "replicas": 2 }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                ResourceKindRef::deployment(),
                Some("default"),
                "web-frontend",
                "stg-dep-web",
            ),
            resource_version: "201".to_owned(),
            created_at_epoch_ms: now - 14 * DAY,
            labels: labels(&[("app", "web-frontend")]),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Warning,
            ready_ratio: Some((1, 2)),
            ..ResourceRecord::default()
        },
    );

    for (ns, name, uid, app, node, ip, phase, health, restarts) in [
        (
            "payments",
            "checkout-api-stg-1",
            "stg-pod-1",
            "checkout-api",
            n1,
            "10.12.1.10",
            "Running",
            HealthLevel::Healthy,
            0,
        ),
        (
            "payments",
            "checkout-api-stg-2",
            "stg-pod-2",
            "checkout-api",
            n2,
            "10.12.2.11",
            "Running",
            HealthLevel::Healthy,
            0,
        ),
        (
            "default",
            "web-frontend-stg-1",
            "stg-pod-3",
            "web-frontend",
            n1,
            "10.12.1.20",
            "Running",
            HealthLevel::Healthy,
            0,
        ),
        (
            "default",
            "web-frontend-stg-2",
            "stg-pod-4",
            "web-frontend",
            n2,
            "10.12.2.21",
            "CrashLoopBackOff",
            HealthLevel::Warning,
            4,
        ),
        (
            "kube-system",
            "kube-dns-stg-1",
            "stg-pod-5",
            "kube-dns",
            n1,
            "10.12.1.2",
            "Running",
            HealthLevel::Healthy,
            0,
        ),
        (
            "kube-system",
            "kube-dns-stg-2",
            "stg-pod-6",
            "kube-dns",
            n2,
            "10.12.2.2",
            "Running",
            HealthLevel::Healthy,
            0,
        ),
        (
            "default",
            "canary-smoke-1",
            "stg-pod-7",
            "canary-smoke",
            n1,
            "10.12.1.33",
            "Succeeded",
            HealthLevel::Healthy,
            0,
        ),
        (
            "payments",
            "redis-cache-0",
            "stg-pod-8",
            "redis-cache",
            n2,
            "10.12.2.40",
            "Running",
            HealthLevel::Healthy,
            0,
        ),
    ] {
        push_rec(
            &mut r,
            make_pod(
                &cid,
                ns,
                name,
                uid,
                None,
                app,
                node,
                ip,
                phase,
                health,
                (u32::from(health == HealthLevel::Healthy), 1),
                restarts,
                120,
                200,
                1000,
                200 * MIB,
                256 * MIB,
                GIB,
                now - 4 * DAY,
                &[],
            ),
        );
    }

    let sec_uid = ResourceUid::from("stg-sec-stripe");
    secret_raw_data.insert(
        sec_uid.clone(),
        BTreeMap::from([(
            "STRIPE_API_KEY".to_owned(),
            b64_encode(b"sk_test_mock_clustivo_staging"),
        )]),
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "Secret",
                    "secrets",
                    true,
                    &["sec"],
                    ResourceCategory::Config,
                ),
                Some("payments"),
                "stripe-credentials",
                sec_uid.as_str(),
            ),
            resource_version: "220".to_owned(),
            created_at_epoch_ms: now - 14 * DAY,
            status_phase: "Opaque".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(
                json!({ "apiVersion": "v1", "kind": "Secret", "metadata": { "name": "stripe-credentials", "namespace": "payments" }, "data": { "STRIPE_API_KEY": "[REDACTED]" } }),
            )),
            ..ResourceRecord::default()
        },
    );

    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                ResourceKindRef::service(),
                Some("payments"),
                "checkout-svc",
                "stg-svc-co",
            ),
            resource_version: "230".to_owned(),
            created_at_epoch_ms: now - 14 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            extra_columns: extra(&[
                ("TYPE", "ClusterIP"),
                ("PORTS", "8080/TCP"),
                ("ENDPOINTS", "2/2"),
            ]),
            ..ResourceRecord::default()
        },
    );

    // Seeded orphaned ConfigMap, unused PVC, kept ConfigMap, and StorageClass for staging F-20 tests
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "ConfigMap",
                    "configmaps",
                    true,
                    &["cm"],
                    ResourceCategory::Config,
                ),
                Some("default"),
                "legacy-feature-flags",
                "stg-cm-orphan-1",
            ),
            resource_version: "231".to_owned(),
            created_at_epoch_ms: now - 12 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "legacy-feature-flags", "namespace": "default", "uid": "stg-cm-orphan-1" },
                "data": { "ENABLE_V1": "false" }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "ConfigMap",
                    "configmaps",
                    true,
                    &["cm"],
                    ResourceCategory::Config,
                ),
                Some("default"),
                "preserved-defaults",
                "stg-cm-kept-1",
            ),
            resource_version: "232".to_owned(),
            created_at_epoch_ms: now - 12 * DAY,
            annotations: labels(&[("kor/used", "true")]),
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "preserved-defaults",
                    "namespace": "default",
                    "uid": "stg-cm-kept-1",
                    "annotations": { "kor/used": "true" }
                },
                "data": { "KEEP": "true" }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "PersistentVolumeClaim",
                    "persistentvolumeclaims",
                    true,
                    &["pvc"],
                    ResourceCategory::Storage,
                ),
                Some("payments"),
                "stale-cache-pvc",
                "stg-pvc-orphan-1",
            ),
            resource_version: "233".to_owned(),
            created_at_epoch_ms: now - 9 * DAY,
            status_phase: "Bound".to_owned(),
            health: HealthLevel::Warning,
            extra_columns: extra(&[
                ("CAPACITY", "20Gi"),
                ("STORAGECLASS", "standard-rwo"),
                ("ACCESS", "RWO"),
            ]),
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": { "name": "stale-cache-pvc", "namespace": "payments", "uid": "stg-pvc-orphan-1" },
                "spec": {
                    "storageClassName": "standard-rwo",
                    "accessModes": ["ReadWriteOnce"],
                    "resources": { "requests": { "storage": "20Gi" } }
                },
                "status": {
                    "phase": "Bound",
                    "capacity": { "storage": "20Gi" }
                }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "storage.k8s.io",
                    "v1",
                    "StorageClass",
                    "storageclasses",
                    false,
                    &["sc"],
                    ResourceCategory::Storage,
                ),
                None,
                "standard-rwo",
                "stg-sc-std",
            ),
            resource_version: "234".to_owned(),
            created_at_epoch_ms: now - 40 * DAY,
            status_phase: "Default".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": { "name": "standard-rwo", "uid": "stg-sc-std" },
                "provisioner": "pd.csi.storage.gke.io",
                "allowVolumeExpansion": true
            }))),
            ..ResourceRecord::default()
        },
    );

    let mut helm_revisions = BTreeMap::new();
    for rev in 1..=2_u32 {
        helm_revisions.insert(
            ("payments".to_owned(), "checkout-api".to_owned(), rev),
            HelmReleaseDetail {
                summary: HelmReleaseSummary {
                    cluster_id: cid.clone(),
                    namespace: "payments".to_owned(),
                    name: "checkout-api".to_owned(),
                    revision: rev,
                    status: if rev == 2 { "deployed" } else { "superseded" }.to_owned(),
                    chart_name: "checkout-api".to_owned(),
                    chart_version: format!("2.{rev}.0-rc1"),
                    app_version: format!("v4.20.0-rc{rev}"),
                    updated_epoch_ms: now - i64::from(3 - rev) * DAY,
                    storage_driver: HelmStorageDriver::Secret,
                },
                user_values_yaml: format!("replicaCount: 2\nimage:\n  tag: v4.20.0-rc{rev}\n"),
                manifest_yaml: format!("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\nspec:\n  replicas: 2\n  tag: v4.20.0-rc{rev}\n"),
                available_revisions: vec![1, 2],
                ..HelmReleaseDetail::default()
            },
        );
    }

    let mut discovered_kinds = standard_kinds();
    seed_lens_2026_ecosystem(
        &cid,
        &mut r,
        &mut discovered_kinds,
        &mut namespaces,
        now,
        false,
    );

    MockClusterState {
        catalog: ClusterCatalogEntry {
            cluster_id: cid.clone(),
            context_name: STAGING_CLUSTER_ID.to_owned(),
            cluster_name: "gke_clustivo_europe-west1_staging".to_owned(),
            display_name: "Staging EU-West (GKE)".to_owned(),
            server_url: "https://staging-eu-west.gke.clustivo.example".to_owned(),
            kubeconfig_path: "~/.kube/config".to_owned(),
            default_namespace: Some("default".to_owned()),
            auth_provider: Some("gke-gcloud-auth-plugin".to_owned()),
            insecure_skip_tls_verify: false,
            connection_state: ClusterConnectionState::Connected,
            server_version: Some("v1.32.2-gke.1100".to_owned()),
            read_only: false,
            is_current_context: false,
        },
        namespaces,
        discovered_kinds,
        resources: r,
        secret_raw_data,
        control_plane: ControlPlaneHealth {
            api_server_url: "https://staging-eu-west.gke.clustivo.example".to_owned(),
            version: "v1.32.2-gke.1100".to_owned(),
            livez_ok: true,
            readyz_ok: true,
            livez_state: None,
            readyz_state: None,
            failing_checks: Vec::new(),
            components: vec![
                ControlPlaneComponent {
                    name: "apiserver".to_owned(),
                    status: ControlPlaneComponentStatus::Healthy,
                    detail: Some("livez + readyz OK".to_owned()),
                },
                ControlPlaneComponent {
                    name: "etcd".to_owned(),
                    status: ControlPlaneComponentStatus::NotVisible,
                    detail: Some("Managed by GKE".to_owned()),
                },
                ControlPlaneComponent {
                    name: "kube-dns".to_owned(),
                    status: ControlPlaneComponentStatus::Healthy,
                    detail: Some("2/2 pods ready".to_owned()),
                },
            ],
        },
        rbac_summary: RbacEffectiveSummary {
            is_cluster_admin: true,
            can_list_namespaces: true,
            can_read_secrets: true,
            can_exec_pods: true,
            can_port_forward: true,
            can_mutate_workloads: true,
            checked_namespace: None,
            denied_resources: Vec::new(),
        },
        rbac_tree: RbacSubjectTree {
            cluster_id: cid.clone(),
            subjects: Vec::new(),
        },
        helm_revisions,
        metrics: build_metrics_series(now, 3_050.0, 15.0 * GIB as f64),
        sanitizer: SanitizerReport {
            cluster_id: cid.clone(),
            score: 88,
            grade: 'B',
            category_scores: BTreeMap::from([
                ("Workloads".to_owned(), 86),
                ("Security".to_owned(), 91),
            ]),
            findings: vec![SanitizerFinding {
                rule_id: "CLV-101".to_owned(),
                category: "Workloads".to_owned(),
                severity: SanitizerSeverity::Warn,
                target: key_for(
                    &cid,
                    ResourceKindRef::pod(),
                    Some("default"),
                    "web-frontend-stg-2",
                    "stg-pod-4",
                ),
                message: "Pod restarted 4 times in staging".to_owned(),
                remediation: "Check staging logs before promoting release.".to_owned(),
            }],
            suppressed_count: 0,
            scanned_at_epoch_ms: now,
        },
        reachability: BTreeMap::new(),
        capacity: vec![CapacityRow {
            id: "cap-stg".to_owned(),
            parent_id: None,
            cluster_id: cid,
            level: CapacityRowLevel::Cluster,
            depth: 0,
            name: STAGING_CLUSTER_ID.to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(8_000),
            cpu_request_m: 3_200,
            cpu_limit_m: 7_000,
            cpu_usage_m: Some(3_050),
            mem_allocatable_bytes: Some(32 * GIB),
            mem_request_bytes: 12 * GIB,
            mem_limit_bytes: 20 * GIB,
            mem_usage_bytes: Some(15 * GIB),
            pod_count: 8,
            pod_capacity: Some(64),
            gpu_count: None,
            overprovisioned_warning: false,
            oom_risk_warning: false,
        }],
    }
}

fn build_dev_cluster(now: i64) -> MockClusterState {
    let cid = ClusterId::from(DEV_CLUSTER_ID);
    let namespaces = vec![
        "default".to_owned(),
        "sandbox".to_owned(),
        "kube-system".to_owned(),
    ];
    let mut r = BTreeMap::new();
    let mut secret_raw_data = BTreeMap::new();

    for (i, ns) in namespaces.iter().enumerate() {
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(
                    &cid,
                    kind(
                        "",
                        "v1",
                        "Namespace",
                        "namespaces",
                        false,
                        &["ns"],
                        ResourceCategory::Cluster,
                    ),
                    None,
                    ns,
                    &format!("dev-ns-{i}"),
                ),
                resource_version: "10".to_owned(),
                created_at_epoch_ms: now - 7 * DAY,
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                ..ResourceRecord::default()
            },
        );
    }

    let n1 = "k3d-dev-server-0";
    push_rec(
        &mut r,
        make_node(
            &cid,
            n1,
            "dev-node-1",
            "local",
            "k3d-server",
            "local-vm",
            "Ready",
            HealthLevel::Healthy,
            650,
            4000,
            3 * GIB,
            8 * GIB,
            0,
            now - 7 * DAY,
        ),
    );

    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                ResourceKindRef::deployment(),
                Some("default"),
                "demo-api",
                "dev-dep-api",
            ),
            resource_version: "20".to_owned(),
            created_at_epoch_ms: now - 3 * DAY,
            labels: labels(&[("app", "demo-api")]),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((2, 2)),
            extra_columns: extra(&[("REPLICAS", "2/2")]),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                ResourceKindRef::deployment(),
                Some("payments"),
                "checkout-api",
                "dev-dep-co",
            ),
            resource_version: "22".to_owned(),
            created_at_epoch_ms: now - 2 * DAY,
            labels: labels(&[("app", "checkout-api")]),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((1, 1)),
            extra_columns: extra(&[("REPLICAS", "1/1")]),
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": { "name": "checkout-api", "namespace": "payments", "uid": "dev-dep-co" },
                "spec": {
                    "replicas": 1,
                    "selector": { "matchLabels": { "app": "checkout-api" } },
                    "template": {
                        "metadata": { "labels": { "app": "checkout-api" } },
                        "spec": {
                            "serviceAccountName": "checkout-api-sa",
                            "containers": [{
                                "name": "checkout-api",
                                "image": "ghcr.io/clustivo/checkout-api:v4.20.0-dev",
                                "resources": {
                                    "requests": { "cpu": "100m", "memory": "128Mi" },
                                    "limits": { "cpu": "250m", "memory": "256Mi" }
                                }
                            }]
                        }
                    }
                },
                "status": { "readyReplicas": 1, "replicas": 1 }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                ResourceKindRef::deployment(),
                Some("sandbox"),
                "echo-svc",
                "dev-dep-echo",
            ),
            resource_version: "21".to_owned(),
            created_at_epoch_ms: now - DAY,
            labels: labels(&[("app", "echo-svc")]),
            status_phase: "Running".to_owned(),
            health: HealthLevel::Healthy,
            ready_ratio: Some((1, 1)),
            extra_columns: extra(&[("REPLICAS", "1/1")]),
            ..ResourceRecord::default()
        },
    );

    for (ns, name, uid, app, ip) in [
        (
            "default",
            "demo-api-dev-1",
            "dev-pod-1",
            "demo-api",
            "10.42.0.10",
        ),
        (
            "default",
            "demo-api-dev-2",
            "dev-pod-2",
            "demo-api",
            "10.42.0.11",
        ),
        (
            "sandbox",
            "echo-svc-dev-1",
            "dev-pod-3",
            "echo-svc",
            "10.42.0.20",
        ),
        (
            "kube-system",
            "coredns-dev-1",
            "dev-pod-4",
            "coredns",
            "10.42.0.2",
        ),
        (
            "kube-system",
            "traefik-dev-1",
            "dev-pod-5",
            "traefik",
            "10.42.0.3",
        ),
        (
            "kube-system",
            "metrics-server-dev-1",
            "dev-pod-6",
            "metrics-server",
            "10.42.0.4",
        ),
    ] {
        push_rec(
            &mut r,
            make_pod(
                &cid,
                ns,
                name,
                uid,
                None,
                app,
                n1,
                ip,
                "Running",
                HealthLevel::Healthy,
                (1, 1),
                0,
                50,
                100,
                500,
                96 * MIB,
                128 * MIB,
                512 * MIB,
                now - 2 * DAY,
                &[],
            ),
        );
    }

    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                ResourceKindRef::service(),
                Some("default"),
                "demo-api",
                "dev-svc-api",
            ),
            resource_version: "30".to_owned(),
            created_at_epoch_ms: now - 3 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            extra_columns: extra(&[
                ("TYPE", "ClusterIP"),
                ("PORTS", "8080/TCP"),
                ("ENDPOINTS", "2/2"),
            ]),
            ..ResourceRecord::default()
        },
    );

    let dev_stripe_uid = ResourceUid::from("dev-sec-stripe");
    secret_raw_data.insert(
        dev_stripe_uid.clone(),
        BTreeMap::from([
            (
                "STRIPE_API_KEY".to_owned(),
                b64_encode(b"sk_test_dev_local"),
            ),
            ("DEV_DEBUG_FLAG".to_owned(), b64_encode(b"true")),
        ]),
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "Secret",
                    "secrets",
                    true,
                    &["sec"],
                    ResourceCategory::Config,
                ),
                Some("payments"),
                "stripe-credentials",
                dev_stripe_uid.as_str(),
            ),
            resource_version: "33".to_owned(),
            created_at_epoch_ms: now - 2 * DAY,
            status_phase: "Opaque".to_owned(),
            health: HealthLevel::Healthy,
            extra_columns: extra(&[("TYPE", "Opaque"), ("KEYS", "2")]),
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "type": "Opaque",
                "metadata": { "name": "stripe-credentials", "namespace": "payments", "uid": "dev-sec-stripe" },
                "data": {
                    "DEV_DEBUG_FLAG": "[REDACTED]",
                    "STRIPE_API_KEY": "[REDACTED]"
                }
            }))),
            ..ResourceRecord::default()
        },
    );

    let sec_uid = ResourceUid::from("dev-sec-demo");
    secret_raw_data.insert(
        sec_uid.clone(),
        BTreeMap::from([("DEV_TOKEN".to_owned(), b64_encode(b"dev-local-token-1234"))]),
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "Secret",
                    "secrets",
                    true,
                    &["sec"],
                    ResourceCategory::Config,
                ),
                Some("default"),
                "demo-secret",
                sec_uid.as_str(),
            ),
            resource_version: "31".to_owned(),
            created_at_epoch_ms: now - 3 * DAY,
            status_phase: "Opaque".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(
                json!({ "apiVersion": "v1", "kind": "Secret", "metadata": { "name": "demo-secret", "namespace": "default" }, "data": { "DEV_TOKEN": "[REDACTED]" } }),
            )),
            ..ResourceRecord::default()
        },
    );

    // Seeded orphaned ConfigMap, unused PVC, and kor/used kept ConfigMap for dev F-20 tests
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "ConfigMap",
                    "configmaps",
                    true,
                    &["cm"],
                    ResourceCategory::Config,
                ),
                Some("sandbox"),
                "unused-sandbox-config",
                "dev-cm-orphan-1",
            ),
            resource_version: "32".to_owned(),
            created_at_epoch_ms: now - 2 * DAY,
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": "unused-sandbox-config", "namespace": "sandbox", "uid": "dev-cm-orphan-1" },
                "data": { "DEBUG": "true" }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "ConfigMap",
                    "configmaps",
                    true,
                    &["cm"],
                    ResourceCategory::Config,
                ),
                Some("default"),
                "kept-dev-defaults",
                "dev-cm-kept-1",
            ),
            resource_version: "33".to_owned(),
            created_at_epoch_ms: now - 2 * DAY,
            annotations: labels(&[("kor/used", "true")]),
            status_phase: "Active".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "kept-dev-defaults",
                    "namespace": "default",
                    "uid": "dev-cm-kept-1",
                    "annotations": { "kor/used": "true" }
                },
                "data": { "KEEP": "true" }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "",
                    "v1",
                    "PersistentVolumeClaim",
                    "persistentvolumeclaims",
                    true,
                    &["pvc"],
                    ResourceCategory::Storage,
                ),
                Some("sandbox"),
                "dev-scratch-pvc",
                "dev-pvc-orphan-1",
            ),
            resource_version: "34".to_owned(),
            created_at_epoch_ms: now - 2 * DAY,
            status_phase: "Bound".to_owned(),
            health: HealthLevel::Healthy,
            extra_columns: extra(&[
                ("CAPACITY", "10Gi"),
                ("STORAGECLASS", "local-path"),
                ("ACCESS", "RWO"),
            ]),
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": { "name": "dev-scratch-pvc", "namespace": "sandbox", "uid": "dev-pvc-orphan-1" },
                "spec": {
                    "storageClassName": "local-path",
                    "accessModes": ["ReadWriteOnce"],
                    "resources": { "requests": { "storage": "10Gi" } }
                },
                "status": {
                    "phase": "Bound",
                    "capacity": { "storage": "10Gi" }
                }
            }))),
            ..ResourceRecord::default()
        },
    );
    push_rec(
        &mut r,
        ResourceRecord {
            key: key_for(
                &cid,
                kind(
                    "storage.k8s.io",
                    "v1",
                    "StorageClass",
                    "storageclasses",
                    false,
                    &["sc"],
                    ResourceCategory::Storage,
                ),
                None,
                "local-path",
                "dev-sc-local",
            ),
            resource_version: "35".to_owned(),
            created_at_epoch_ms: now - 7 * DAY,
            status_phase: "Default".to_owned(),
            health: HealthLevel::Healthy,
            summary_json: Some(std::sync::Arc::new(json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": { "name": "local-path", "uid": "dev-sc-local" },
                "provisioner": "rancher.io/local-path",
                "allowVolumeExpansion": true
            }))),
            ..ResourceRecord::default()
        },
    );

    let mut helm_revisions = BTreeMap::new();
    helm_revisions.insert(
        ("default".to_owned(), "demo-api".to_owned(), 1),
        HelmReleaseDetail {
            summary: HelmReleaseSummary {
                cluster_id: cid.clone(),
                namespace: "default".to_owned(),
                name: "demo-api".to_owned(),
                revision: 1,
                status: "deployed".to_owned(),
                chart_name: "demo-api".to_owned(),
                chart_version: "0.4.0".to_owned(),
                app_version: "dev".to_owned(),
                updated_epoch_ms: now - DAY,
                storage_driver: HelmStorageDriver::ConfigMap,
            },
            user_values_yaml: "replicaCount: 2\n".to_owned(),
            manifest_yaml: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo-api\n"
                .to_owned(),
            available_revisions: vec![1],
            ..HelmReleaseDetail::default()
        },
    );

    MockClusterState {
        catalog: ClusterCatalogEntry {
            cluster_id: cid.clone(),
            context_name: DEV_CLUSTER_ID.to_owned(),
            cluster_name: "k3d-dev".to_owned(),
            display_name: "Local k3d Dev".to_owned(),
            server_url: "https://127.0.0.1:6443".to_owned(),
            kubeconfig_path: "~/.kube/config".to_owned(),
            default_namespace: Some("default".to_owned()),
            auth_provider: None,
            insecure_skip_tls_verify: true,
            connection_state: ClusterConnectionState::Connected,
            server_version: Some("v1.32.1+k3s1".to_owned()),
            read_only: false,
            is_current_context: false,
        },
        namespaces,
        // Minimal dev cluster intentionally excludes ecosystem CRDs so conditional sidebar hiding works.
        discovered_kinds: standard_kinds()
            .into_iter()
            .filter(|k| k.group != "argoproj.io")
            .collect(),
        resources: r,
        secret_raw_data,
        control_plane: ControlPlaneHealth {
            api_server_url: "https://127.0.0.1:6443".to_owned(),
            version: "v1.32.1+k3s1".to_owned(),
            livez_ok: true,
            readyz_ok: true,
            livez_state: None,
            readyz_state: None,
            failing_checks: Vec::new(),
            components: vec![
                ControlPlaneComponent {
                    name: "apiserver".to_owned(),
                    status: ControlPlaneComponentStatus::Healthy,
                    detail: Some("livez + readyz OK (2ms)".to_owned()),
                },
                ControlPlaneComponent {
                    name: "etcd".to_owned(),
                    status: ControlPlaneComponentStatus::Healthy,
                    detail: Some("kine/sqlite healthy".to_owned()),
                },
                ControlPlaneComponent {
                    name: "kube-scheduler".to_owned(),
                    status: ControlPlaneComponentStatus::Healthy,
                    detail: Some("leader elected".to_owned()),
                },
                ControlPlaneComponent {
                    name: "kube-controller-manager".to_owned(),
                    status: ControlPlaneComponentStatus::Healthy,
                    detail: Some("leader elected".to_owned()),
                },
                ControlPlaneComponent {
                    name: "coredns".to_owned(),
                    status: ControlPlaneComponentStatus::Healthy,
                    detail: Some("1/1 pods ready".to_owned()),
                },
            ],
        },
        rbac_summary: RbacEffectiveSummary {
            is_cluster_admin: true,
            can_list_namespaces: true,
            can_read_secrets: true,
            can_exec_pods: true,
            can_port_forward: true,
            can_mutate_workloads: true,
            checked_namespace: None,
            denied_resources: Vec::new(),
        },
        rbac_tree: RbacSubjectTree {
            cluster_id: cid.clone(),
            subjects: Vec::new(),
        },
        helm_revisions,
        metrics: build_metrics_series(now, 650.0, 3.0 * GIB as f64),
        sanitizer: SanitizerReport {
            cluster_id: cid.clone(),
            score: 94,
            grade: 'A',
            category_scores: BTreeMap::from([
                ("Workloads".to_owned(), 96),
                ("Security".to_owned(), 92),
            ]),
            findings: Vec::new(),
            suppressed_count: 0,
            scanned_at_epoch_ms: now,
        },
        reachability: BTreeMap::new(),
        capacity: vec![CapacityRow {
            id: "cap-dev".to_owned(),
            parent_id: None,
            cluster_id: cid,
            level: CapacityRowLevel::Cluster,
            depth: 0,
            name: DEV_CLUSTER_ID.to_owned(),
            namespace: None,
            cpu_allocatable_m: Some(4_000),
            cpu_request_m: 600,
            cpu_limit_m: 3_000,
            cpu_usage_m: Some(650),
            mem_allocatable_bytes: Some(8 * GIB),
            mem_request_bytes: GIB,
            mem_limit_bytes: 3 * GIB,
            mem_usage_bytes: Some(3 * GIB),
            pod_count: 6,
            pod_capacity: Some(32),
            gpu_count: None,
            overprovisioned_warning: false,
            oom_risk_warning: false,
        }],
    }
}

fn build_metrics_series(now: i64, cpu_base: f64, mem_base: f64) -> Vec<MetricsSeries> {
    let mut cpu_pts = Vec::with_capacity(24);
    let mut mem_pts = Vec::with_capacity(24);
    for idx in 0..24_i64 {
        let ts = now - (23 - idx) * 5 * MIN;
        let wave = ((idx as f64) * 0.45).sin();
        cpu_pts.push(MetricPoint {
            timestamp_epoch_ms: ts,
            value: (cpu_base * (0.88 + 0.14 * wave)).max(50.0),
        });
        mem_pts.push(MetricPoint {
            timestamp_epoch_ms: ts,
            value: (mem_base * (0.94 + 0.06 * wave)).max(1024.0),
        });
    }
    vec![
        MetricsSeries {
            id: "cluster-cpu".to_owned(),
            label: "Cluster CPU Usage".to_owned(),
            unit: MetricUnit::Millicores,
            source: MetricsSourceKind::MetricsServer,
            points: cpu_pts,
        },
        MetricsSeries {
            id: "cluster-mem".to_owned(),
            label: "Cluster Memory Usage".to_owned(),
            unit: MetricUnit::Bytes,
            source: MetricsSourceKind::MetricsServer,
            points: mem_pts,
        },
    ]
}

// ============================================================================
// F-20 & F-23 Rich Deterministic Offline Seed Builders
// ============================================================================

/// Deterministic encrypted team sync spaces seeded for offline `--demo` & layout audits (`F-23.1`).
#[must_use]
pub(crate) fn seed_mock_team_sync_spaces(now_epoch_ms: i64) -> Vec<TeamSyncSpaceSummary> {
    vec![
        TeamSyncSpaceSummary {
            space_id: "platform-sre".to_owned(),
            space_name: "Platform SRE Core".to_owned(),
            local_revision: 4,
            remote_revision: 4,
            remote_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
                .to_owned(),
            updated_at_epoch_ms: now_epoch_ms.saturating_sub(15 * MIN),
            has_conflict: false,
            diff_summary: vec!["In sync with encrypted bundle rev 4".to_owned()],
        },
        TeamSyncSpaceSummary {
            space_id: "payments-oncall".to_owned(),
            space_name: "Payments On-Call Views".to_owned(),
            local_revision: 2,
            remote_revision: 3,
            remote_sha256: "f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba9876543210fedcba9876543210"
                .to_owned(),
            updated_at_epoch_ms: now_epoch_ms.saturating_sub(4 * MIN),
            has_conflict: true,
            diff_summary: vec![
                "aliases (+2 added on remote)".to_owned(),
                "promql_snippets (1 updated)".to_owned(),
            ],
        },
    ]
}

/// Deterministic built-in valid ABI v1 WASM extensions seeded for offline mock mode (`F-23.10`).
#[must_use]
pub(crate) fn seed_mock_wasm_extensions() -> Vec<WasmExtensionSummary> {
    vec![
        WasmExtensionSummary {
            id: "pod-slo-columns".to_owned(),
            name: "Pod SLO Burn-Rate Columns".to_owned(),
            version: "1.2.0".to_owned(),
            abi_version: CLUSTIVO_WASM_ABI_VERSION,
            description: "Adds read-only SLO error-budget burn-rate columns to Pod tables."
                .to_owned(),
            author: Some("Clustivo Community".to_owned()),
            capabilities: vec!["read_resources".to_owned(), "custom_column".to_owned()],
            entrypoint_wasm: "pod_slo_columns.wasm".to_owned(),
            wasm_bytes: 48_128,
            valid: true,
            error: None,
            sha256_hex: "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001"
                .to_owned(),
            enabled: true,
            signature_verified: true,
            has_abi_v1_descriptor: true,
        },
        WasmExtensionSummary {
            id: "cost-efficiency-rules".to_owned(),
            name: "FinOps Efficiency Sanitizer".to_owned(),
            version: "0.9.4".to_owned(),
            abi_version: CLUSTIVO_WASM_ABI_VERSION,
            description:
                "Flags overprovisioned GPU/memory requests inside the local Cluster Sanitizer."
                    .to_owned(),
            author: Some("Clustivo Community".to_owned()),
            capabilities: vec![
                "read_resources".to_owned(),
                "read_metrics".to_owned(),
                "sanitizer_rule".to_owned(),
            ],
            entrypoint_wasm: "cost_rules.wasm".to_owned(),
            wasm_bytes: 61_440,
            valid: true,
            error: None,
            sha256_hex: "aaaa22223333444455556666777788889999aaaabbbbccccddddeeeeffff0002"
                .to_owned(),
            enabled: true,
            signature_verified: true,
            has_abi_v1_descriptor: true,
        },
    ]
}

/// Deterministic Kyverno / Trivy / Gatekeeper policy report findings (`F-20.3`).
#[must_use]
pub(crate) fn seed_mock_policy_reports(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> PolicyReportSummary {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let mut findings = vec![
        PolicyReportFinding {
            report_name: "polr-ns-payments".to_owned(),
            policy: "disallow-privileged-containers".to_owned(),
            rule: "privileged-containers".to_owned(),
            source: "kyverno".to_owned(),
            category: "Pod Security Standards (Baseline)".to_owned(),
            severity: SecuritySeverity::High,
            result: PolicyReportResult::Fail,
            message:
                "Container `checkout-api` must set securityContext.allowPrivilegeEscalation=false"
                    .to_owned(),
            target: Some(key_for(
                cluster_id,
                ResourceKindRef::deployment(),
                Some("payments"),
                "checkout-api",
                "prod-dep-checkout",
            )),
            timestamp_epoch_ms: Some(now_epoch_ms.saturating_sub(12 * MIN)),
        },
        PolicyReportFinding {
            report_name: "polr-ns-payments".to_owned(),
            policy: "require-run-as-nonroot".to_owned(),
            rule: "run-as-non-root".to_owned(),
            source: "kyverno".to_owned(),
            category: "Pod Security Standards (Restricted)".to_owned(),
            severity: SecuritySeverity::Low,
            result: PolicyReportResult::Pass,
            message: "All containers enforce runAsNonRoot: true".to_owned(),
            target: Some(key_for(
                cluster_id,
                ResourceKindRef::deployment(),
                Some("payments"),
                "billing-worker",
                "prod-dep-billing",
            )),
            timestamp_epoch_ms: Some(now_epoch_ms.saturating_sub(18 * MIN)),
        },
        PolicyReportFinding {
            report_name: "trivy-config-audit-default".to_owned(),
            policy: "KSV014".to_owned(),
            rule: "root-file-system-not-read-only".to_owned(),
            source: "trivy".to_owned(),
            category: "Kubernetes Security Checklist".to_owned(),
            severity: SecuritySeverity::Medium,
            result: PolicyReportResult::Warn,
            message: "Container `web-frontend` should mount root filesystem as read-only"
                .to_owned(),
            target: Some(key_for(
                cluster_id,
                ResourceKindRef::deployment(),
                Some("default"),
                "web-frontend",
                "prod-dep-web",
            )),
            timestamp_epoch_ms: Some(now_epoch_ms.saturating_sub(25 * MIN)),
        },
        PolicyReportFinding {
            report_name: "gatekeeper-k8srequiredlabels".to_owned(),
            policy: "K8sRequiredLabels".to_owned(),
            rule: "must-have-owner-label".to_owned(),
            source: "gatekeeper".to_owned(),
            category: "Governance".to_owned(),
            severity: SecuritySeverity::Medium,
            result: PolicyReportResult::Fail,
            message: "Deployment `default/search-indexer` missing required label `team/owner`"
                .to_owned(),
            target: Some(key_for(
                cluster_id,
                ResourceKindRef::deployment(),
                Some("default"),
                "search-indexer",
                "prod-dep-search",
            )),
            timestamp_epoch_ms: Some(now_epoch_ms.saturating_sub(30 * MIN)),
        },
        PolicyReportFinding {
            report_name: "cpolr-cluster-baseline".to_owned(),
            policy: "restrict-host-namespaces".to_owned(),
            rule: "host-namespaces".to_owned(),
            source: "kyverno".to_owned(),
            category: "Pod Security Standards (Baseline)".to_owned(),
            severity: SecuritySeverity::Low,
            result: PolicyReportResult::Pass,
            message: "Cluster workloads do not share host PID, IPC, or Network namespaces"
                .to_owned(),
            target: None,
            timestamp_epoch_ms: Some(now_epoch_ms.saturating_sub(45 * MIN)),
        },
    ];

    if let Some(ns) = ns_filter {
        findings.retain(|f| {
            f.target
                .as_ref()
                .and_then(|k| k.namespace.as_deref())
                .is_none_or(|target_ns| target_ns == ns)
        });
    }

    let mut pass_count = 0_usize;
    let mut fail_count = 0_usize;
    let mut warn_count = 0_usize;
    let mut error_count = 0_usize;
    let mut skip_count = 0_usize;
    for f in &findings {
        match f.result {
            PolicyReportResult::Pass => pass_count += 1,
            PolicyReportResult::Fail => fail_count += 1,
            PolicyReportResult::Warn => warn_count += 1,
            PolicyReportResult::Error => error_count += 1,
            PolicyReportResult::Skip => skip_count += 1,
        }
    }

    PolicyReportSummary {
        cluster_id: cluster_id.clone(),
        pass_count,
        fail_count,
        warn_count,
        error_count,
        skip_count,
        findings,
        detected_sources: vec![
            "kyverno".to_owned(),
            "trivy".to_owned(),
            "gatekeeper".to_owned(),
        ],
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

/// Deterministic Falco & Tetragon runtime security alerts seeded per mock cluster (`F-23.8`).
///
/// Targets live seeded pods (e.g. `payments/checkout-api-7f9b8c-c3`) so `AnalyzeAttackPaths`
/// surfaces genuine `AttackPathRiskTag::ActiveRuntimeAlert` score boosts offline.
#[must_use]
pub(crate) fn seed_mock_runtime_alerts(
    now_epoch_ms: i64,
) -> BTreeMap<ClusterId, Vec<RuntimeSecurityAlert>> {
    let mut by_cluster = BTreeMap::new();

    let prod_id = ClusterId::from(PROD_CLUSTER_ID);
    by_cluster.insert(
        prod_id.clone(),
        vec![
            RuntimeSecurityAlert {
                id: "falco-prod-shell-1".to_owned(),
                cluster_id: prod_id.clone(),
                source: RuntimeSecuritySource::FalcoPodLogs,
                category: RuntimeAlertCategory::UnexpectedShell,
                severity: SecuritySeverity::Critical,
                rule_name: "Terminal shell in container".to_owned(),
                message: "A shell `/bin/sh` was spawned in container `checkout-api` (pod `payments/checkout-api-7f9b8c-c3`, user=root)"
                    .to_owned(),
                namespace: Some("payments".to_owned()),
                pod_name: Some("checkout-api-7f9b8c-c3".to_owned()),
                container_name: Some("checkout-api".to_owned()),
                process_binary: Some("/bin/sh".to_owned()),
                action_taken: Some("Alert".to_owned()),
                timestamp_epoch_ms: now_epoch_ms.saturating_sub(4 * MIN),
                occurrence_count: 3,
            },
            RuntimeSecurityAlert {
                id: "tetragon-prod-kprobe-1".to_owned(),
                cluster_id: prod_id.clone(),
                source: RuntimeSecuritySource::TetragonPodLogs,
                category: RuntimeAlertCategory::SensitiveFileRead,
                severity: SecuritySeverity::High,
                rule_name: "block-sa-token-exfil".to_owned(),
                message: "Tetragon TracingPolicy blocked unexpected read of `/var/run/secrets/kubernetes.io/serviceaccount/token` by `/usr/bin/curl`"
                    .to_owned(),
                namespace: Some("payments".to_owned()),
                pod_name: Some("checkout-api-7f9b8c-a1".to_owned()),
                container_name: Some("checkout-api".to_owned()),
                process_binary: Some("/usr/bin/curl".to_owned()),
                action_taken: Some("Sigkill".to_owned()),
                timestamp_epoch_ms: now_epoch_ms.saturating_sub(9 * MIN),
                occurrence_count: 1,
            },
            RuntimeSecurityAlert {
                id: "falco-prod-outbound-1".to_owned(),
                cluster_id: prod_id,
                source: RuntimeSecuritySource::FalcosidekickWebhook,
                category: RuntimeAlertCategory::OutboundSuspicious,
                severity: SecuritySeverity::Medium,
                rule_name: "Unexpected outbound connection destination".to_owned(),
                message: "Outbound TCP connection to unapproved metadata endpoint 169.254.169.254:80 from `billing-worker-6c4d-x2`"
                    .to_owned(),
                namespace: Some("payments".to_owned()),
                pod_name: Some("billing-worker-6c4d-x2".to_owned()),
                container_name: Some("billing-worker".to_owned()),
                process_binary: Some("/app/worker".to_owned()),
                action_taken: Some("Alert".to_owned()),
                timestamp_epoch_ms: now_epoch_ms.saturating_sub(17 * MIN),
                occurrence_count: 2,
            },
        ],
    );

    let stg_id = ClusterId::from(STAGING_CLUSTER_ID);
    by_cluster.insert(
        stg_id.clone(),
        vec![RuntimeSecurityAlert {
            id: "falco-stg-shell-1".to_owned(),
            cluster_id: stg_id,
            source: RuntimeSecuritySource::FalcoPodLogs,
            category: RuntimeAlertCategory::UnexpectedShell,
            severity: SecuritySeverity::High,
            rule_name: "Terminal shell in container".to_owned(),
            message: "Interactive shell `/bin/bash` opened in `payments/checkout-api-stg-1`"
                .to_owned(),
            namespace: Some("payments".to_owned()),
            pod_name: Some("checkout-api-stg-1".to_owned()),
            container_name: Some("checkout-api".to_owned()),
            process_binary: Some("/bin/bash".to_owned()),
            action_taken: Some("Alert".to_owned()),
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(11 * MIN),
            occurrence_count: 1,
        }],
    );

    let dev_id = ClusterId::from(DEV_CLUSTER_ID);
    by_cluster.insert(
        dev_id.clone(),
        vec![RuntimeSecurityAlert {
            id: "tetragon-dev-exec-1".to_owned(),
            cluster_id: dev_id,
            source: RuntimeSecuritySource::TetragonPodLogs,
            category: RuntimeAlertCategory::KernelProbeEnforcement,
            severity: SecuritySeverity::Medium,
            rule_name: "dev-trace-exec".to_owned(),
            message: "Observed process execution `/bin/sh` inside `default/demo-api-dev-1`"
                .to_owned(),
            namespace: Some("default".to_owned()),
            pod_name: Some("demo-api-dev-1".to_owned()),
            container_name: Some("demo-api".to_owned()),
            process_binary: Some("/bin/sh".to_owned()),
            action_taken: Some("Alert".to_owned()),
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(6 * MIN),
            occurrence_count: 1,
        }],
    );

    by_cluster
}

/// Deterministic Tetragon `TracingPolicy` summaries seeded per mock cluster (`F-23.8`).
#[must_use]
pub(crate) fn seed_mock_tetragon_policies(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
) -> Vec<TetragonPolicySummary> {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let tp_cluster_kind = kind(
        "cilium.io",
        "v1alpha1",
        "TracingPolicy",
        "tracingpolicies",
        false,
        &["tp"],
        ResourceCategory::Custom,
    );
    let tp_ns_kind = kind(
        "cilium.io",
        "v1alpha1",
        "TracingPolicyNamespaced",
        "tracingpoliciesnamespaced",
        true,
        &["tpn"],
        ResourceCategory::Custom,
    );
    let mut policies = vec![
        TetragonPolicySummary {
            key: key_for(
                cluster_id,
                tp_cluster_kind,
                None,
                "block-sa-token-exfil",
                "mock-tp-sa-token",
            ),
            namespaced: false,
            kprobe_count: 2,
            tracepoint_count: 0,
            enforces_sigkill: true,
            hooks: vec!["security_file_open".to_owned(), "sys_execve".to_owned()],
        },
        TetragonPolicySummary {
            key: key_for(
                cluster_id,
                tp_ns_kind,
                Some("payments"),
                "payments-egress-audit",
                "mock-tpn-payments",
            ),
            namespaced: true,
            kprobe_count: 1,
            tracepoint_count: 1,
            enforces_sigkill: false,
            hooks: vec![
                "tcp_connect".to_owned(),
                "syscalls/sys_enter_connect".to_owned(),
            ],
        },
    ];
    if let Some(ns) = ns_filter {
        policies.retain(|p| !p.namespaced || p.key.namespace.as_deref() == Some(ns));
    }
    policies
}

/// Deterministic Cilium Hubble L4/L7 flows (HTTP 200/503, DNS, gRPC, Dropped L4) (`F-23.3`).
#[must_use]
pub(crate) fn seed_mock_hubble_flows(now_epoch_ms: i64) -> Vec<HubbleFlowRecord> {
    vec![
        HubbleFlowRecord {
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(15_000),
            verdict: HubbleVerdict::Forwarded,
            drop_reason: None,
            source_namespace: "ingress-nginx".to_owned(),
            source_pod: "ingress-nginx-controller-4f2".to_owned(),
            source_workload: "ingress-nginx-controller".to_owned(),
            dest_namespace: "payments".to_owned(),
            dest_pod: "checkout-api-7f9b8c-a1".to_owned(),
            dest_workload: "checkout-api".to_owned(),
            dest_port: 8080,
            protocol: HubbleL7Protocol::Http,
            l7_summary: Some("POST /v1/checkout -> 200".to_owned()),
            status_code: Some(200),
            latency_ms: Some(14.2),
            is_error: false,
        },
        HubbleFlowRecord {
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(12_000),
            verdict: HubbleVerdict::Forwarded,
            drop_reason: None,
            source_namespace: "ingress-nginx".to_owned(),
            source_pod: "ingress-nginx-controller-4f2".to_owned(),
            source_workload: "ingress-nginx-controller".to_owned(),
            dest_namespace: "payments".to_owned(),
            dest_pod: "checkout-api-7f9b8c-c3".to_owned(),
            dest_workload: "checkout-api".to_owned(),
            dest_port: 8080,
            protocol: HubbleL7Protocol::Http,
            l7_summary: Some("POST /v1/checkout -> 503".to_owned()),
            status_code: Some(503),
            latency_ms: Some(186.5),
            is_error: true,
        },
        HubbleFlowRecord {
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(10_000),
            verdict: HubbleVerdict::Forwarded,
            drop_reason: None,
            source_namespace: "payments".to_owned(),
            source_pod: "checkout-api-7f9b8c-a1".to_owned(),
            source_workload: "checkout-api".to_owned(),
            dest_namespace: "kube-system".to_owned(),
            dest_pod: "coredns-5d78c9869d-a".to_owned(),
            dest_workload: "coredns".to_owned(),
            dest_port: 53,
            protocol: HubbleL7Protocol::Dns,
            l7_summary: Some("A postgres-primary.payments.svc.cluster.local -> NOERROR".to_owned()),
            status_code: Some(0),
            latency_ms: Some(1.8),
            is_error: false,
        },
        HubbleFlowRecord {
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(8_000),
            verdict: HubbleVerdict::Forwarded,
            drop_reason: None,
            source_namespace: "payments".to_owned(),
            source_pod: "checkout-api-7f9b8c-b2".to_owned(),
            source_workload: "checkout-api".to_owned(),
            dest_namespace: "payments".to_owned(),
            dest_pod: "billing-worker-6c4d-x1".to_owned(),
            dest_workload: "billing-worker".to_owned(),
            dest_port: 9090,
            protocol: HubbleL7Protocol::Grpc,
            l7_summary: Some("grpc /payments.Ledger/Commit -> OK".to_owned()),
            status_code: Some(0),
            latency_ms: Some(22.4),
            is_error: false,
        },
        HubbleFlowRecord {
            timestamp_epoch_ms: now_epoch_ms.saturating_sub(5_000),
            verdict: HubbleVerdict::Dropped,
            drop_reason: Some("POLICY_DENIED".to_owned()),
            source_namespace: "default".to_owned(),
            source_pod: "web-frontend-88f-1".to_owned(),
            source_workload: "web-frontend".to_owned(),
            dest_namespace: "payments".to_owned(),
            dest_pod: "postgres-primary-0".to_owned(),
            dest_workload: "postgres-primary".to_owned(),
            dest_port: 5432,
            protocol: HubbleL7Protocol::Tcp,
            l7_summary: None,
            status_code: None,
            latency_ms: None,
            is_error: true,
        },
    ]
}

/// Deterministic Cluster API (`CAPI`) inventory report (`F-23.5`).
#[must_use]
pub(crate) fn seed_mock_capi_report(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> CapiInventoryReport {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let capi_cluster_kind = kind(
        "cluster.x-k8s.io",
        "v1beta1",
        "Cluster",
        "clusters",
        true,
        &["capi"],
        ResourceCategory::Custom,
    );
    let capi_machine_kind = kind(
        "cluster.x-k8s.io",
        "v1beta1",
        "Machine",
        "machines",
        true,
        &[],
        ResourceCategory::Custom,
    );

    let mut clusters = vec![
        CapiClusterSummary {
            key: key_for(
                cluster_id,
                capi_cluster_kind.clone(),
                Some("capi-system"),
                "workload-eu-prod",
                "mock-capi-cl-1",
            ),
            phase: "Provisioned".to_owned(),
            control_plane_ready: true,
            infrastructure_ready: true,
            k8s_version: Some("v1.32.2".to_owned()),
            desired_machines: 3,
            ready_machines: 3,
            machine_deployments: vec!["workload-eu-prod-md-0".to_owned()],
            machines: vec![
                CapiMachineRow {
                    key: key_for(
                        cluster_id,
                        capi_machine_kind.clone(),
                        Some("capi-system"),
                        "workload-eu-prod-cp-0",
                        "mock-capi-m-1",
                    ),
                    cluster_name: "workload-eu-prod".to_owned(),
                    phase: "Running".to_owned(),
                    version: Some("v1.32.2".to_owned()),
                    node_name: Some("ip-10-20-1-10.eu-west-1.compute.internal".to_owned()),
                    failure_message: None,
                },
                CapiMachineRow {
                    key: key_for(
                        cluster_id,
                        capi_machine_kind.clone(),
                        Some("capi-system"),
                        "workload-eu-prod-md-0-abc1",
                        "mock-capi-m-2",
                    ),
                    cluster_name: "workload-eu-prod".to_owned(),
                    phase: "Running".to_owned(),
                    version: Some("v1.32.2".to_owned()),
                    node_name: Some("ip-10-20-1-21.eu-west-1.compute.internal".to_owned()),
                    failure_message: None,
                },
                CapiMachineRow {
                    key: key_for(
                        cluster_id,
                        capi_machine_kind.clone(),
                        Some("capi-system"),
                        "workload-eu-prod-md-0-def2",
                        "mock-capi-m-3",
                    ),
                    cluster_name: "workload-eu-prod".to_owned(),
                    phase: "Running".to_owned(),
                    version: Some("v1.32.2".to_owned()),
                    node_name: Some("ip-10-20-1-22.eu-west-1.compute.internal".to_owned()),
                    failure_message: None,
                },
            ],
            health: HealthLevel::Healthy,
        },
        CapiClusterSummary {
            key: key_for(
                cluster_id,
                capi_cluster_kind,
                Some("default"),
                "workload-ap-canary",
                "mock-capi-cl-2",
            ),
            phase: "Provisioning".to_owned(),
            control_plane_ready: true,
            infrastructure_ready: false,
            k8s_version: Some("v1.33.0".to_owned()),
            desired_machines: 2,
            ready_machines: 1,
            machine_deployments: vec!["workload-ap-canary-md-0".to_owned()],
            machines: vec![
                CapiMachineRow {
                    key: key_for(
                        cluster_id,
                        capi_machine_kind.clone(),
                        Some("default"),
                        "workload-ap-canary-cp-0",
                        "mock-capi-m-4",
                    ),
                    cluster_name: "workload-ap-canary".to_owned(),
                    phase: "Running".to_owned(),
                    version: Some("v1.33.0".to_owned()),
                    node_name: Some("ip-10-30-1-10.ap-south-1.compute.internal".to_owned()),
                    failure_message: None,
                },
                CapiMachineRow {
                    key: key_for(
                        cluster_id,
                        capi_machine_kind,
                        Some("default"),
                        "workload-ap-canary-md-0-xyz9",
                        "mock-capi-m-5",
                    ),
                    cluster_name: "workload-ap-canary".to_owned(),
                    phase: "Provisioning".to_owned(),
                    version: Some("v1.33.0".to_owned()),
                    node_name: None,
                    failure_message: Some(
                        "Waiting for cloud instance quota approval in ap-south-1a".to_owned(),
                    ),
                },
            ],
            health: HealthLevel::Warning,
        },
    ];

    if let Some(ns) = ns_filter {
        clusters.retain(|c| c.key.namespace.as_deref() == Some(ns));
    }

    CapiInventoryReport {
        cluster_id: cluster_id.clone(),
        detected: true,
        clusters,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

/// Deterministic Tekton + Argo Workflows runs & strictly `https://` IDP cards (`F-23.7`).
#[must_use]
pub(crate) fn seed_mock_pipelines_report(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> PipelineHubReport {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let tekton_kind = kind(
        "tekton.dev",
        "v1",
        "PipelineRun",
        "pipelineruns",
        true,
        &["pr"],
        ResourceCategory::Custom,
    );
    let argo_wf_kind = kind(
        "argoproj.io",
        "v1alpha1",
        "Workflow",
        "workflows",
        true,
        &["wf"],
        ResourceCategory::Custom,
    );

    let mut runs = vec![
        PipelineRunSummary {
            engine: PipelineEngineKind::Tekton,
            key: key_for(
                cluster_id,
                tekton_kind,
                Some("payments"),
                "checkout-release-v4-19-0",
                "mock-tkn-pr-1",
            ),
            pipeline_name: "checkout-build-and-sign".to_owned(),
            phase: "Succeeded".to_owned(),
            health: HealthLevel::Healthy,
            progress_label: "3/3 steps".to_owned(),
            started_at_epoch_ms: now_epoch_ms.saturating_sub(24 * MIN),
            duration_ms: 142_000,
            git_revision: Some("a8c3f19d".to_owned()),
            steps: vec![
                PipelineStepSpan {
                    task_name: "git-clone".to_owned(),
                    step_name: "clone".to_owned(),
                    phase: "Succeeded".to_owned(),
                    started_at_epoch_ms: now_epoch_ms.saturating_sub(24 * MIN),
                    finished_at_epoch_ms: Some(now_epoch_ms.saturating_sub(24 * MIN) + 18_000),
                    duration_ms: 18_000,
                    exit_code: Some(0),
                    pod_name: Some("checkout-release-v4-19-0-git-clone-pod".to_owned()),
                    container_name: Some("step-clone".to_owned()),
                    depends_on: Vec::new(),
                },
                PipelineStepSpan {
                    task_name: "cargo-test-build".to_owned(),
                    step_name: "build-image".to_owned(),
                    phase: "Succeeded".to_owned(),
                    started_at_epoch_ms: now_epoch_ms.saturating_sub(24 * MIN) + 18_000,
                    finished_at_epoch_ms: Some(now_epoch_ms.saturating_sub(24 * MIN) + 114_000),
                    duration_ms: 96_000,
                    exit_code: Some(0),
                    pod_name: Some("checkout-release-v4-19-0-build-pod".to_owned()),
                    container_name: Some("step-build-image".to_owned()),
                    depends_on: vec!["git-clone".to_owned()],
                },
                PipelineStepSpan {
                    task_name: "cosign-attest".to_owned(),
                    step_name: "sign-sbom".to_owned(),
                    phase: "Succeeded".to_owned(),
                    started_at_epoch_ms: now_epoch_ms.saturating_sub(24 * MIN) + 114_000,
                    finished_at_epoch_ms: Some(now_epoch_ms.saturating_sub(24 * MIN) + 142_000),
                    duration_ms: 28_000,
                    exit_code: Some(0),
                    pod_name: Some("checkout-release-v4-19-0-sign-pod".to_owned()),
                    container_name: Some("step-sign-sbom".to_owned()),
                    depends_on: vec!["cargo-test-build".to_owned()],
                },
            ],
        },
        PipelineRunSummary {
            engine: PipelineEngineKind::ArgoWorkflows,
            key: key_for(
                cluster_id,
                argo_wf_kind,
                Some("default"),
                "nightly-db-anonymize-9x2k",
                "mock-argo-wf-1",
            ),
            pipeline_name: "nightly-db-anonymize".to_owned(),
            phase: "Failed".to_owned(),
            health: HealthLevel::Error,
            progress_label: "1/2 steps".to_owned(),
            started_at_epoch_ms: now_epoch_ms.saturating_sub(11 * MIN),
            duration_ms: 54_000,
            git_revision: Some("77e4b210".to_owned()),
            steps: vec![
                PipelineStepSpan {
                    task_name: "snapshot-export".to_owned(),
                    step_name: "pg-dump".to_owned(),
                    phase: "Succeeded".to_owned(),
                    started_at_epoch_ms: now_epoch_ms.saturating_sub(11 * MIN),
                    finished_at_epoch_ms: Some(now_epoch_ms.saturating_sub(11 * MIN) + 32_000),
                    duration_ms: 32_000,
                    exit_code: Some(0),
                    pod_name: Some("nightly-db-anonymize-9x2k-101".to_owned()),
                    container_name: Some("main".to_owned()),
                    depends_on: Vec::new(),
                },
                PipelineStepSpan {
                    task_name: "pii-scrub".to_owned(),
                    step_name: "mask-columns".to_owned(),
                    phase: "Failed".to_owned(),
                    started_at_epoch_ms: now_epoch_ms.saturating_sub(11 * MIN) + 32_000,
                    finished_at_epoch_ms: Some(now_epoch_ms.saturating_sub(11 * MIN) + 54_000),
                    duration_ms: 22_000,
                    exit_code: Some(1),
                    pod_name: Some("nightly-db-anonymize-9x2k-102".to_owned()),
                    container_name: Some("main".to_owned()),
                    depends_on: vec!["snapshot-export".to_owned()],
                },
            ],
        },
    ];

    let mut idp_cards = vec![
        IdpDeepLinkCard {
            workload_key: key_for(
                cluster_id,
                ResourceKindRef::deployment(),
                Some("payments"),
                "checkout-api",
                "prod-dep-checkout",
            ),
            provider_label: "Backstage".to_owned(),
            component_id: Some("component:default/checkout-api".to_owned()),
            git_revision: Some("a8c3f19d".to_owned()),
            https_url: "https://backstage.clustivo.example/catalog/default/component/checkout-api"
                .to_owned(),
        },
        IdpDeepLinkCard {
            workload_key: key_for(
                cluster_id,
                ResourceKindRef::deployment(),
                Some("payments"),
                "checkout-api",
                "prod-dep-checkout",
            ),
            provider_label: "GitHub".to_owned(),
            component_id: Some("clustivo/checkout-api".to_owned()),
            git_revision: Some("a8c3f19d".to_owned()),
            https_url: "https://github.com/clustivo/checkout-api/commit/a8c3f19d".to_owned(),
        },
        IdpDeepLinkCard {
            workload_key: key_for(
                cluster_id,
                ResourceKindRef::deployment(),
                Some("default"),
                "web-frontend",
                "prod-dep-web",
            ),
            provider_label: "Argo CD".to_owned(),
            component_id: Some("web-frontend-prod".to_owned()),
            git_revision: Some("42f91c0b".to_owned()),
            https_url: "https://argocd.clustivo.example/applications/web-frontend-prod".to_owned(),
        },
    ];

    if let Some(ns) = ns_filter {
        runs.retain(|r| r.key.namespace.as_deref() == Some(ns));
        idp_cards.retain(|c| c.workload_key.namespace.as_deref() == Some(ns));
    }

    PipelineHubReport {
        cluster_id: cluster_id.clone(),
        detected_engines: vec![
            PipelineEngineKind::Tekton,
            PipelineEngineKind::ArgoWorkflows,
        ],
        runs,
        idp_cards,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

/// Deterministic Multi-Cluster Federation report across Karmada, OCM, and Rancher Fleet (`F-23.9`).
#[must_use]
pub(crate) fn seed_mock_federation_report(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    now_epoch_ms: i64,
) -> FederationReport {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let karmada_cluster_kind = kind(
        "cluster.karmada.io",
        "v1alpha1",
        "Cluster",
        "clusters",
        false,
        &[],
        ResourceCategory::Custom,
    );
    let ocm_cluster_kind = kind(
        "cluster.open-cluster-management.io",
        "v1",
        "ManagedCluster",
        "managedclusters",
        false,
        &[],
        ResourceCategory::Custom,
    );
    let fleet_cluster_kind = kind(
        "fleet.cattle.io",
        "v1alpha1",
        "Cluster",
        "clusters",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let karmada_prop_kind = kind(
        "policy.karmada.io",
        "v1alpha1",
        "PropagationPolicy",
        "propagationpolicies",
        true,
        &["pp"],
        ResourceCategory::Custom,
    );
    let ocm_work_kind = kind(
        "work.open-cluster-management.io",
        "v1",
        "ManifestWork",
        "manifestworks",
        true,
        &["mw"],
        ResourceCategory::Custom,
    );
    let fleet_gitrepo_kind = kind(
        "fleet.cattle.io",
        "v1alpha1",
        "GitRepo",
        "gitrepos",
        true,
        &[],
        ResourceCategory::Custom,
    );

    let member_clusters = vec![
        FederatedMemberCluster {
            controller: FederationControllerKind::Karmada,
            key: key_for(
                cluster_id,
                karmada_cluster_kind,
                None,
                "member-us-east-1",
                "mock-fed-karmada-1",
            ),
            member_name: "member-us-east-1".to_owned(),
            ready: true,
            health: HealthLevel::Healthy,
            sync_mode: Some("Push".to_owned()),
            k8s_version: Some("v1.32.2".to_owned()),
            summary: "Ready (Push mode, 14 workloads synced)".to_owned(),
        },
        FederatedMemberCluster {
            controller: FederationControllerKind::OpenClusterManagement,
            key: key_for(
                cluster_id,
                ocm_cluster_kind,
                None,
                "eu-west-managed",
                "mock-fed-ocm-1",
            ),
            member_name: "eu-west-managed".to_owned(),
            ready: true,
            health: HealthLevel::Healthy,
            sync_mode: Some("HubAcceptsClient".to_owned()),
            k8s_version: Some("v1.32.2-gke.1100".to_owned()),
            summary: "Available & Joined (ManagedClusterConditionAvailable=True)".to_owned(),
        },
        FederatedMemberCluster {
            controller: FederationControllerKind::RancherFleet,
            key: key_for(
                cluster_id,
                fleet_cluster_kind,
                Some("fleet-default"),
                "edge-ap-south",
                "mock-fed-fleet-1",
            ),
            member_name: "edge-ap-south".to_owned(),
            ready: false,
            health: HealthLevel::Warning,
            sync_mode: Some("Pull".to_owned()),
            k8s_version: Some("v1.31.6+k3s1".to_owned()),
            summary: "1 bundle WaitApplied (agent heartbeat 45s ago)".to_owned(),
        },
    ];

    let mut bindings = vec![
        FederationBindingRow {
            controller: FederationControllerKind::Karmada,
            key: key_for(
                cluster_id,
                karmada_prop_kind,
                Some("payments"),
                "checkout-global-spread",
                "mock-fed-bind-1",
            ),
            policy_or_repo_name: "checkout-global-spread".to_owned(),
            target_resource: "Deployment/payments/checkout-api".to_owned(),
            placed_clusters: vec!["member-us-east-1".to_owned(), "eu-west-managed".to_owned()],
            ready_clusters: 2,
            desired_clusters: 2,
            health: HealthLevel::Healthy,
            status_summary: "Propagated to 2/2 clusters (Duplicated)".to_owned(),
        },
        FederationBindingRow {
            controller: FederationControllerKind::OpenClusterManagement,
            key: key_for(
                cluster_id,
                ocm_work_kind,
                Some("default"),
                "web-frontend-manifestwork",
                "mock-fed-bind-2",
            ),
            policy_or_repo_name: "web-frontend-manifestwork".to_owned(),
            target_resource: "Deployment/default/web-frontend".to_owned(),
            placed_clusters: vec!["eu-west-managed".to_owned()],
            ready_clusters: 1,
            desired_clusters: 1,
            health: HealthLevel::Healthy,
            status_summary: "Applied & Available on eu-west-managed".to_owned(),
        },
        FederationBindingRow {
            controller: FederationControllerKind::RancherFleet,
            key: key_for(
                cluster_id,
                fleet_gitrepo_kind,
                Some("fleet-default"),
                "edge-observability-gitrepo",
                "mock-fed-bind-3",
            ),
            policy_or_repo_name: "edge-observability-gitrepo".to_owned(),
            target_resource: "Bundle/monitoring/node-exporter".to_owned(),
            placed_clusters: vec!["member-us-east-1".to_owned(), "edge-ap-south".to_owned()],
            ready_clusters: 1,
            desired_clusters: 2,
            health: HealthLevel::Warning,
            status_summary: "1/2 clusters ready (edge-ap-south WaitApplied)".to_owned(),
        },
    ];

    if let Some(ns) = ns_filter {
        bindings.retain(|b| b.key.namespace.as_deref() == Some(ns));
    }

    FederationReport {
        hub_cluster_id: cluster_id.clone(),
        detected_controllers: vec![
            FederationControllerKind::Karmada,
            FederationControllerKind::OpenClusterManagement,
            FederationControllerKind::RancherFleet,
        ],
        member_clusters,
        bindings,
        scanned_at_epoch_ms: now_epoch_ms,
    }
}

/// Deterministic fallback optimization proposals when live snapshot analysis yields zero items (`F-23.4`).
#[must_use]
pub(crate) fn seed_mock_optimization_proposals(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
) -> Vec<OptimizationProposal> {
    let ns = namespace
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("payments");
    let before_yaml = format!(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: billing-worker\n  namespace: {ns}\nspec:\n  template:\n    spec:\n      containers:\n        - name: billing-worker\n          resources:\n            requests:\n              cpu: 500m\n              memory: 1024Mi\n"
    );
    let after_yaml = format!(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: billing-worker\n  namespace: {ns}\nspec:\n  template:\n    spec:\n      containers:\n        - name: billing-worker\n          resources:\n            requests:\n              cpu: 350m\n              memory: 768Mi\n"
    );
    let suggested_file_path = format!("apps/{ns}/billing-worker-rightsizing.yaml");
    let unified_diff = clustivo_analysis::render_minimal_unified_diff(
        &suggested_file_path,
        &before_yaml,
        &after_yaml,
    );
    vec![OptimizationProposal {
        id: format!("opt-rightsize-{ns}-billing-worker"),
        category: OptimizationCategory::Rightsizing,
        target: key_for(
            cluster_id,
            ResourceKindRef::deployment(),
            Some(ns),
            "billing-worker",
            "prod-dep-billing",
        ),
        title: format!("Rightsize Deployment `{ns}/billing-worker` CPU/Memory requests"),
        rationale:
            "Observed 7-day P95 usage sits below 65% of requested resources while protected by PDB."
                .to_owned(),
        risk_level: "low".to_owned(),
        estimated_monthly_savings_usd: Some(24.80),
        suggested_file_path,
        before_yaml,
        after_yaml,
        unified_diff,
    }]
}

fn push_json_rec(
    map: &mut BTreeMap<String, Vec<ResourceRecord>>,
    cid: &ClusterId,
    kref: ResourceKindRef,
    uid: &str,
    created_at_epoch_ms: i64,
    status_phase: &str,
    health: HealthLevel,
    raw: serde_json::Value,
) {
    let name = raw
        .pointer("/metadata/name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unnamed")
        .to_owned();
    let namespace = raw
        .pointer("/metadata/namespace")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let labels = raw
        .pointer("/metadata/labels")
        .and_then(serde_json::Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    let annotations = raw
        .pointer("/metadata/annotations")
        .and_then(serde_json::Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    push_rec(
        map,
        ResourceRecord {
            key: key_for(cid, kref, namespace.as_deref(), &name, uid),
            resource_version: "9001".to_owned(),
            created_at_epoch_ms,
            labels,
            annotations,
            status_phase: status_phase.to_owned(),
            health,
            summary_json: Some(std::sync::Arc::new(raw)),
            ..ResourceRecord::default()
        },
    );
}

fn ensure_discovered_kind(list: &mut Vec<ResourceKindRef>, kref: ResourceKindRef) {
    let canon = kref.canonical_key();
    if !list.iter().any(|k| k.canonical_key() == canon) {
        list.push(kref);
    }
}

fn ensure_ns(namespaces: &mut Vec<String>, ns: &str) {
    if !namespaces.iter().any(|n| n == ns) {
        namespaces.push(ns.to_owned());
    }
}

/// Seeds realistic Lens 2026 Sprints 2-3 ecosystem objects directly into `r` and registers
/// their `ResourceKindRef` entries so `detect_cluster_ecosystem_modules` and all 5 L1 analyzers
/// produce rich, authentic dashboards out of the box.
fn seed_lens_2026_ecosystem(
    cid: &ClusterId,
    r: &mut BTreeMap<String, Vec<ResourceRecord>>,
    discovered_kinds: &mut Vec<ResourceKindRef>,
    namespaces: &mut Vec<String>,
    now: i64,
    full: bool,
) {
    let prefix = if full { "prod" } else { "stg" };
    let app_ns = if full { "payments" } else { "default" };
    let argo_ns = "argocd";
    let flux_ns = "flux-system";
    let eso_ns = "external-secrets";
    ensure_ns(namespaces, argo_ns);
    ensure_ns(namespaces, flux_ns);
    ensure_ns(namespaces, eso_ns);
    ensure_ns(namespaces, app_ns);
    if full {
        ensure_ns(namespaces, "ml-inference");
        ensure_ns(namespaces, "platform");
    }

    // --- Kind Refs ---
    let k_hpa = kind(
        "autoscaling",
        "v2",
        "HorizontalPodAutoscaler",
        "horizontalpodautoscalers",
        true,
        &["hpa"],
        ResourceCategory::Workloads,
    );
    let k_keda_so = kind(
        "keda.sh",
        "v1alpha1",
        "ScaledObject",
        "scaledobjects",
        true,
        &["so"],
        ResourceCategory::Custom,
    );
    let k_karp_np = kind(
        "karpenter.sh",
        "v1",
        "NodePool",
        "nodepools",
        false,
        &["np"],
        ResourceCategory::Custom,
    );
    let k_karp_nc = kind(
        "karpenter.sh",
        "v1",
        "NodeClaim",
        "nodeclaims",
        false,
        &["nc"],
        ResourceCategory::Custom,
    );
    let k_vpa = kind(
        "autoscaling.k8s.io",
        "v1",
        "VerticalPodAutoscaler",
        "verticalpodautoscalers",
        true,
        &["vpa"],
        ResourceCategory::Custom,
    );
    let k_node = kind(
        "",
        "v1",
        "Node",
        "nodes",
        false,
        &["no"],
        ResourceCategory::Cluster,
    );
    let k_pod = ResourceKindRef::pod();
    let k_event = kind(
        "",
        "v1",
        "Event",
        "events",
        true,
        &["ev"],
        ResourceCategory::Cluster,
    );
    let k_secret = kind(
        "",
        "v1",
        "Secret",
        "secrets",
        true,
        &["sec"],
        ResourceCategory::Config,
    );
    let k_cm = kind(
        "",
        "v1",
        "ConfigMap",
        "configmaps",
        true,
        &["cm"],
        ResourceCategory::Config,
    );

    let k_dra_dc = kind(
        "resource.k8s.io",
        "v1",
        "DeviceClass",
        "deviceclasses",
        false,
        &[],
        ResourceCategory::Custom,
    );
    let k_dra_slice = kind(
        "resource.k8s.io",
        "v1",
        "ResourceSlice",
        "resourceslices",
        false,
        &[],
        ResourceCategory::Custom,
    );
    let k_dra_claim = kind(
        "resource.k8s.io",
        "v1",
        "ResourceClaim",
        "resourceclaims",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_dra_tpl = kind(
        "resource.k8s.io",
        "v1",
        "ResourceClaimTemplate",
        "resourceclaimtemplates",
        true,
        &[],
        ResourceCategory::Custom,
    );

    let k_argo_app = kind(
        "argoproj.io",
        "v1alpha1",
        "Application",
        "applications",
        true,
        &["app"],
        ResourceCategory::Custom,
    );
    let k_argo_appset = kind(
        "argoproj.io",
        "v1alpha1",
        "ApplicationSet",
        "applicationsets",
        true,
        &["appset"],
        ResourceCategory::Custom,
    );
    let k_argo_proj = kind(
        "argoproj.io",
        "v1alpha1",
        "AppProject",
        "appprojects",
        true,
        &["appproj"],
        ResourceCategory::Custom,
    );
    let k_rollout = kind(
        "argoproj.io",
        "v1alpha1",
        "Rollout",
        "rollouts",
        true,
        &["ro"],
        ResourceCategory::Custom,
    );
    let k_analysis_run = kind(
        "argoproj.io",
        "v1alpha1",
        "AnalysisRun",
        "analysisruns",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_analysis_tpl = kind(
        "argoproj.io",
        "v1alpha1",
        "AnalysisTemplate",
        "analysistemplates",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_experiment = kind(
        "argoproj.io",
        "v1alpha1",
        "Experiment",
        "experiments",
        true,
        &[],
        ResourceCategory::Custom,
    );

    let k_flux_git = kind(
        "source.toolkit.fluxcd.io",
        "v1",
        "GitRepository",
        "gitrepositories",
        true,
        &["gitrepo"],
        ResourceCategory::Custom,
    );
    let k_flux_helm_repo = kind(
        "source.toolkit.fluxcd.io",
        "v1",
        "HelmRepository",
        "helmrepositories",
        true,
        &["helmrepo"],
        ResourceCategory::Custom,
    );
    let k_flux_kustom = kind(
        "kustomize.toolkit.fluxcd.io",
        "v1",
        "Kustomization",
        "kustomizations",
        true,
        &["ks"],
        ResourceCategory::Custom,
    );
    let k_flux_hr = kind(
        "helm.toolkit.fluxcd.io",
        "v2",
        "HelmRelease",
        "helmreleases",
        true,
        &["hr"],
        ResourceCategory::Custom,
    );
    let k_flux_alert = kind(
        "notification.toolkit.fluxcd.io",
        "v1beta3",
        "Alert",
        "alerts",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_flux_provider = kind(
        "notification.toolkit.fluxcd.io",
        "v1beta3",
        "Provider",
        "providers",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_flux_receiver = kind(
        "notification.toolkit.fluxcd.io",
        "v1beta3",
        "Receiver",
        "receivers",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_flux_report = kind(
        "fluxcd.controlplane.io",
        "v1",
        "FluxReport",
        "fluxreports",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_flux_resourceset = kind(
        "fluxcd.controlplane.io",
        "v1",
        "ResourceSet",
        "resourcesets",
        true,
        &["rset"],
        ResourceCategory::Custom,
    );
    let k_flux_input_provider = kind(
        "fluxcd.controlplane.io",
        "v1",
        "ResourceSetInputProvider",
        "resourcesetinputproviders",
        true,
        &["rsip"],
        ResourceCategory::Custom,
    );
    let k_flux_img_repo = kind(
        "image.toolkit.fluxcd.io",
        "v1",
        "ImageRepository",
        "imagerepositories",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_flux_img_policy = kind(
        "image.toolkit.fluxcd.io",
        "v1",
        "ImagePolicy",
        "imagepolicies",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_flux_img_auto = kind(
        "image.toolkit.fluxcd.io",
        "v1",
        "ImageUpdateAutomation",
        "imageupdateautomations",
        true,
        &[],
        ResourceCategory::Custom,
    );

    let k_eso_es = kind(
        "external-secrets.io",
        "v1",
        "ExternalSecret",
        "externalsecrets",
        true,
        &["es"],
        ResourceCategory::Custom,
    );
    let k_eso_ss = kind(
        "external-secrets.io",
        "v1",
        "SecretStore",
        "secretstores",
        true,
        &["ss"],
        ResourceCategory::Custom,
    );
    let k_eso_css = kind(
        "external-secrets.io",
        "v1",
        "ClusterSecretStore",
        "clustersecretstores",
        false,
        &["css"],
        ResourceCategory::Custom,
    );
    let k_eso_ces = kind(
        "external-secrets.io",
        "v1alpha1",
        "ClusterExternalSecret",
        "clusterexternalsecrets",
        false,
        &["ces"],
        ResourceCategory::Custom,
    );
    let k_eso_ps = kind(
        "external-secrets.io",
        "v1alpha1",
        "PushSecret",
        "pushsecrets",
        true,
        &["ps"],
        ResourceCategory::Custom,
    );
    let k_eso_gen_pw = kind(
        "generators.external-secrets.io",
        "v1alpha1",
        "Password",
        "passwords",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_eso_gen_fake = kind(
        "generators.external-secrets.io",
        "v1alpha1",
        "Fake",
        "fakes",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_eso_gen_wh = kind(
        "generators.external-secrets.io",
        "v1alpha1",
        "Webhook",
        "webhooks",
        true,
        &[],
        ResourceCategory::Custom,
    );
    let k_xplane_xrd = kind(
        "apiextensions.crossplane.io",
        "v1",
        "CompositeResourceDefinition",
        "compositeresourcedefinitions",
        false,
        &["xrd"],
        ResourceCategory::Custom,
    );
    let k_xplane_comp = kind(
        "apiextensions.crossplane.io",
        "v1",
        "Composition",
        "compositions",
        false,
        &["comp"],
        ResourceCategory::Custom,
    );
    let k_xplane_fn = kind(
        "pkg.crossplane.io",
        "v1beta1",
        "Function",
        "functions",
        false,
        &[],
        ResourceCategory::Custom,
    );

    for k in [
        &k_keda_so,
        &k_xplane_xrd,
        &k_xplane_comp,
        &k_xplane_fn,
        &k_argo_app,
        &k_argo_appset,
        &k_argo_proj,
        &k_rollout,
        &k_analysis_run,
        &k_analysis_tpl,
        &k_experiment,
        &k_flux_git,
        &k_flux_helm_repo,
        &k_flux_kustom,
        &k_flux_hr,
        &k_flux_alert,
        &k_flux_provider,
        &k_flux_receiver,
        &k_flux_report,
        &k_flux_resourceset,
        &k_flux_input_provider,
        &k_flux_img_repo,
        &k_flux_img_policy,
        &k_flux_img_auto,
        &k_eso_es,
        &k_eso_ss,
        &k_eso_css,
        &k_eso_ces,
        &k_eso_ps,
        &k_eso_gen_pw,
        &k_eso_gen_fake,
        &k_eso_gen_wh,
    ] {
        ensure_discovered_kind(discovered_kinds, k.clone());
    }
    if full {
        for k in [
            &k_karp_np,
            &k_karp_nc,
            &k_vpa,
            &k_dra_dc,
            &k_dra_slice,
            &k_dra_claim,
            &k_dra_tpl,
        ] {
            ensure_discovered_kind(discovered_kinds, k.clone());
        }
    }

    // --- 1. Auto Scaling: KEDA + HPA (+ Karpenter, VPA, Pending Pod & events on prod) ---
    push_json_rec(
        r,
        cid,
        k_keda_so.clone(),
        &format!("{prefix}-keda-active"),
        now - 10 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": { "name": "payments-worker-scaler", "namespace": app_ns, "uid": format!("{prefix}-keda-active") },
            "spec": {
                "scaleTargetRef": { "name": "payments-worker", "kind": "Deployment" },
                "minReplicaCount": 2,
                "maxReplicaCount": 20,
                "triggers": [{ "type": "aws-sqs-queue", "metadata": { "queueLength": "10" } }]
            },
            "status": {
                "conditions": [
                    { "type": "Ready", "status": "True", "reason": "ScaledObjectReady", "message": "ScaledObject is defined correctly and is ready for scaling" },
                    { "type": "Active", "status": "True", "reason": "ScalerActive", "message": "Scaling is performed because triggers are active" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_keda_so.clone(),
        &format!("{prefix}-keda-fail"),
        now - 6 * DAY,
        "Error",
        HealthLevel::Error,
        json!({
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": { "name": "billing-retry-scaler", "namespace": app_ns, "uid": format!("{prefix}-keda-fail") },
            "spec": {
                "scaleTargetRef": { "name": "billing-retry", "kind": "Deployment" },
                "minReplicaCount": 1,
                "maxReplicaCount": 12,
                "triggers": [{ "type": "kafka", "metadata": { "topic": "billing-retries", "lagThreshold": "50" } }]
            },
            "status": {
                "conditions": [
                    { "type": "Ready", "status": "False", "reason": "ScalerIsBuiltFailed", "message": "error parsing kafka metadata: broker timeout" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_keda_so.clone(),
        &format!("{prefix}-keda-paused"),
        now - 4 * DAY,
        "Paused",
        HealthLevel::Warning,
        json!({
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": {
                "name": "batch-report-scaler",
                "namespace": app_ns,
                "uid": format!("{prefix}-keda-paused"),
                "annotations": { "autoscaling.keda.sh/paused": "true" }
            },
            "spec": {
                "scaleTargetRef": { "name": "batch-reporter", "kind": "Deployment" },
                "minReplicaCount": 0,
                "maxReplicaCount": 8,
                "triggers": [{ "type": "cron", "metadata": { "timezone": "UTC", "start": "0 6 * * *", "end": "0 20 * * *", "desiredReplicas": "4" } }]
            },
            "status": {
                "conditions": [
                    { "type": "Paused", "status": "True", "reason": "ScaledObjectPaused", "message": "Autoscaling paused via annotation" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_hpa.clone(),
        &format!("{prefix}-hpa-max"),
        now - 14 * DAY,
        "AtMax",
        HealthLevel::Warning,
        json!({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": { "name": "checkout-api-hpa", "namespace": app_ns, "uid": format!("{prefix}-hpa-max") },
            "spec": {
                "scaleTargetRef": { "apiVersion": "apps/v1", "kind": "Deployment", "name": "checkout-api" },
                "minReplicas": 2,
                "maxReplicas": 10,
                "metrics": [{ "type": "Resource", "resource": { "name": "cpu", "target": { "type": "Utilization", "averageUtilization": 70 } } }]
            },
            "status": {
                "currentReplicas": 10,
                "desiredReplicas": 10,
                "conditions": [
                    { "type": "AbleToScale", "status": "True", "reason": "ReadyForNewScale" },
                    { "type": "ScalingLimited", "status": "True", "reason": "TooManyReplicas", "message": "the desired replica count is more than the maximum replica count" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_hpa.clone(),
        &format!("{prefix}-hpa-ok"),
        now - 14 * DAY,
        "Healthy",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": { "name": "auth-svc-hpa", "namespace": app_ns, "uid": format!("{prefix}-hpa-ok") },
            "spec": {
                "scaleTargetRef": { "apiVersion": "apps/v1", "kind": "Deployment", "name": "auth-svc" },
                "minReplicas": 2,
                "maxReplicas": 8
            },
            "status": { "currentReplicas": 3, "desiredReplicas": 3 }
        }),
    );

    if full {
        // Karpenter NodePools & NodeClaims
        push_json_rec(
            r,
            cid,
            k_karp_np.clone(),
            "prod-np-general",
            now - 30 * DAY,
            "AtLimit",
            HealthLevel::Warning,
            json!({
                "apiVersion": "karpenter.sh/v1",
                "kind": "NodePool",
                "metadata": { "name": "general", "uid": "prod-np-general" },
                "spec": {
                    "limits": { "cpu": "64", "memory": "256Gi" },
                    "disruption": { "consolidationPolicy": "WhenEmptyOrUnderutilized" }
                },
                "status": { "resources": { "cpu": "64", "memory": "240Gi", "nodes": "8" } }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_karp_np.clone(),
            "prod-np-gpu",
            now - 30 * DAY,
            "Healthy",
            HealthLevel::Healthy,
            json!({
                "apiVersion": "karpenter.sh/v1",
                "kind": "NodePool",
                "metadata": { "name": "gpu-inference", "uid": "prod-np-gpu" },
                "spec": { "limits": { "cpu": "128", "nvidia.com/gpu": "16" } },
                "status": { "resources": { "cpu": "32", "nvidia.com/gpu": "8", "nodes": "2" } }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_karp_nc.clone(),
            "prod-nc-spot-1",
            now - 2 * DAY,
            "Expiring",
            HealthLevel::Warning,
            json!({
                "apiVersion": "karpenter.sh/v1",
                "kind": "NodeClaim",
                "metadata": {
                    "name": "nc-spot-1",
                    "uid": "prod-nc-spot-1",
                    "labels": { "karpenter.sh/nodepool": "gpu-inference", "karpenter.sh/capacity-type": "spot" }
                },
                "status": {
                    "nodeName": "ip-10-0-44-88.ec2.internal",
                    "conditions": [
                        { "type": "Ready", "status": "True" },
                        { "type": "Drifted", "status": "False" }
                    ],
                    "allocatable": { "cpu": "16", "memory": "128Gi", "nvidia.com/gpu": "8" }
                },
                "spec": { "expireAfter": "720h" }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_karp_nc.clone(),
            "prod-nc-drifted-1",
            now - 5 * DAY,
            "Drifted",
            HealthLevel::Warning,
            json!({
                "apiVersion": "karpenter.sh/v1",
                "kind": "NodeClaim",
                "metadata": {
                    "name": "nc-drifted-1",
                    "uid": "prod-nc-drifted-1",
                    "labels": { "karpenter.sh/nodepool": "general", "karpenter.sh/capacity-type": "on-demand" }
                },
                "status": {
                    "nodeName": "ip-10-0-1-10",
                    "conditions": [
                        { "type": "Ready", "status": "True" },
                        { "type": "Drifted", "status": "True", "reason": "AMIDrifted", "message": "New EKS AMI available" }
                    ]
                }
            }),
        );
        // VPA
        push_json_rec(
            r,
            cid,
            k_vpa.clone(),
            "prod-vpa-checkout",
            now - 18 * DAY,
            "Active",
            HealthLevel::Healthy,
            json!({
                "apiVersion": "autoscaling.k8s.io/v1",
                "kind": "VerticalPodAutoscaler",
                "metadata": { "name": "checkout-api-vpa", "namespace": app_ns, "uid": "prod-vpa-checkout" },
                "spec": {
                    "targetRef": { "apiVersion": "apps/v1", "kind": "Deployment", "name": "checkout-api" },
                    "updatePolicy": { "updateMode": "Off" }
                },
                "status": {
                    "recommendation": {
                        "containerRecommendations": [{
                            "containerName": "api",
                            "target": { "cpu": "650m", "memory": "1Gi" },
                            "lowerBound": { "cpu": "300m", "memory": "512Mi" },
                            "upperBound": { "cpu": "1200m", "memory": "2Gi" }
                        }]
                    }
                }
            }),
        );
        // Pending Pod & scaling events
        push_json_rec(
            r,
            cid,
            k_pod.clone(),
            "prod-pod-ml-pending",
            now - 15 * 60_000,
            "Pending",
            HealthLevel::Warning,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "ml-batch-worker-0", "namespace": "ml-inference", "uid": "prod-pod-ml-pending" },
                "spec": {
                    "containers": [{
                        "name": "trainer",
                        "image": "ghcr.io/clustivo/ml-trainer:v1.9",
                        "resources": { "requests": { "cpu": "8", "memory": "32Gi", "nvidia.com/gpu": "2" } }
                    }]
                },
                "status": {
                    "phase": "Pending",
                    "conditions": [{
                        "type": "PodScheduled",
                        "status": "False",
                        "reason": "Unschedulable",
                        "message": "0/8 nodes are available: insufficient nvidia.com/gpu"
                    }]
                }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_event.clone(),
            "prod-ev-scale-1",
            now - 5 * 60_000,
            "Normal",
            HealthLevel::Healthy,
            json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": { "name": "checkout-api-hpa.1810", "namespace": app_ns, "uid": "prod-ev-scale-1" },
                "type": "Normal",
                "reason": "SuccessfulRescale",
                "message": "New size: 10; reason: cpu resource utilization above target",
                "count": 3,
                "involvedObject": { "kind": "HorizontalPodAutoscaler", "name": "checkout-api-hpa", "namespace": app_ns },
                "source": { "component": "horizontal-pod-autoscaler" }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_event.clone(),
            "prod-ev-sched-1",
            now - 4 * 60_000,
            "Warning",
            HealthLevel::Warning,
            json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": { "name": "ml-batch-worker-0.1811", "namespace": "ml-inference", "uid": "prod-ev-sched-1" },
                "type": "Warning",
                "reason": "FailedScheduling",
                "message": "0/8 nodes are available: insufficient nvidia.com/gpu",
                "count": 12,
                "involvedObject": { "kind": "Pod", "name": "ml-batch-worker-0", "namespace": "ml-inference" },
                "source": { "component": "default-scheduler" }
            }),
        );

        // --- 2. Device Resources: Enrich existing nodes w/ multi-vendor GPUs + DRA ---
        let node_canon = k_node.canonical_key();
        if let Some(node_recs) = r.get_mut(&node_canon) {
            if let Some(n4) = node_recs
                .iter_mut()
                .find(|n| n.key.name == "ip-10-0-44-88.ec2.internal")
            {
                n4.labels.insert(
                    "nvidia.com/gpu.product".to_owned(),
                    "NVIDIA-H100-80GB-HBM3".to_owned(),
                );
                n4.labels
                    .insert("nvidia.com/gpu.memory".to_owned(), "81920".to_owned());
                n4.summary_json = Some(std::sync::Arc::new(json!({
                    "apiVersion": "v1",
                    "kind": "Node",
                    "metadata": {
                        "name": "ip-10-0-44-88.ec2.internal",
                        "uid": n4.key.uid.0,
                        "labels": {
                            "nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3",
                            "nvidia.com/gpu.memory": "81920",
                            "topology.kubernetes.io/zone": "us-east-1b"
                        }
                    },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "capacity": { "cpu": "64", "memory": "512Gi", "nvidia.com/gpu": "8" },
                        "allocatable": { "cpu": "62", "memory": "496Gi", "nvidia.com/gpu": "8" }
                    }
                })));
            }
            if let Some(n3) = node_recs
                .iter_mut()
                .find(|n| n.key.name == "ip-10-0-25-17.ec2.internal")
            {
                n3.labels.insert(
                    "amd.com/gpu.product-name".to_owned(),
                    "AMD-Instinct-MI300X".to_owned(),
                );
                n3.summary_json = Some(std::sync::Arc::new(json!({
                    "apiVersion": "v1",
                    "kind": "Node",
                    "metadata": {
                        "name": "ip-10-0-25-17.ec2.internal",
                        "uid": n3.key.uid.0,
                        "labels": {
                            "amd.com/gpu.product-name": "AMD-Instinct-MI300X",
                            "topology.kubernetes.io/zone": "us-east-1a"
                        }
                    },
                    "status": {
                        "conditions": [{ "type": "Ready", "status": "True" }],
                        "capacity": { "cpu": "48", "memory": "384Gi", "amd.com/gpu": "4" },
                        "allocatable": { "cpu": "46", "memory": "368Gi", "amd.com/gpu": "4" }
                    }
                })));
            }
        }
        push_json_rec(
            r,
            cid,
            k_dra_dc,
            "prod-dra-dc-gpu",
            now - 20 * DAY,
            "Active",
            HealthLevel::Healthy,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "DeviceClass",
                "metadata": { "name": "gpu.nvidia.com", "uid": "prod-dra-dc-gpu" },
                "spec": { "selectors": [{ "cel": { "expression": "device.driver == 'gpu.nvidia.com'" } }] }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_dra_slice,
            "prod-dra-slice-0",
            now - 20 * DAY,
            "Active",
            HealthLevel::Warning,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceSlice",
                "metadata": { "name": "slice-gpu-node-0", "uid": "prod-dra-slice-0" },
                "spec": {
                    "driver": "gpu.nvidia.com",
                    "nodeName": "ip-10-0-44-88.ec2.internal",
                    "pool": { "name": "h100-pool", "generation": 1, "resourceSliceCount": 1 },
                    "sharedCounters": [
                        {
                            "name": "mig-slices",
                            "counters": {
                                "mig-1g.10gb": { "value": "4" },
                                "mig-2g.20gb": { "value": "2" }
                            }
                        }
                    ],
                    "devices": [
                        {
                            "name": "gpu-0",
                            "basic": {
                                "attributes": {
                                    "model": { "string": "H100" },
                                    "migProfile": { "string": "mig-2g.20gb" },
                                    "resourceHealth": { "string": "Healthy" }
                                },
                                "consumesCounters": [
                                    { "counterSet": "mig-slices", "counters": { "mig-2g.20gb": { "value": "1" } } }
                                ]
                            }
                        },
                        {
                            "name": "gpu-1",
                            "taints": [
                                { "key": "nvidia.com/gpu-ecc-error", "value": "true", "effect": "NoSchedule" }
                            ],
                            "basic": {
                                "attributes": {
                                    "model": { "string": "H100" },
                                    "migProfile": { "string": "mig-1g.10gb" },
                                    "resourceHealth": { "string": "Unhealthy" }
                                },
                                "consumesCounters": [
                                    { "counterSet": "mig-slices", "counters": { "mig-1g.10gb": { "value": "1" } } }
                                ]
                            }
                        }
                    ]
                }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_dra_claim.clone(),
            "prod-dra-claim-alloc",
            now - 5 * DAY,
            "Allocated",
            HealthLevel::Healthy,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaim",
                "metadata": { "name": "llm-serving-gpu-claim", "namespace": "ml-inference", "uid": "prod-dra-claim-alloc" },
                "spec": { "devices": { "requests": [{ "name": "gpu", "deviceClassName": "gpu.nvidia.com" }] } },
                "status": {
                    "allocation": { "devices": { "results": [{ "request": "gpu", "driver": "gpu.nvidia.com", "pool": "h100-pool", "device": "gpu-0" }] } },
                    "reservedFor": [{ "resource": "pods", "name": "llm-serving-0", "uid": "pod-llm-0" }]
                }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_dra_claim.clone(),
            "prod-dra-claim-pending",
            now - DAY,
            "Pending",
            HealthLevel::Warning,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaim",
                "metadata": { "name": "vision-train-gpu-claim", "namespace": "ml-inference", "uid": "prod-dra-claim-pending" },
                "spec": { "devices": { "requests": [{ "name": "gpu", "deviceClassName": "gpu.nvidia.com" }] } },
                "status": {}
            }),
        );
        push_json_rec(
            r,
            cid,
            k_dra_claim,
            "prod-dra-claim-orphan",
            now - 3 * DAY,
            "Orphaned",
            HealthLevel::Warning,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaim",
                "metadata": { "name": "old-notebook-gpu-claim", "namespace": "ml-inference", "uid": "prod-dra-claim-orphan" },
                "spec": { "devices": { "requests": [{ "name": "gpu", "deviceClassName": "gpu.nvidia.com" }] } },
                "status": {
                    "allocation": { "devices": { "results": [{ "request": "gpu", "driver": "gpu.nvidia.com", "pool": "h100-pool", "device": "gpu-1" }] } },
                    "reservedFor": []
                }
            }),
        );
        push_json_rec(
            r,
            cid,
            k_dra_tpl,
            "prod-dra-tpl-0",
            now - 15 * DAY,
            "Active",
            HealthLevel::Healthy,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaimTemplate",
                "metadata": { "name": "inference-gpu-tpl", "namespace": "ml-inference", "uid": "prod-dra-tpl-0" },
                "spec": { "spec": { "devices": { "requests": [{ "name": "gpu", "deviceClassName": "gpu.nvidia.com" }] } } }
            }),
        );
    }

    // --- 3. Argo CD + Argo Rollouts + Redacted Settings ---
    push_json_rec(
        r,
        cid,
        k_argo_app.clone(),
        &format!("{prefix}-argo-app-multi"),
        now - 20 * DAY,
        "Synced",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": {
                "name": "payments-platform",
                "namespace": argo_ns,
                "uid": format!("{prefix}-argo-app-multi"),
                "ownerReferences": [{ "apiVersion": "argoproj.io/v1alpha1", "kind": "ApplicationSet", "name": "regional-services" }]
            },
            "spec": {
                "project": "payments",
                "sources": [
                    { "repoURL": "https://github.com/clustivo/platform-manifests.git", "path": "apps/payments", "targetRevision": "main" },
                    { "repoURL": "https://charts.clustivo.io", "chart": "payments-lib", "targetRevision": "2.4.1" }
                ],
                "destination": { "server": "https://kubernetes.default.svc", "namespace": app_ns }
            },
            "status": {
                "sync": { "status": "Synced", "revision": "a1b2c3d4" },
                "health": { "status": "Healthy" }
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_argo_app.clone(),
        &format!("{prefix}-argo-app-oos"),
        now - 12 * DAY,
        "OutOfSync",
        HealthLevel::Warning,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": { "name": "checkout-web", "namespace": argo_ns, "uid": format!("{prefix}-argo-app-oos") },
            "spec": {
                "project": "payments",
                "source": { "repoURL": "https://github.com/clustivo/checkout-web.git", "path": "deploy", "targetRevision": "main" },
                "destination": { "server": "https://kubernetes.default.svc", "namespace": app_ns }
            },
            "status": {
                "sync": { "status": "OutOfSync", "revision": "d4e5f6a7" },
                "health": { "status": "Progressing" }
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_argo_app,
        &format!("{prefix}-argo-app-deg"),
        now - 9 * DAY,
        "Degraded",
        HealthLevel::Error,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": { "name": "legacy-billing", "namespace": argo_ns, "uid": format!("{prefix}-argo-app-deg") },
            "spec": {
                "project": "payments",
                "source": { "repoURL": "https://github.com/clustivo/legacy-billing.git", "path": "k8s", "targetRevision": "release-1.4" },
                "destination": { "server": "https://kubernetes.default.svc", "namespace": app_ns }
            },
            "operation": { "sync": { "revision": "release-1.4", "prune": false } },
            "status": {
                "sync": { "status": "OutOfSync", "revision": "9988aabb" },
                "health": { "status": "Degraded", "message": "Deployment legacy-billing unavailable" }
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_argo_appset,
        &format!("{prefix}-argo-appset"),
        now - 25 * DAY,
        "Healthy",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "ApplicationSet",
            "metadata": { "name": "regional-services", "namespace": argo_ns, "uid": format!("{prefix}-argo-appset") },
            "spec": {
                "generators": [{ "list": { "elements": [{ "cluster": "us-east-1" }, { "cluster": "eu-west-1" }] } }],
                "template": { "metadata": { "name": "{{cluster}}-payments" } }
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_argo_proj,
        &format!("{prefix}-argo-proj"),
        now - 30 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "AppProject",
            "metadata": { "name": "payments", "namespace": argo_ns, "uid": format!("{prefix}-argo-proj") },
            "spec": {
                "description": "Payments platform GitOps boundary",
                "sourceRepos": ["https://github.com/clustivo/*", "https://charts.clustivo.io"],
                "destinations": [{ "namespace": app_ns, "server": "https://kubernetes.default.svc" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_rollout,
        &format!("{prefix}-rollout-canary"),
        now - 7 * DAY,
        "Paused",
        HealthLevel::Warning,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Rollout",
            "metadata": { "name": "checkout-api", "namespace": app_ns, "uid": format!("{prefix}-rollout-canary") },
            "spec": {
                "replicas": 6,
                "paused": true,
                "strategy": {
                    "canary": {
                        "steps": [
                            { "setWeight": 10 },
                            { "pause": { "duration": "5m" } },
                            { "analysis": { "templates": [{ "templateName": "success-rate" }] } },
                            { "pause": {} },
                            { "setWeight": 100 }
                        ]
                    }
                }
            },
            "status": {
                "phase": "Paused",
                "currentStepIndex": 3,
                "stableRS": "checkout-api-6f4b8c9d",
                "canaryRS": "checkout-api-7a2e1f04",
                "pauseConditions": [{ "reason": "CanaryPauseStep" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_analysis_tpl,
        &format!("{prefix}-analysis-tpl"),
        now - 10 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "AnalysisTemplate",
            "metadata": { "name": "success-rate", "namespace": app_ns, "uid": format!("{prefix}-analysis-tpl") },
            "spec": { "metrics": [{ "name": "http-success-rate", "provider": { "prometheus": { "address": "http://prometheus:9090" } } }] }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_analysis_run,
        &format!("{prefix}-analysis-run"),
        now - 2 * 60_000,
        "Successful",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "AnalysisRun",
            "metadata": { "name": "checkout-api-canary-run", "namespace": app_ns, "uid": format!("{prefix}-analysis-run") },
            "spec": { "metrics": [{ "name": "http-success-rate", "provider": { "prometheus": { "address": "http://prometheus:9090" } } }] },
            "status": { "phase": "Successful", "metricResults": [{ "name": "http-success-rate", "phase": "Successful", "count": 5, "successful": 5, "failed": 0 }] }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_experiment,
        &format!("{prefix}-exp-shadow"),
        now - 3 * DAY,
        "Running",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Experiment",
            "metadata": { "name": "checkout-shadow-exp", "namespace": app_ns, "uid": format!("{prefix}-exp-shadow") },
            "spec": { "duration": "15m", "templates": [{ "name": "baseline" }, { "name": "canary" }] },
            "status": { "phase": "Running" }
        }),
    );
    // Argo CD Settings Secrets (dummy sentinel values verify strict allowlist redaction!) & ConfigMaps
    push_json_rec(
        r,
        cid,
        k_secret.clone(),
        &format!("{prefix}-argo-repo-secret"),
        now - 30 * DAY,
        "Opaque",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "repo-platform-manifests",
                "namespace": argo_ns,
                "uid": format!("{prefix}-argo-repo-secret"),
                "labels": { "argocd.argoproj.io/secret-type": "repository" }
            },
            "data": {
                "url": b64_encode(b"https://github.com/clustivo/platform-manifests.git"),
                "type": b64_encode(b"git"),
                "project": b64_encode(b"payments"),
                "password": b64_encode(b"SUPER-SECRET-ARGO-REPO-TOKEN-DO-NOT-LEAK"),
                "sshPrivateKey": b64_encode(b"PRIVATE-SSH-KEY-SENTINEL-DO-NOT-LEAK")
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_secret,
        &format!("{prefix}-argo-cluster-secret"),
        now - 30 * DAY,
        "Opaque",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "cluster-in-cluster",
                "namespace": argo_ns,
                "uid": format!("{prefix}-argo-cluster-secret"),
                "labels": { "argocd.argoproj.io/secret-type": "cluster" }
            },
            "data": {
                "name": b64_encode(b"in-cluster"),
                "server": b64_encode(b"https://kubernetes.default.svc"),
                "config": b64_encode(b"{\"bearerToken\":\"ARGO-CLUSTER-BEARER-SENTINEL-DO-NOT-LEAK\"}")
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_cm.clone(),
        &format!("{prefix}-argocd-cm"),
        now - 30 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "argocd-cm", "namespace": argo_ns, "uid": format!("{prefix}-argocd-cm") },
            "data": { "url": "https://argocd.clustivo.example", "timeout.reconciliation": "180s" }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_cm.clone(),
        &format!("{prefix}-argocd-rbac-cm"),
        now - 30 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "argocd-rbac-cm", "namespace": argo_ns, "uid": format!("{prefix}-argocd-rbac-cm") },
            "data": { "policy.default": "role:readonly" }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_cm,
        &format!("{prefix}-argocd-gpg-cm"),
        now - 30 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "argocd-gpg-keys-cm", "namespace": argo_ns, "uid": format!("{prefix}-argocd-gpg-cm") },
            "data": { "4AEE18F83AFDEB23": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n...\n-----END PGP PUBLIC KEY BLOCK-----" }
        }),
    );

    // --- 4. Flux CD v1/v2 lineage + notifications ---
    push_json_rec(
        r,
        cid,
        k_flux_git,
        &format!("{prefix}-flux-git"),
        now - 25 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "source.toolkit.fluxcd.io/v1",
            "kind": "GitRepository",
            "metadata": { "name": "flux-system", "namespace": flux_ns, "uid": format!("{prefix}-flux-git") },
            "spec": { "url": "https://github.com/clustivo/fleet-gitops.git", "ref": { "branch": "main" }, "interval": "1m" },
            "status": {
                "artifact": {
                    "revision": "main@sha1:a1b2c3d4e5",
                    "size": 3_879_731,
                    "digest": "sha256:a1b2c3d4e5f60718293a",
                    "lastUpdateTime": "2026-12-23T17:40:00Z"
                },
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Succeeded", "message": "stored artifact for revision main@sha1:a1b2c3d4e5" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_helm_repo,
        &format!("{prefix}-flux-helmrepo"),
        now - 25 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "source.toolkit.fluxcd.io/v1",
            "kind": "HelmRepository",
            "metadata": { "name": "bitnami", "namespace": flux_ns, "uid": format!("{prefix}-flux-helmrepo") },
            "spec": { "url": "https://charts.bitnami.com/bitnami", "interval": "10m" },
            "status": {
                "artifact": {
                    "revision": "sha256:99887766",
                    "size": 42_467_328,
                    "digest": "sha256:99887766554433221100",
                    "lastUpdateTime": "2026-12-23T17:35:00Z"
                },
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Succeeded" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_kustom.clone(),
        &format!("{prefix}-flux-ks-infra"),
        now - 20 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
            "kind": "Kustomization",
            "metadata": { "name": "infrastructure", "namespace": flux_ns, "uid": format!("{prefix}-flux-ks-infra") },
            "spec": {
                "interval": "10m",
                "timeout": "5m",
                "path": "./infra",
                "targetNamespace": "ingress-nginx",
                "serviceAccountName": "kustomize-controller",
                "sourceRef": { "kind": "GitRepository", "name": "flux-system" }
            },
            "status": {
                "lastAppliedRevision": "main@sha1:a1b2c3d4e5",
                "lastAttemptedRevision": "main@sha1:a1b2c3d4e5",
                "inventory": {
                    "entries": [
                        { "id": "ingress-nginx_ingress-nginx-controller_apps_Deployment", "v": "v1" },
                        { "id": "default_web-frontend_apps_Deployment", "v": "v1" }
                    ]
                },
                "conditions": [
                    { "type": "Ready", "status": "True", "reason": "ReconciliationSucceeded", "message": "Applied revision main@sha1:a1b2c3d4e5", "lastTransitionTime": "2026-12-23T17:38:00Z" },
                    { "type": "Healthy", "status": "True", "reason": "HealthCheckSucceeded", "message": "All 2 workloads are current", "lastTransitionTime": "2026-12-23T17:38:05Z" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_kustom.clone(),
        &format!("{prefix}-flux-ks-apps"),
        now - 10 * DAY,
        "Failed",
        HealthLevel::Error,
        json!({
            "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
            "kind": "Kustomization",
            "metadata": { "name": "apps", "namespace": app_ns, "uid": format!("{prefix}-flux-ks-apps") },
            "spec": {
                "interval": "5m",
                "timeout": "3m",
                "path": "./apps",
                "targetNamespace": app_ns,
                "serviceAccountName": "apps-reconciler",
                "dependsOn": [{ "name": "infrastructure", "namespace": flux_ns }],
                "sourceRef": { "kind": "GitRepository", "name": "flux-system", "namespace": flux_ns }
            },
            "status": {
                "lastAppliedRevision": "main@sha1:89ab01cd23",
                "lastAttemptedRevision": "main@sha1:a1b2c3d4e5",
                "inventory": {
                    "entries": [
                        { "id": format!("{app_ns}_billing-worker_apps_Deployment"), "v": "v1" },
                        { "id": format!("{app_ns}_checkout-api_apps_Deployment"), "v": "v1" }
                    ]
                },
                "conditions": [
                    { "type": "Ready", "status": "False", "reason": "HealthCheckFailed", "message": "Health check failed for Deployment/billing-worker", "lastTransitionTime": "2026-12-23T17:42:00Z" },
                    { "type": "Healthy", "status": "False", "reason": "OOMKilled", "message": "Container billing-worker exited with code 137", "lastTransitionTime": "2026-12-23T17:42:00Z" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_kustom,
        &format!("{prefix}-flux-ks-legacy"),
        now - 12 * DAY,
        "Suspended",
        HealthLevel::Unknown,
        json!({
            "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
            "kind": "Kustomization",
            "metadata": {
                "name": "legacy-batch",
                "namespace": app_ns,
                "uid": format!("{prefix}-flux-ks-legacy"),
                "annotations": {
                    "clustivo.io/suspendedBy": "alice",
                    "clustivo.io/suspendedAt": "2026-12-21T09:15:00Z"
                }
            },
            "spec": {
                "interval": "15m",
                "path": "./legacy",
                "suspend": true,
                "sourceRef": { "kind": "GitRepository", "name": "flux-system", "namespace": flux_ns }
            },
            "status": {
                "lastAppliedRevision": "main@sha1:77aa66bb55",
                "conditions": [
                    { "type": "Ready", "status": "True", "reason": "ReconciliationSucceeded", "message": "Paused for Q4 freeze" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_hr,
        &format!("{prefix}-flux-hr-redis"),
        now - 18 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "helm.toolkit.fluxcd.io/v2",
            "kind": "HelmRelease",
            "metadata": { "name": "redis", "namespace": app_ns, "uid": format!("{prefix}-flux-hr-redis") },
            "spec": {
                "interval": "5m",
                "timeout": "5m",
                "targetNamespace": app_ns,
                "chart": {
                    "spec": {
                        "chart": "redis",
                        "version": "19.5.0",
                        "sourceRef": { "kind": "HelmRepository", "name": "bitnami", "namespace": flux_ns }
                    }
                },
                "values": {
                    "architecture": "replication",
                    "auth": { "enabled": true, "password": "super-secret-inline-password" },
                    "replica": { "replicaCount": 3 }
                },
                "valuesFrom": [
                    { "kind": "ConfigMap", "name": "redis-tuning", "valuesKey": "values.yaml" },
                    { "kind": "Secret", "name": "redis-auth", "valuesKey": "auth.yaml", "optional": false }
                ]
            },
            "status": {
                "lastAppliedRevision": "19.5.0",
                "lastAttemptedRevision": "19.5.0",
                "history": [
                    {
                        "version": 4,
                        "chartName": "redis",
                        "chartVersion": "19.5.0",
                        "appVersion": "7.2.5",
                        "configDigest": "sha256:44556677aabb",
                        "status": "deployed",
                        "firstDeployed": "2026-12-20T12:00:00Z",
                        "lastDeployed": "2026-12-23T17:00:00Z"
                    },
                    {
                        "version": 3,
                        "chartName": "redis",
                        "chartVersion": "19.4.1",
                        "appVersion": "7.2.4",
                        "configDigest": "sha256:11223344ccdd",
                        "status": "superseded",
                        "firstDeployed": "2026-12-01T08:30:00Z",
                        "lastDeployed": "2026-12-01T08:30:00Z"
                    }
                ],
                "conditions": [
                    { "type": "Ready", "status": "True", "reason": "UpgradeSucceeded", "message": "Helm upgrade succeeded for release payments/redis.v4", "lastTransitionTime": "2026-12-23T17:00:12Z" },
                    { "type": "Released", "status": "True", "reason": "UpgradeSucceeded", "message": "Release revision 4 deployed", "lastTransitionTime": "2026-12-23T17:00:12Z" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_report,
        &format!("{prefix}-flux-report"),
        now - HOUR,
        "Installed",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "fluxcd.controlplane.io/v1",
            "kind": "FluxReport",
            "metadata": { "name": "flux", "namespace": flux_ns, "uid": format!("{prefix}-flux-report") },
            "spec": {
                "distribution": {
                    "version": "v2.6.0",
                    "status": "Installed",
                    "managedBy": "flux-operator"
                },
                "sync": {
                    "path": "clusters/prod-us-east",
                    "source": "main@sha1:a1b2c3d4e5",
                    "status": "Ready"
                },
                "components": [
                    { "name": "source-controller", "ready": true, "image": "ghcr.io/fluxcd/source-controller:v1.5.0@sha256:aaa111" },
                    { "name": "kustomize-controller", "ready": true, "image": "ghcr.io/fluxcd/kustomize-controller:v1.5.1@sha256:bbb222" },
                    { "name": "helm-controller", "ready": true, "image": "ghcr.io/fluxcd/helm-controller:v1.2.0@sha256:ccc333" },
                    { "name": "notification-controller", "ready": true, "image": "ghcr.io/fluxcd/notification-controller:v1.5.0@sha256:ddd444" },
                    { "name": "image-automation-controller", "ready": true, "image": "ghcr.io/fluxcd/image-automation-controller:v0.40.0@sha256:eee555" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_resourceset,
        &format!("{prefix}-flux-rset-tenants"),
        now - 8 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "fluxcd.controlplane.io/v1",
            "kind": "ResourceSet",
            "metadata": { "name": "tenant-apps", "namespace": flux_ns, "uid": format!("{prefix}-flux-rset-tenants") },
            "spec": {
                "inputs": [
                    { "tenant": "payments", "tier": "gold" },
                    { "tenant": "search", "tier": "silver" },
                    { "tenant": "analytics", "tier": "bronze" }
                ],
                "inputsFrom": [
                    { "kind": "ResourceSetInputProvider", "name": "github-prs" }
                ],
                "schedule": [
                    { "cron": "0 9 * * 1-4", "timeZone": "UTC", "window": "8h" }
                ]
            },
            "status": {
                "lastAppliedRevision": "sha256:rset001122",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "ReconciliationSucceeded", "message": "Applied 3 tenant inputs" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_input_provider,
        &format!("{prefix}-flux-rsip-prs"),
        now - 8 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "fluxcd.controlplane.io/v1",
            "kind": "ResourceSetInputProvider",
            "metadata": { "name": "github-prs", "namespace": flux_ns, "uid": format!("{prefix}-flux-rsip-prs") },
            "spec": {
                "type": "GitHubPullRequest",
                "url": "https://github.com/clustivo/fleet-gitops"
            },
            "status": {
                "exportedInputs": [
                    { "id": "pr-412" },
                    { "id": "pr-419" }
                ],
                "conditions": [{ "type": "Ready", "status": "True", "reason": "ReconciliationSucceeded", "message": "Exported 2 PR preview inputs" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_img_repo,
        &format!("{prefix}-flux-img-repo"),
        now - 10 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "image.toolkit.fluxcd.io/v1",
            "kind": "ImageRepository",
            "metadata": { "name": "billing-img", "namespace": flux_ns, "uid": format!("{prefix}-flux-img-repo") },
            "spec": { "image": "ghcr.io/clustivo/billing-worker", "interval": "5m" },
            "status": {
                "lastScanResult": { "tagCount": 48, "scanTime": "2026-12-23T17:41:00Z" },
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Succeeded", "message": "successful scan: found 48 tags" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_img_policy,
        &format!("{prefix}-flux-img-policy"),
        now - 10 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "image.toolkit.fluxcd.io/v1",
            "kind": "ImagePolicy",
            "metadata": { "name": "billing-semver", "namespace": flux_ns, "uid": format!("{prefix}-flux-img-policy") },
            "spec": { "imageRepositoryRef": { "name": "billing-img" }, "policy": { "semver": { "range": ">=4.0.0 <5.0.0" } } },
            "status": {
                "latestRef": { "name": "ghcr.io/clustivo/billing-worker", "tag": "v4.19.0" },
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Succeeded", "message": "Latest image tag resolved to v4.19.0" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_img_auto,
        &format!("{prefix}-flux-img-auto"),
        now - 10 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "image.toolkit.fluxcd.io/v1",
            "kind": "ImageUpdateAutomation",
            "metadata": { "name": "fleet-auto", "namespace": flux_ns, "uid": format!("{prefix}-flux-img-auto") },
            "spec": {
                "sourceRef": { "kind": "GitRepository", "name": "flux-system" },
                "git": { "checkout": { "ref": { "branch": "main" } }, "push": { "branch": "main" } }
            },
            "status": {
                "lastPushCommit": "a1b2c3d4",
                "lastPushTime": "2026-12-23T17:30:00Z",
                "conditions": [{ "type": "Ready", "status": "True", "reason": "Succeeded", "message": "Committed image update billing-worker:v4.19.0" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_alert,
        &format!("{prefix}-flux-alert"),
        now - 15 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
            "kind": "Alert",
            "metadata": { "name": "platform-slack-alert", "namespace": flux_ns, "uid": format!("{prefix}-flux-alert") },
            "spec": {
                "providerRef": { "name": "slack-ops" },
                "eventSeverity": "error",
                "eventSources": [{ "kind": "Kustomization", "name": "*" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_provider,
        &format!("{prefix}-flux-provider"),
        now - 15 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
            "kind": "Provider",
            "metadata": { "name": "slack-ops", "namespace": flux_ns, "uid": format!("{prefix}-flux-provider") },
            "spec": { "type": "slack", "channel": "gitops-alerts" }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_flux_receiver,
        &format!("{prefix}-flux-receiver"),
        now - 15 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
            "kind": "Receiver",
            "metadata": { "name": "github-webhook", "namespace": flux_ns, "uid": format!("{prefix}-flux-receiver") },
            "spec": { "type": "github", "resources": [{ "kind": "GitRepository", "name": "flux-system" }] },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
        }),
    );

    // --- 5. External Secrets Operator (zero plaintext secrets leaked!) ---
    push_json_rec(
        r,
        cid,
        k_eso_es.clone(),
        &format!("{prefix}-eso-es-ok"),
        now - 14 * DAY,
        "SecretSynced",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": { "name": "payments-db-creds", "namespace": app_ns, "uid": format!("{prefix}-eso-es-ok") },
            "spec": {
                "refreshInterval": "1h",
                "secretStoreRef": { "name": "aws-secrets-manager", "kind": "ClusterSecretStore" },
                "target": { "name": "payments-db-creds", "creationPolicy": "Owner" },
                "data": [{ "secretKey": "password", "remoteRef": { "key": "prod/payments/db", "property": "password" } }]
            },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True", "reason": "SecretSynced", "message": "Secret was synced" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_es,
        &format!("{prefix}-eso-es-err"),
        now - 8 * DAY,
        "SecretSyncedError",
        HealthLevel::Error,
        json!({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": { "name": "stripe-webhook-key", "namespace": app_ns, "uid": format!("{prefix}-eso-es-err") },
            "spec": {
                "refreshInterval": "15m",
                "secretStoreRef": { "name": "vault-payments", "kind": "SecretStore" },
                "target": { "name": "stripe-webhook-key", "creationPolicy": "Owner" }
            },
            "status": {
                "conditions": [{ "type": "Ready", "status": "False", "reason": "SecretSyncedError", "message": "vault permission denied at secret/data/stripe" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_ss,
        &format!("{prefix}-eso-ss"),
        now - 20 * DAY,
        "Valid",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "external-secrets.io/v1",
            "kind": "SecretStore",
            "metadata": { "name": "vault-payments", "namespace": app_ns, "uid": format!("{prefix}-eso-ss") },
            "spec": { "provider": { "vault": { "server": "https://vault.internal:8200", "path": "secret", "version": "v2" } } },
            "status": { "conditions": [{ "type": "Ready", "status": "True", "reason": "Valid" }] }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_css,
        &format!("{prefix}-eso-css"),
        now - 25 * DAY,
        "Valid",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "external-secrets.io/v1",
            "kind": "ClusterSecretStore",
            "metadata": { "name": "aws-secrets-manager", "uid": format!("{prefix}-eso-css") },
            "spec": { "provider": { "aws": { "service": "SecretsManager", "region": "us-east-1" } } },
            "status": { "conditions": [{ "type": "Ready", "status": "True", "reason": "Valid" }] }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_ces,
        &format!("{prefix}-eso-ces"),
        now - 12 * DAY,
        "Ready",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "external-secrets.io/v1alpha1",
            "kind": "ClusterExternalSecret",
            "metadata": { "name": "global-ca-bundle", "uid": format!("{prefix}-eso-ces") },
            "spec": { "refreshTime": "1h", "externalSecretName": "corp-ca-bundle" },
            "status": { "provisionedNamespaces": [app_ns, eso_ns], "failedNamespaces": [] }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_ps,
        &format!("{prefix}-eso-ps"),
        now - 9 * DAY,
        "Synced",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "external-secrets.io/v1alpha1",
            "kind": "PushSecret",
            "metadata": { "name": "audit-signing-key", "namespace": app_ns, "uid": format!("{prefix}-eso-ps") },
            "spec": {
                "refreshInterval": "2h",
                "secretStoreRefs": [{ "name": "aws-secrets-manager", "kind": "ClusterSecretStore" }],
                "selector": { "secret": { "name": "audit-signing-local" } }
            },
            "status": { "conditions": [{ "type": "Ready", "status": "True", "reason": "Synced" }] }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_gen_pw,
        &format!("{prefix}-eso-gen-pw"),
        now - 10 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "Password",
            "metadata": { "name": "app-db-password-gen", "namespace": eso_ns, "uid": format!("{prefix}-eso-gen-pw") },
            "spec": { "length": 32, "digits": 6, "symbols": 4 }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_gen_fake,
        &format!("{prefix}-eso-gen-fake"),
        now - 10 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "Fake",
            "metadata": { "name": "dev-fake-secret-gen", "namespace": eso_ns, "uid": format!("{prefix}-eso-gen-fake") },
            "spec": { "data": { "token": "[REDACTED]" } }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_eso_gen_wh,
        &format!("{prefix}-eso-gen-wh"),
        now - 10 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "generators.external-secrets.io/v1alpha1",
            "kind": "Webhook",
            "metadata": { "name": "ephemeral-token-webhook", "namespace": eso_ns, "uid": format!("{prefix}-eso-gen-wh") },
            "spec": {
                "url": "https://tokens.internal.clustivo.example/issue",
                "method": "POST",
                "headers": { "Authorization": "[REDACTED]" }
            }
        }),
    );

    if full {
        seed_p0_k8s136_fixtures(cid, r, discovered_kinds, now);
    }
}

/// Seeds K8s 1.35–1.36 `PodCertificateRequest` and Kueue/JobSet fixtures (`P0-5`)
/// on the primary mock production cluster.
fn seed_p0_k8s136_fixtures(
    cid: &ClusterId,
    r: &mut BTreeMap<String, Vec<ResourceRecord>>,
    discovered_kinds: &mut Vec<ResourceKindRef>,
    now: i64,
) {
    let k_pcr = kind(
        "certificates.k8s.io",
        "v1beta1",
        "PodCertificateRequest",
        "podcertificaterequests",
        true,
        &["pcr"],
        ResourceCategory::Rbac,
    );
    let k_cq = kind(
        "kueue.x-k8s.io",
        "v1beta1",
        "ClusterQueue",
        "clusterqueues",
        false,
        &["cq"],
        ResourceCategory::Custom,
    );
    let k_lq = kind(
        "kueue.x-k8s.io",
        "v1beta1",
        "LocalQueue",
        "localqueues",
        true,
        &["lq"],
        ResourceCategory::Custom,
    );
    let k_wl = kind(
        "kueue.x-k8s.io",
        "v1beta1",
        "Workload",
        "workloads",
        true,
        &["wl"],
        ResourceCategory::Custom,
    );
    let k_rf = kind(
        "kueue.x-k8s.io",
        "v1beta1",
        "ResourceFlavor",
        "resourceflavors",
        false,
        &["rf"],
        ResourceCategory::Custom,
    );
    let k_js = kind(
        "jobset.x-k8s.io",
        "v1alpha2",
        "JobSet",
        "jobsets",
        true,
        &["js"],
        ResourceCategory::Custom,
    );

    for k in [&k_pcr, &k_cq, &k_lq, &k_wl, &k_rf, &k_js] {
        if !discovered_kinds
            .iter()
            .any(|existing| existing.canonical_key() == k.canonical_key())
        {
            discovered_kinds.push(k.clone());
        }
    }

    let ts = crate::real_helpers::format_rfc3339_utc;
    let issued_healthy_before = ts(now - DAY);
    let issued_healthy_after = ts(now + 14 * DAY);
    let issued_expiring_before = ts(now - 5 * DAY);
    let issued_expiring_after = ts(now + 2 * DAY);

    // 1. PodCertificateRequests (healthy, expiring soon, pending, failed)
    push_json_rec(
        r,
        cid,
        k_pcr.clone(),
        "prod-pcr-healthy",
        now - DAY,
        "Issued",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "kind": "PodCertificateRequest",
            "metadata": { "name": "billing-worker-pcr", "namespace": "payments", "uid": "prod-pcr-healthy" },
            "spec": {
                "podName": "billing-worker-6a1f9c-x2",
                "podUID": "pod-billing-2",
                "nodeName": "ip-10-0-12-41.ec2.internal",
                "serviceAccountName": "billing-worker-sa",
                "signerName": "spiffe.clustivo.internal/workload-identity"
            },
            "status": {
                "notBefore": issued_healthy_before,
                "notAfter": issued_healthy_after,
                "conditions": [{ "type": "Issued", "status": "True", "message": "Short-lived SPIFFE certificate issued" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_pcr.clone(),
        "prod-pcr-expiring",
        now - 5 * DAY,
        "Issued",
        HealthLevel::Warning,
        json!({
            "apiVersion": "certificates.k8s.io/v1alpha1",
            "kind": "PodCertificateRequest",
            "metadata": { "name": "checkout-api-pcr", "namespace": "payments", "uid": "prod-pcr-expiring" },
            "spec": {
                "podName": "checkout-api-7f9b8c-a1",
                "podUID": "pod-checkout-1",
                "nodeName": "ip-10-0-12-41.ec2.internal",
                "serviceAccountName": "checkout-api-sa",
                "signerName": "spiffe.clustivo.internal/workload-identity"
            },
            "status": {
                "notBefore": issued_expiring_before,
                "notAfter": issued_expiring_after,
                "conditions": [{ "type": "Issued", "status": "True", "message": "Refresh window approaching (<72h remaining)" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_pcr.clone(),
        "prod-pcr-pending",
        now - 20 * MIN,
        "Pending",
        HealthLevel::Warning,
        json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "kind": "PodCertificateRequest",
            "metadata": { "name": "llm-serving-pcr", "namespace": "ml-inference", "uid": "prod-pcr-pending" },
            "spec": {
                "podName": "llm-serving-0",
                "podUID": "pod-llm-0",
                "nodeName": "ip-10-0-44-88.ec2.internal",
                "serviceAccountName": "llm-serving-sa",
                "signerName": "spiffe.clustivo.internal/gpu-identity"
            },
            "status": {
                "conditions": [{ "type": "Issued", "status": "False", "message": "Waiting for attestation signer approval" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_pcr,
        "prod-pcr-failed",
        now - HOUR,
        "Failed",
        HealthLevel::Error,
        json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "kind": "PodCertificateRequest",
            "metadata": { "name": "ingress-gw-pcr", "namespace": "platform", "uid": "prod-pcr-failed" },
            "spec": {
                "podName": "ingress-gw-0",
                "podUID": "pod-ing-0",
                "nodeName": "ip-10-0-25-17.ec2.internal",
                "serviceAccountName": "ingress-gw-sa",
                "signerName": "spiffe.clustivo.internal/workload-identity"
            },
            "status": {
                "conditions": [{ "type": "Failed", "status": "True", "message": "CSR key algorithm rejected: require ECDSA P-256" }]
            }
        }),
    );

    // 2. Kueue ResourceFlavor, ClusterQueues, LocalQueues, Workloads & JobSets
    push_json_rec(
        r,
        cid,
        k_rf,
        "prod-kueue-rf-h100",
        now - 30 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "ResourceFlavor",
            "metadata": { "name": "h100-sxm", "uid": "prod-kueue-rf-h100" },
            "spec": { "nodeLabels": { "nvidia.com/gpu.product": "H100-SXM5-80GB" } }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_cq.clone(),
        "prod-kueue-cq-gpu",
        now - 30 * DAY,
        "Active",
        HealthLevel::Warning,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "ClusterQueue",
            "metadata": { "name": "gpu-h100-cq", "uid": "prod-kueue-cq-gpu" },
            "spec": {
                "cohort": "ml-prod",
                "resourceGroups": [{
                    "coveredResources": ["nvidia.com/gpu", "cpu", "memory"],
                    "flavors": [{
                        "name": "h100-sxm",
                        "resources": [
                            { "name": "nvidia.com/gpu", "nominalQuota": "8", "borrowingLimit": "2" },
                            { "name": "cpu", "nominalQuota": "64" },
                            { "name": "memory", "nominalQuota": "512Gi" }
                        ]
                    }]
                }]
            },
            "status": {
                "admittedWorkloads": 2,
                "pendingWorkloads": 1,
                "reservingWorkloads": 0,
                "conditions": [{ "type": "Active", "status": "True" }],
                "flavorsUsage": [{
                    "name": "h100-sxm",
                    "resources": [
                        { "name": "nvidia.com/gpu", "total": "8" },
                        { "name": "cpu", "total": "48" },
                        { "name": "memory", "total": "384Gi" }
                    ]
                }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_cq,
        "prod-kueue-cq-cpu",
        now - 30 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "ClusterQueue",
            "metadata": { "name": "cpu-batch-cq", "uid": "prod-kueue-cq-cpu" },
            "spec": {
                "cohort": "ml-prod",
                "resourceGroups": [{
                    "coveredResources": ["cpu", "memory"],
                    "flavors": [{
                        "name": "default-cpu",
                        "resources": [
                            { "name": "cpu", "nominalQuota": "32" },
                            { "name": "memory", "nominalQuota": "128Gi" }
                        ]
                    }]
                }]
            },
            "status": {
                "admittedWorkloads": 1,
                "pendingWorkloads": 0,
                "conditions": [{ "type": "Active", "status": "True" }],
                "flavorsUsage": [{
                    "name": "default-cpu",
                    "resources": [
                        { "name": "cpu", "total": "12" },
                        { "name": "memory", "total": "32Gi" }
                    ]
                }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_lq.clone(),
        "prod-kueue-lq-llm",
        now - 25 * DAY,
        "Active",
        HealthLevel::Warning,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "LocalQueue",
            "metadata": { "name": "team-llm-lq", "namespace": "ml-inference", "uid": "prod-kueue-lq-llm" },
            "spec": { "clusterQueue": "gpu-h100-cq" },
            "status": {
                "admittedWorkloads": 2,
                "pendingWorkloads": 1,
                "conditions": [{ "type": "Active", "status": "True" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_lq,
        "prod-kueue-lq-eval",
        now - 25 * DAY,
        "Active",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "LocalQueue",
            "metadata": { "name": "batch-eval-lq", "namespace": "ml-inference", "uid": "prod-kueue-lq-eval" },
            "spec": { "clusterQueue": "cpu-batch-cq" },
            "status": {
                "admittedWorkloads": 1,
                "pendingWorkloads": 0,
                "conditions": [{ "type": "Active", "status": "True" }]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_wl.clone(),
        "prod-kueue-wl-llm",
        now - 6 * HOUR,
        "Admitted",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "Workload",
            "metadata": {
                "name": "wl-llm-serve-7b",
                "namespace": "ml-inference",
                "uid": "prod-kueue-wl-llm",
                "ownerReferences": [{ "kind": "JobSet", "name": "llm-pretrain-js" }]
            },
            "spec": {
                "queueName": "team-llm-lq",
                "priority": 100,
                "podSets": [{
                    "name": "workers",
                    "count": 4,
                    "template": { "spec": { "containers": [{ "resources": { "requests": { "nvidia.com/gpu": "1", "cpu": "4", "memory": "32Gi" } } }] } }
                }]
            },
            "status": {
                "admission": { "clusterQueue": "gpu-h100-cq" },
                "conditions": [
                    { "type": "QuotaReserved", "status": "True" },
                    { "type": "Admitted", "status": "True", "message": "Workload admitted to gpu-h100-cq" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_wl.clone(),
        "prod-kueue-wl-pending",
        now - 30 * MIN,
        "Pending",
        HealthLevel::Warning,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "Workload",
            "metadata": {
                "name": "wl-vision-eval",
                "namespace": "ml-inference",
                "uid": "prod-kueue-wl-pending",
                "ownerReferences": [{ "kind": "Job", "name": "vision-eval-job" }]
            },
            "spec": {
                "queueName": "team-llm-lq",
                "priority": 50,
                "podSets": [{
                    "name": "eval",
                    "count": 2,
                    "template": { "spec": { "containers": [{ "resources": { "requests": { "nvidia.com/gpu": "1", "cpu": "2", "memory": "16Gi" } } }] } }
                }]
            },
            "status": {
                "conditions": [
                    { "type": "QuotaReserved", "status": "False", "reason": "Pending", "message": "Insufficient nvidia.com/gpu quota in ClusterQueue gpu-h100-cq (8/8 allocated)" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_wl,
        "prod-kueue-wl-preempted",
        now - 2 * HOUR,
        "Preempted",
        HealthLevel::Error,
        json!({
            "apiVersion": "kueue.x-k8s.io/v1beta1",
            "kind": "Workload",
            "metadata": {
                "name": "wl-preempted-sweep",
                "namespace": "ml-inference",
                "uid": "prod-kueue-wl-preempted",
                "ownerReferences": [{ "kind": "Job", "name": "hparam-sweep-4" }]
            },
            "spec": {
                "queueName": "team-llm-lq",
                "priority": 10,
                "podSets": [{
                    "name": "sweep",
                    "count": 4,
                    "template": { "spec": { "containers": [{ "resources": { "requests": { "nvidia.com/gpu": "1", "cpu": "4", "memory": "16Gi" } } }] } }
                }]
            },
            "status": {
                "conditions": [
                    { "type": "Evicted", "status": "True", "reason": "Preempted", "message": "Preempted by higher-priority workload ml-inference/wl-llm-serve-7b" }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_js.clone(),
        "prod-jobset-llm",
        now - 6 * HOUR,
        "Running",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "jobset.x-k8s.io/v1alpha2",
            "kind": "JobSet",
            "metadata": {
                "name": "llm-pretrain-js",
                "namespace": "ml-inference",
                "uid": "prod-jobset-llm",
                "labels": { "kueue.x-k8s.io/queue-name": "team-llm-lq" }
            },
            "spec": {
                "replicatedJobs": [
                    { "name": "leader", "replicas": 1 },
                    { "name": "workers", "replicas": 4 }
                ]
            },
            "status": {
                "replicatedJobsStatus": [
                    { "name": "leader", "ready": 1, "active": 1, "succeeded": 0, "failed": 0 },
                    { "name": "workers", "ready": 3, "active": 4, "succeeded": 0, "failed": 0 }
                ]
            }
        }),
    );
    push_json_rec(
        r,
        cid,
        k_js,
        "prod-jobset-eval",
        now - 2 * DAY,
        "Completed",
        HealthLevel::Healthy,
        json!({
            "apiVersion": "jobset.x-k8s.io/v1alpha2",
            "kind": "JobSet",
            "metadata": {
                "name": "eval-benchmark-js",
                "namespace": "ml-inference",
                "uid": "prod-jobset-eval",
                "labels": { "kueue.x-k8s.io/queue-name": "batch-eval-lq" }
            },
            "spec": {
                "replicatedJobs": [
                    { "name": "runners", "replicas": 2 }
                ]
            },
            "status": {
                "replicatedJobsStatus": [
                    { "name": "runners", "ready": 0, "active": 0, "succeeded": 2, "failed": 0 }
                ]
            }
        }),
    );
}

//! Deterministic multi-cluster mock seed dataset powering [`crate::mock::MockCoreBackend`],
//! headless GUI layout audits, and demo/preview mode.

use std::collections::BTreeMap;

use clustivo_types::{
    AppConfig, CapacityRow, CapacityRowLevel, ClusterCatalogEntry, ClusterConnectionState,
    ClusterEnvironment, ClusterId, ClusterUserSettings, ControlPlaneComponent,
    ControlPlaneComponentStatus, ControlPlaneHealth, DerivedPodHealth, HealthLevel,
    HelmHookSummary, HelmReleaseDetail, HelmReleaseSummary, HelmStorageDriver, MetricPoint,
    MetricUnit, MetricsSeries, MetricsSourceKind, ObjectKey, PodStateBreakdown, PodTriageCard,
    PodTriageCause, RbacBindingEntry, RbacEffectiveSummary, RbacRuleEntry, RbacSubjectKind,
    RbacSubjectNode, RbacSubjectTree, ReachabilityCell, ReachabilityMatrix, ReachabilityVerdict,
    ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid, SanitizerFinding,
    SanitizerReport, SanitizerSeverity,
};
use serde_json::json;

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
        summary_json: Some(json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": name, "uid": uid },
            "status": {
                "allocatable": {
                    "cpu": format!("{cpu_alloc}m"),
                    "memory": format!("{}Mi", mem_alloc / MIB),
                    "nvidia.com/gpu": gpu.to_string()
                }
            }
        })),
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
        summary_json: Some(json!({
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
                    "image": format!("ghcr.io/clustivo/{app}:v4.19.0")
                }],
                "volumes": volumes
            },
            "status": {
                "phase": if matches!(phase, "CrashLoopBackOff" | "OOMKilled" | "ImagePullBackOff") { "Running" } else { phase },
                "podIP": ip
            }
        })),
    }
}

fn build_prod_cluster(now: i64) -> MockClusterState {
    let cid = ClusterId::from(PROD_CLUSTER_ID);
    let namespaces = vec![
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
        push_rec(
            &mut r,
            ResourceRecord {
                key: key_for(&cid, ResourceKindRef::deployment(), Some(ns), name, uid),
                resource_version: "1800".to_owned(),
                created_at_epoch_ms: now - 30 * DAY,
                labels: labels(&[("app", name)]),
                annotations: labels(&[("deployment.kubernetes.io/revision", "12")]),
                status_phase: phase.to_owned(),
                health,
                derived_pod_health: derived,
                ready_ratio: Some(ratio),
                extra_columns: extra(&[
                    ("REPLICAS", &format!("{}/{}", ratio.0, ratio.1)),
                    ("STRATEGY", "RollingUpdate"),
                ]),
                summary_json: Some(json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": { "name": name, "namespace": ns, "uid": uid },
                    "spec": { "replicas": ratio.1, "selector": { "matchLabels": { "app": name } } },
                    "status": { "readyReplicas": ratio.0, "replicas": ratio.1 }
                })),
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

    // ConfigMaps
    for (ns, name, uid) in [
        ("payments", "checkout-config", "prod-cm-co"),
        ("default", "web-config", "prod-cm-web"),
        ("monitoring", "grafana-dashboards", "prod-cm-graf"),
        ("kube-system", "coredns", "prod-cm-dns"),
    ] {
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
                status_phase: "Active".to_owned(),
                health: HealthLevel::Healthy,
                extra_columns: extra(&[("DATA", "3")]),
                summary_json: Some(json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": { "name": name, "namespace": ns, "uid": uid },
                    "data": { "LOG_LEVEL": "info", "ENVIRONMENT": "production", "TIMEOUT_MS": "2500" }
                })),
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
                summary_json: Some(json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "type": sec_type,
                    "metadata": { "name": name, "namespace": ns, "uid": uid },
                    "data": redacted_map
                })),
                ..ResourceRecord::default()
            },
        );
    }

    // PVCs & StorageClasses
    for (ns, name, uid, phase, health, cap, sc) in [
        (
            "payments",
            "pg-data-0",
            "prod-pvc-pg",
            "Bound",
            HealthLevel::Healthy,
            "200Gi",
            "io2-prod",
        ),
        (
            "monitoring",
            "prom-tsdb-0",
            "prod-pvc-prom",
            "Bound",
            HealthLevel::Healthy,
            "500Gi",
            "gp3",
        ),
        (
            "default",
            "ml-cache-pending",
            "prod-pvc-ml",
            "Pending",
            HealthLevel::Pending,
            "100Gi",
            "gp3",
        ),
    ] {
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
                    rules: vec![RbacRuleEntry {
                        api_groups: vec!["*".to_owned()],
                        resources: vec!["*".to_owned()],
                        verbs: vec!["*".to_owned()],
                        resource_names: Vec::new(),
                        is_wildcard: true,
                    }],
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
                    rules: vec![RbacRuleEntry {
                        api_groups: vec!["".to_owned()],
                        resources: vec!["configmaps".to_owned(), "secrets".to_owned()],
                        verbs: vec!["get".to_owned(), "list".to_owned()],
                        resource_names: Vec::new(),
                        is_wildcard: false,
                    }],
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
        discovered_kinds: standard_kinds(),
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
    let namespaces = vec![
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
            summary_json: Some(
                json!({ "apiVersion": "v1", "kind": "Secret", "metadata": { "name": "stripe-credentials", "namespace": "payments" }, "data": { "STRIPE_API_KEY": "[REDACTED]" } }),
            ),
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
        discovered_kinds: standard_kinds(),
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
            summary_json: Some(
                json!({ "apiVersion": "v1", "kind": "Secret", "metadata": { "name": "demo-secret", "namespace": "default" }, "data": { "DEV_TOKEN": "[REDACTED]" } }),
            ),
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
        discovered_kinds: standard_kinds(),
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

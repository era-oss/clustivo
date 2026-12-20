//! Internal snapshot, Helm storage discovery, YAML sanitization, and reference helpers
//! supporting [`crate::real::RealCoreBackend`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use clustivo_helm::{
    HelmCliScope, decode_helm_storage_object, parse_argocd_app_project,
    parse_argocd_application_set, parse_gitops_object, parse_helm_storage_name,
};
use clustivo_k8s::codec::{
    DecodedSecretEntry, base64_decode, base64_encode, json_to_yaml, parse_yaml_documents,
    strip_neat_gitops_fields_in_place, strip_neat_gitops_yaml,
};
use clustivo_k8s::{ClusterPool, KubeconfigCatalog, WatchBatch};
use clustivo_platform::{LocalStore, upsert_keymap_binding};
use clustivo_terminal::{EphemeralKubeconfigAuth, EphemeralKubeconfigExec, LogEngine};
use clustivo_types::{
    AppConfig, AppError, ClusterId, ClusterSnapshot, ExportFormat, GitOpsAppSummary, GitOpsTool,
    HelmReleaseDetail, KeymapBinding, KubeBinaryOverride, MetricsSeries, NetworkProfile,
    NetworkTransport, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord, ResourceUid,
    SecretPatchEntry,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::mcp::McpDataSource;
use crate::safety::{REDACTED_MARKER, SafetyGuard, is_sensitive_key};

/// Returns current Unix epoch time in milliseconds.
#[must_use]
pub fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Formats `epoch_ms` as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) (`T3-20`).
#[must_use]
pub fn format_rfc3339_utc(epoch_ms: i64) -> String {
    let base = crate::diagnostics::format_utc_timestamp(epoch_ms);
    if let Some(stripped) = base.strip_suffix(" UTC") {
        format!("{}Z", stripped.replace(' ', "T"))
    } else {
        base
    }
}

/// Builds a [`KubeconfigCatalog`] combining `$KUBECONFIG` and `~/.kube/` with any configured
/// Settings extra paths (`config.kubeconfig_paths`) (`T3-08`).
#[must_use]
pub fn catalog_for_config(config: &AppConfig) -> KubeconfigCatalog {
    if config.kubeconfig_paths.is_empty() {
        KubeconfigCatalog::new()
    } else {
        let paths: Vec<PathBuf> = config.kubeconfig_paths.iter().map(PathBuf::from).collect();
        KubeconfigCatalog::with_extra_paths(paths)
    }
}

/// Per-cluster sharded snapshot carrying an `O(1)` UID-to-index map per canonical kind so
/// incremental watch batches and resets avoid `O(N^2)` linear scans and global cross-cluster
/// write-lock contention (`CONC-14`).
#[derive(Debug, Default)]
pub(crate) struct ShardedClusterSnapshot {
    pub snapshot: ClusterSnapshot,
    pub uid_index: HashMap<String, HashMap<ResourceUid, usize>>,
}

impl ShardedClusterSnapshot {
    pub(crate) fn new(snapshot: ClusterSnapshot) -> Self {
        let mut uid_index = HashMap::new();
        for (kind_key, records) in &snapshot.resources_by_kind {
            let mut idx_map = HashMap::with_capacity(records.len());
            for (pos, rec) in records.iter().enumerate() {
                idx_map.insert(rec.key.uid.clone(), pos);
            }
            uid_index.insert(kind_key.clone(), idx_map);
        }
        Self {
            snapshot,
            uid_index,
        }
    }
}

/// Per-cluster sharded snapshot map (`CONC-14`): outer `RwLock` is only held briefly for map
/// lookups/inserts while per-cluster mutations lock only that cluster's `RwLock`.
pub(crate) type SnapshotShardMap =
    Arc<RwLock<BTreeMap<ClusterId, Arc<RwLock<ShardedClusterSnapshot>>>>>;

/// RAII guard returned by [`link_cancellation`] that cancels the linked child token on drop so
/// the bidirectional bridge task exits deterministically without leaking (`CONC-11`).
pub(crate) struct CancelLinkGuard {
    linked: CancellationToken,
}

impl Drop for CancelLinkGuard {
    fn drop(&mut self) {
        self.linked.cancel();
    }
}

/// Links two [`CancellationToken`]s bidirectionally without leaking a background task:
/// the bridge exits immediately when EITHER `parent_b` cancels OR the returned child token (or
/// `parent_a`) cancels (`CONC-05`, `CONC-11`).
pub(crate) fn link_cancellation(
    parent_a: &CancellationToken,
    parent_b: &CancellationToken,
) -> (CancellationToken, CancelLinkGuard) {
    let linked = parent_a.child_token();
    let linked_task = linked.clone();
    let other = parent_b.clone();
    tokio::spawn(async move {
        tokio::select! {
            biased;
            () = other.cancelled() => {
                linked_task.cancel();
            }
            () = linked_task.cancelled() => {}
        }
    });
    let guard = CancelLinkGuard {
        linked: linked.clone(),
    };
    (linked, guard)
}

/// Applies a [`WatchBatch`] delta or reset onto an indexed [`ShardedClusterSnapshot`] in
/// `O(|batch|)` amortized time (`CONC-14`).
pub(crate) fn apply_watch_batch_to_indexed_snapshot(
    entry: &mut ShardedClusterSnapshot,
    batch: &WatchBatch,
) {
    let key = batch.kind.canonical_key();
    let list = entry
        .snapshot
        .resources_by_kind
        .entry(key.clone())
        .or_default();
    let idx_map = entry.uid_index.entry(key).or_default();

    // Defensive resync if external callers mutated `snapshot.resources_by_kind` directly.
    if idx_map.len() != list.len() {
        idx_map.clear();
        idx_map.reserve(list.len());
        for (pos, rec) in list.iter().enumerate() {
            idx_map.insert(rec.key.uid.clone(), pos);
        }
    }

    if batch.is_reset {
        list.clear();
        idx_map.clear();
        list.reserve(batch.upserts.len());
        idx_map.reserve(batch.upserts.len());
        for rec in &batch.upserts {
            if let Some(&pos) = idx_map.get(&rec.key.uid) {
                list[pos] = rec.clone();
            } else {
                let pos = list.len();
                idx_map.insert(rec.key.uid.clone(), pos);
                list.push(rec.clone());
            }
        }
    } else {
        for del_uid in &batch.deletes {
            if let Some(pos) = idx_map.remove(del_uid) {
                list.swap_remove(pos);
                if pos < list.len() {
                    idx_map.insert(list[pos].key.uid.clone(), pos);
                }
            }
        }
        for rec in &batch.upserts {
            if let Some(&pos) = idx_map.get(&rec.key.uid) {
                list[pos] = rec.clone();
            } else {
                let pos = list.len();
                idx_map.insert(rec.key.uid.clone(), pos);
                list.push(rec.clone());
            }
        }
    }
    entry.snapshot.captured_at_epoch_ms = current_epoch_ms();
}

/// Applies a [`WatchBatch`] delta or reset onto an in-memory [`ClusterSnapshot`] in `O(N)` time
/// using UID-indexed lookups (`CONC-14`).
pub fn apply_watch_batch_to_snapshot(snapshot: &mut ClusterSnapshot, batch: &WatchBatch) {
    let key = batch.kind.canonical_key();
    let list = snapshot.resources_by_kind.entry(key).or_default();
    if batch.is_reset {
        list.clear();
        let mut idx_map: HashMap<ResourceUid, usize> = HashMap::with_capacity(batch.upserts.len());
        list.reserve(batch.upserts.len());
        for rec in &batch.upserts {
            if let Some(&pos) = idx_map.get(&rec.key.uid) {
                list[pos] = rec.clone();
            } else {
                let pos = list.len();
                idx_map.insert(rec.key.uid.clone(), pos);
                list.push(rec.clone());
            }
        }
    } else {
        if !batch.deletes.is_empty() {
            let deleted: HashSet<&str> = batch.deletes.iter().map(|u| u.as_str()).collect();
            list.retain(|rec| !deleted.contains(rec.key.uid.as_str()));
        }
        if !batch.upserts.is_empty() {
            let mut idx_map: HashMap<ResourceUid, usize> = HashMap::with_capacity(list.len());
            for (pos, rec) in list.iter().enumerate() {
                idx_map.insert(rec.key.uid.clone(), pos);
            }
            for rec in &batch.upserts {
                if let Some(&pos) = idx_map.get(&rec.key.uid) {
                    list[pos] = rec.clone();
                } else {
                    let pos = list.len();
                    idx_map.insert(rec.key.uid.clone(), pos);
                    list.push(rec.clone());
                }
            }
        }
    }
    snapshot.captured_at_epoch_ms = current_epoch_ms();
}

/// Returns a [`ResourceKindRef`] descriptor for core `v1` Secrets.
#[must_use]
pub fn secret_kind_ref() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "Secret".to_owned(),
        plural: "secrets".to_owned(),
        namespaced: true,
        short_names: vec!["sec".to_owned()],
        category: ResourceCategory::Config,
    }
}

/// Returns a [`ResourceKindRef`] descriptor for core `v1` ConfigMaps.
#[must_use]
pub fn configmap_kind_ref() -> ResourceKindRef {
    ResourceKindRef {
        group: String::new(),
        version: "v1".to_owned(),
        kind: "ConfigMap".to_owned(),
        plural: "configmaps".to_owned(),
        namespaced: true,
        short_names: vec!["cm".to_owned()],
        category: ResourceCategory::Config,
    }
}

/// Lists and decodes Helm v3 release objects (`sh.helm.release.v1.*`) from Secrets (and
/// ConfigMaps fallback) using pure-Rust [`clustivo_helm::decode_helm_storage_object`].
pub async fn load_helm_releases_for_cluster(
    pool: &ClusterPool,
    cluster_id: &ClusterId,
    namespace: Option<&str>,
) -> Result<BTreeMap<(String, String, u32), HelmReleaseDetail>, AppError> {
    let session = pool.session(cluster_id)?;
    let target_namespaces = match namespace {
        Some(ns) if !ns.is_empty() => vec![ns.to_owned()],
        _ => match pool.list_namespaces(cluster_id).await {
            Ok(list) if !list.is_empty() => list,
            _ => {
                let fallback = session.fallback_namespaces();
                if fallback.is_empty() {
                    vec!["default".to_owned()]
                } else {
                    fallback
                }
            }
        },
    };

    let mut releases: BTreeMap<(String, String, u32), HelmReleaseDetail> = BTreeMap::new();
    let mut revs_by_release: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();

    for kind in [secret_kind_ref(), configmap_kind_ref()] {
        let records = match session
            .watches
            .list_namespaces_fallback(
                &session.client,
                &session.discovery,
                &kind,
                &target_namespaces,
            )
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::debug!(
                    cluster = %cluster_id,
                    kind = %kind.kind,
                    error = %err,
                    "skipping helm storage driver during discovery"
                );
                continue;
            }
        };

        for rec in records {
            if parse_helm_storage_name(&rec.key.name).is_none() {
                continue;
            }
            let raw_json = match pool.fetch_resource_yaml(&rec.key, true).await {
                Ok((_, json)) => json,
                Err(err) => {
                    tracing::debug!(
                        cluster = %cluster_id,
                        object = %rec.key.display_qualified(),
                        error = %err,
                        "failed fetching helm storage object"
                    );
                    continue;
                }
            };
            match decode_helm_storage_object(cluster_id, &raw_json) {
                Ok(detail) => {
                    let rel_key = (
                        detail.summary.namespace.clone(),
                        detail.summary.name.clone(),
                    );
                    let rev = detail.summary.revision;
                    revs_by_release
                        .entry(rel_key.clone())
                        .or_default()
                        .push(rev);
                    releases.insert((rel_key.0, rel_key.1, rev), detail);
                }
                Err(err) => {
                    tracing::warn!(
                        cluster = %cluster_id,
                        object = %rec.key.display_qualified(),
                        error = %err,
                        "failed decoding helm v3 release payload"
                    );
                }
            }
        }
    }

    for revs in revs_by_release.values_mut() {
        revs.sort_unstable();
        revs.dedup();
    }
    for ((ns, name, _), detail) in &mut releases {
        if let Some(revs) = revs_by_release.get(&(ns.clone(), name.clone())) {
            detail.available_revisions = revs.clone();
        }
    }

    Ok(releases)
}

/// Computes reverse `"used by"` references for ConfigMaps, Secrets, PVCs, and ServiceAccounts
/// across Pods (`volumes`, `projected`, `envFrom`, `env.valueFrom`, `containers`, `initContainers`,
/// `ephemeralContainers`, `imagePullSecrets`, `serviceAccountName`), Ingress TLS secrets, and
/// `RoleBinding`/`ClusterRoleBinding` subjects (`T3-13`, `F-05.4`).
#[must_use]
pub fn compute_used_by_refs(snapshot: &ClusterSnapshot, key: &ObjectKey) -> Vec<ObjectKey> {
    let target_kind = key.kind.kind.as_str();
    if !matches!(
        target_kind,
        "ConfigMap" | "Secret" | "PersistentVolumeClaim" | "ServiceAccount"
    ) {
        return Vec::new();
    }

    let mut out: Vec<ObjectKey> = Vec::new();
    let mut seen: HashSet<(String, Option<String>, String)> = HashSet::new();
    let mut push_unique = |candidate: &ObjectKey| {
        let dedup = (
            candidate.kind.canonical_key(),
            candidate.namespace.clone(),
            candidate.name.clone(),
        );
        if seen.insert(dedup) {
            out.push(candidate.clone());
        }
    };

    if let Some(pods) = snapshot
        .resources_by_kind
        .get(&ResourceKindRef::pod().canonical_key())
    {
        for pod in pods {
            if pod.key.namespace != key.namespace {
                continue;
            }
            let Some(spec) = pod.summary_json.as_ref().and_then(|j| j.get("spec")) else {
                continue;
            };
            let referenced = match target_kind {
                "ServiceAccount" => {
                    let sa = spec
                        .get("serviceAccountName")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            spec.get("serviceAccount")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or("default");
                    sa == key.name.as_str()
                }
                "ConfigMap" => pod_spec_references_configmap(spec, &key.name),
                "Secret" => pod_spec_references_secret(spec, &key.name),
                "PersistentVolumeClaim" => spec
                    .get("volumes")
                    .and_then(Value::as_array)
                    .is_some_and(|vols| {
                        vols.iter().any(|vol| {
                            vol.pointer("/persistentVolumeClaim/claimName")
                                .and_then(Value::as_str)
                                == Some(key.name.as_str())
                        })
                    }),
                _ => false,
            };
            if referenced {
                push_unique(&pod.key);
            }
        }
    }

    if target_kind == "Secret" {
        for (kind_key, records) in &snapshot.resources_by_kind {
            if !kind_key.ends_with("/Ingress") {
                continue;
            }
            for ing in records {
                if ing.key.namespace != key.namespace {
                    continue;
                }
                let tls_uses = ing
                    .summary_json
                    .as_ref()
                    .and_then(|j| j.pointer("/spec/tls"))
                    .and_then(Value::as_array)
                    .is_some_and(|tls_entries| {
                        tls_entries.iter().any(|entry| {
                            entry.get("secretName").and_then(Value::as_str)
                                == Some(key.name.as_str())
                        })
                    });
                if tls_uses {
                    push_unique(&ing.key);
                }
            }
        }
    }

    if target_kind == "ServiceAccount" {
        for (kind_key, records) in &snapshot.resources_by_kind {
            let is_rb = kind_key.ends_with("/RoleBinding");
            let is_crb = kind_key.ends_with("/ClusterRoleBinding");
            if !is_rb && !is_crb {
                continue;
            }
            for binding in records {
                let Some(subjects) = binding
                    .summary_json
                    .as_ref()
                    .and_then(|j| j.get("subjects"))
                    .and_then(Value::as_array)
                else {
                    continue;
                };
                let matches_sa = subjects.iter().any(|subj| {
                    let subj_kind = subj.get("kind").and_then(Value::as_str);
                    let subj_name = subj.get("name").and_then(Value::as_str);
                    if subj_kind != Some("ServiceAccount") || subj_name != Some(key.name.as_str()) {
                        return false;
                    }
                    let fallback_ns = if is_rb {
                        binding.key.namespace.as_deref()
                    } else {
                        None
                    };
                    let subj_ns = subj
                        .get("namespace")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or(fallback_ns);
                    subj_ns == key.namespace.as_deref()
                });
                if matches_sa {
                    push_unique(&binding.key);
                }
            }
        }
    }

    out
}

fn pod_spec_containers_iter(spec: &Value) -> impl Iterator<Item = &Value> {
    ["containers", "initContainers", "ephemeralContainers"]
        .into_iter()
        .filter_map(|field| spec.get(field).and_then(Value::as_array))
        .flat_map(|arr| arr.iter())
}

fn pod_spec_references_configmap(spec: &Value, cm_name: &str) -> bool {
    let in_volumes = spec
        .get("volumes")
        .and_then(Value::as_array)
        .is_some_and(|vols| {
            vols.iter().any(|vol| {
                if vol.pointer("/configMap/name").and_then(Value::as_str) == Some(cm_name) {
                    return true;
                }
                vol.pointer("/projected/sources")
                    .and_then(Value::as_array)
                    .is_some_and(|sources| {
                        sources.iter().any(|src| {
                            src.pointer("/configMap/name").and_then(Value::as_str) == Some(cm_name)
                        })
                    })
            })
        });
    if in_volumes {
        return true;
    }

    pod_spec_containers_iter(spec).any(|container| {
        let in_env_from = container
            .get("envFrom")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.pointer("/configMapRef/name").and_then(Value::as_str) == Some(cm_name)
                })
            });
        if in_env_from {
            return true;
        }
        container
            .get("env")
            .and_then(Value::as_array)
            .is_some_and(|vars| {
                vars.iter().any(|var| {
                    var.pointer("/valueFrom/configMapKeyRef/name")
                        .and_then(Value::as_str)
                        == Some(cm_name)
                })
            })
    })
}

fn pod_spec_references_secret(spec: &Value, secret_name: &str) -> bool {
    let in_volumes = spec
        .get("volumes")
        .and_then(Value::as_array)
        .is_some_and(|vols| {
            vols.iter().any(|vol| {
                if vol.pointer("/secret/secretName").and_then(Value::as_str) == Some(secret_name) {
                    return true;
                }
                vol.pointer("/projected/sources")
                    .and_then(Value::as_array)
                    .is_some_and(|sources| {
                        sources.iter().any(|src| {
                            src.pointer("/secret/name").and_then(Value::as_str) == Some(secret_name)
                        })
                    })
            })
        });
    if in_volumes {
        return true;
    }

    let in_pull_secrets = spec
        .get("imagePullSecrets")
        .and_then(Value::as_array)
        .is_some_and(|secrets| {
            secrets
                .iter()
                .any(|s| s.get("name").and_then(Value::as_str) == Some(secret_name))
        });
    if in_pull_secrets {
        return true;
    }

    pod_spec_containers_iter(spec).any(|container| {
        let in_env_from = container
            .get("envFrom")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.pointer("/secretRef/name").and_then(Value::as_str) == Some(secret_name)
                })
            });
        if in_env_from {
            return true;
        }
        container
            .get("env")
            .and_then(Value::as_array)
            .is_some_and(|vars| {
                vars.iter().any(|var| {
                    var.pointer("/valueFrom/secretKeyRef/name")
                        .and_then(Value::as_str)
                        == Some(secret_name)
                })
            })
    })
}

/// Cross-indexes cached `EndpointSlice` (preferred, with `Endpoints` fallback) into cached
/// `Service` records' `ready_ratio` (`T3-12`, `F-05.1`). Leaves `ready_ratio` untouched (`None`)
/// when neither `EndpointSlice` nor `Endpoints` has been watched yet.
pub(crate) fn refresh_service_ready_ratios(snapshot: &mut ClusterSnapshot, batch_kind_key: &str) {
    let is_relevant = batch_kind_key.ends_with("/Service")
        || batch_kind_key.ends_with("/EndpointSlice")
        || batch_kind_key.ends_with("/Endpoints");
    if !is_relevant {
        return;
    }

    let has_slices = snapshot
        .resources_by_kind
        .keys()
        .any(|k| k.ends_with("/EndpointSlice"));
    let has_endpoints = snapshot
        .resources_by_kind
        .keys()
        .any(|k| k.ends_with("/Endpoints"));
    if !has_slices && !has_endpoints {
        return;
    }

    // Map `(namespace, service_name) -> (ready_count, total_count)`.
    let mut from_slices: HashMap<(Option<String>, String), (u32, u32)> = HashMap::new();
    for (kind_key, records) in &snapshot.resources_by_kind {
        if !kind_key.ends_with("/EndpointSlice") {
            continue;
        }
        for rec in records {
            let svc_name = rec
                .labels
                .get("kubernetes.io/service-name")
                .map(String::as_str)
                .or_else(|| {
                    rec.summary_json
                        .as_ref()
                        .and_then(|j| j.pointer("/metadata/labels/kubernetes.io~1service-name"))
                        .and_then(Value::as_str)
                });
            let Some(svc_name) = svc_name.filter(|s| !s.is_empty()) else {
                continue;
            };
            let entry = from_slices
                .entry((rec.key.namespace.clone(), svc_name.to_owned()))
                .or_insert((0, 0));
            if let Some(endpoints) = rec
                .summary_json
                .as_ref()
                .and_then(|j| j.get("endpoints"))
                .and_then(Value::as_array)
            {
                for ep in endpoints {
                    let count = ep
                        .get("addresses")
                        .and_then(Value::as_array)
                        .map(|a| u32::try_from(a.len()).unwrap_or(u32::MAX).max(1))
                        .unwrap_or(1);
                    let ready = ep
                        .pointer("/conditions/ready")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    entry.1 = entry.1.saturating_add(count);
                    if ready {
                        entry.0 = entry.0.saturating_add(count);
                    }
                }
            }
        }
    }

    let mut from_endpoints: HashMap<(Option<String>, String), (u32, u32)> = HashMap::new();
    for (kind_key, records) in &snapshot.resources_by_kind {
        if !kind_key.ends_with("/Endpoints") {
            continue;
        }
        for rec in records {
            let mut ready: u32 = 0;
            let mut total: u32 = 0;
            if let Some(subsets) = rec
                .summary_json
                .as_ref()
                .and_then(|j| j.get("subsets"))
                .and_then(Value::as_array)
            {
                for subset in subsets {
                    let ready_addrs = subset
                        .get("addresses")
                        .and_then(Value::as_array)
                        .map(|a| u32::try_from(a.len()).unwrap_or(u32::MAX))
                        .unwrap_or(0);
                    let not_ready_addrs = subset
                        .get("notReadyAddresses")
                        .and_then(Value::as_array)
                        .map(|a| u32::try_from(a.len()).unwrap_or(u32::MAX))
                        .unwrap_or(0);
                    ready = ready.saturating_add(ready_addrs);
                    total = total
                        .saturating_add(ready_addrs)
                        .saturating_add(not_ready_addrs);
                }
            }
            from_endpoints.insert(
                (rec.key.namespace.clone(), rec.key.name.clone()),
                (ready, total),
            );
        }
    }

    for (kind_key, records) in &mut snapshot.resources_by_kind {
        if !kind_key.ends_with("/Service") {
            continue;
        }
        for svc in records.iter_mut() {
            let lookup = (svc.key.namespace.clone(), svc.key.name.clone());
            if let Some(&ratio) = from_slices.get(&lookup) {
                svc.ready_ratio = Some(ratio);
            } else if let Some(&ratio) = from_endpoints.get(&lookup) {
                svc.ready_ratio = Some(ratio);
            } else {
                // EndpointSlices/Endpoints are watched for this cluster, and this Service has 0 endpoints.
                svc.ready_ratio = Some((0, 0));
            }
        }
    }
}

/// Hydrates latest CPU (millicores) and memory (bytes) metrics from `series` onto cached `Node`
/// and `Pod` records inside `snapshot` (`T3-17`, `F-10.4`).
pub(crate) fn hydrate_metrics_onto_snapshot(
    snapshot: &mut ClusterSnapshot,
    series: &[MetricsSeries],
) {
    if series.is_empty() {
        return;
    }
    let mut node_cpu: HashMap<String, u64> = HashMap::new();
    let mut node_mem: HashMap<String, u64> = HashMap::new();
    let mut pod_cpu: HashMap<(String, String), u64> = HashMap::new();
    let mut pod_mem: HashMap<(String, String), u64> = HashMap::new();

    for s in series {
        let Some(latest) = s
            .points
            .last()
            .map(|p| p.value)
            .filter(|v| v.is_finite() && *v >= 0.0)
        else {
            continue;
        };
        let rounded = latest.round() as u64;
        if let Some(rest) = s.id.strip_prefix("node:") {
            if let Some(name) = rest.strip_suffix(":cpu") {
                node_cpu.insert(name.to_owned(), rounded);
            } else if let Some(name) = rest.strip_suffix(":memory") {
                node_mem.insert(name.to_owned(), rounded);
            }
        } else if let Some(rest) = s.id.strip_prefix("pod:") {
            if let Some(ns_pod) = rest.strip_suffix(":cpu")
                && let Some((ns, pod)) = ns_pod.split_once('/')
            {
                pod_cpu.insert((ns.to_owned(), pod.to_owned()), rounded);
            } else if let Some(ns_pod) = rest.strip_suffix(":memory")
                && let Some((ns, pod)) = ns_pod.split_once('/')
            {
                pod_mem.insert((ns.to_owned(), pod.to_owned()), rounded);
            }
        }
    }

    if node_cpu.is_empty() && node_mem.is_empty() && pod_cpu.is_empty() && pod_mem.is_empty() {
        return;
    }

    for (kind_key, records) in &mut snapshot.resources_by_kind {
        if kind_key.ends_with("/Node") {
            for node in records.iter_mut() {
                if let Some(&cpu) = node_cpu.get(&node.key.name) {
                    node.cpu_usage_m = Some(cpu);
                }
                if let Some(&mem) = node_mem.get(&node.key.name) {
                    node.mem_usage_bytes = Some(mem);
                }
            }
        } else if kind_key.ends_with("/Pod") {
            for pod in records.iter_mut() {
                let ns = pod.key.namespace.as_deref().unwrap_or("default");
                let key = (ns.to_owned(), pod.key.name.clone());
                if let Some(&cpu) = pod_cpu.get(&key) {
                    pod.cpu_usage_m = Some(cpu);
                }
                if let Some(&mem) = pod_mem.get(&key) {
                    pod.mem_usage_bytes = Some(mem);
                }
            }
        }
    }
}

/// Extracts full authentication credentials (`token`, `tokenFile`, client cert/key data & files,
/// CA data/file, `insecure-skip-tls-verify`, basic auth, and `exec` plugin block) for
/// `context_name` from a kubeconfig file on disk (`T3-05`, `F-08.3`).
#[must_use]
pub(crate) fn extract_ephemeral_kubeconfig_auth(
    kubeconfig_path: &Path,
    context_name: &str,
) -> (Option<String>, bool, EphemeralKubeconfigAuth) {
    let Ok(raw) = std::fs::read_to_string(kubeconfig_path) else {
        return (None, false, EphemeralKubeconfigAuth::default());
    };
    let Ok(docs) = parse_yaml_documents(&raw) else {
        return (None, false, EphemeralKubeconfigAuth::default());
    };
    let Some(doc) = docs.first() else {
        return (None, false, EphemeralKubeconfigAuth::default());
    };
    let base_dir = kubeconfig_path.parent().unwrap_or_else(|| Path::new("."));
    let resolve_path = |raw_path: &str| -> String {
        let p = Path::new(raw_path);
        if p.is_absolute() {
            raw_path.to_owned()
        } else {
            base_dir.join(p).to_string_lossy().into_owned()
        }
    };

    let ctx_entry = doc
        .get("contexts")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|c| c.get("name").and_then(Value::as_str) == Some(context_name))
        })
        .and_then(|c| c.get("context"));
    let cluster_name = ctx_entry
        .and_then(|c| c.get("cluster"))
        .and_then(Value::as_str);
    let user_name = ctx_entry
        .and_then(|c| c.get("user"))
        .and_then(Value::as_str);

    let cluster_obj = cluster_name.and_then(|cname| {
        doc.get("clusters")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
            })
            .and_then(|c| c.get("cluster"))
    });
    let user_obj = user_name.and_then(|uname| {
        doc.get("users")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|u| u.get("name").and_then(Value::as_str) == Some(uname))
            })
            .and_then(|u| u.get("user"))
    });

    let ca_data_b64 = cluster_obj
        .and_then(|c| c.get("certificate-authority-data"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let insecure_skip_tls_verify = cluster_obj
        .and_then(|c| c.get("insecure-skip-tls-verify"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut auth = EphemeralKubeconfigAuth::default();
    if let Some(ca_file) = cluster_obj
        .and_then(|c| c.get("certificate-authority"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        auth.certificate_authority = Some(resolve_path(ca_file));
    }

    if let Some(user) = user_obj {
        auth.client_certificate_data = user
            .get("client-certificate-data")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        auth.client_key_data = user
            .get("client-key-data")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        auth.client_certificate = user
            .get("client-certificate")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(resolve_path);
        auth.client_key = user
            .get("client-key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(resolve_path);
        auth.token = user
            .get("token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        auth.token_file = user
            .get("tokenFile")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(resolve_path);
        auth.username = user
            .get("username")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        auth.password = user
            .get("password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(exec_val) = user.get("exec").and_then(Value::as_object)
            && let Some(cmd) = exec_val
                .get("command")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let api_version = exec_val
                .get("apiVersion")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("client.authentication.k8s.io/v1beta1");
            let mut exec = EphemeralKubeconfigExec::new(api_version, cmd);
            if let Some(args) = exec_val.get("args").and_then(Value::as_array) {
                exec.args = args
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
            }
            if let Some(env_arr) = exec_val.get("env").and_then(Value::as_array) {
                for item in env_arr {
                    if let (Some(k), Some(v)) = (
                        item.get("name").and_then(Value::as_str),
                        item.get("value").and_then(Value::as_str),
                    ) {
                        exec.env.insert(k.to_owned(), v.to_owned());
                    }
                }
            }
            exec.interactive_mode = exec_val
                .get("interactiveMode")
                .and_then(Value::as_str)
                .map(str::to_owned);
            exec.provide_cluster_info = exec_val.get("provideClusterInfo").and_then(Value::as_bool);
            auth.exec = Some(exec);
        }
    }

    (ca_data_b64, insecure_skip_tls_verify, auth)
}

/// Builds proxy environment variables (`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`) and `PATH`
/// prefixing for configured `kubectl_path`/`helm_path` parent directories (`T3-05`, `F-08.3`, `F-08.5`).
#[must_use]
pub(crate) fn build_local_pty_env_and_path(
    profile: Option<&NetworkProfile>,
    proxy_secret: Option<&str>,
    binary_override: Option<&KubeBinaryOverride>,
    base_login_path: Option<String>,
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    Option<String>,
) {
    let mut env = BTreeMap::new();
    let mut secret_env = BTreeMap::new();

    if let Some(prof) = profile {
        let proxy_url = match &prof.transport {
            NetworkTransport::Direct => None,
            NetworkTransport::HttpProxy { url, username }
            | NetworkTransport::Socks5 { url, username } => {
                let trimmed = url.trim();
                if trimmed.is_empty() {
                    None
                } else if let (Some(user), Some(pass)) =
                    (username.as_deref().filter(|u| !u.is_empty()), proxy_secret)
                    && let Some((scheme, rest)) = trimmed.split_once("://")
                    && !rest.contains('@')
                {
                    Some((format!("{scheme}://{user}:{pass}@{rest}"), true))
                } else {
                    Some((trimmed.to_owned(), false))
                }
            }
            NetworkTransport::SshBastion {
                dynamic_socks_port, ..
            } if *dynamic_socks_port > 0 => {
                Some((format!("socks5h://127.0.0.1:{dynamic_socks_port}"), false))
            }
            NetworkTransport::SshBastion { .. } => None,
        };

        if let Some((url, is_secret)) = proxy_url {
            let target = if is_secret { &mut secret_env } else { &mut env };
            target.insert("HTTP_PROXY".to_owned(), url.clone());
            target.insert("http_proxy".to_owned(), url.clone());
            target.insert("HTTPS_PROXY".to_owned(), url.clone());
            target.insert("https_proxy".to_owned(), url);
        }

        if !prof.no_proxy.is_empty() {
            let joined = prof.no_proxy.join(",");
            env.insert("NO_PROXY".to_owned(), joined.clone());
            env.insert("no_proxy".to_owned(), joined);
        }
    }

    let mut extra_path_dirs: Vec<String> = Vec::new();
    if let Some(ov) = binary_override {
        for raw_bin in [&ov.kubectl_path, &ov.helm_path].into_iter().flatten() {
            let trimmed = raw_bin.trim();
            if !trimmed.is_empty()
                && let Some(parent) = Path::new(trimmed).parent()
                && !parent.as_os_str().is_empty()
            {
                let parent_str = parent.to_string_lossy().into_owned();
                if !extra_path_dirs.contains(&parent_str) {
                    extra_path_dirs.push(parent_str);
                }
            }
        }
    }

    let final_login_path = if extra_path_dirs.is_empty() {
        base_login_path
    } else {
        let sep = if cfg!(windows) { ";" } else { ":" };
        let prefix = extra_path_dirs.join(sep);
        match base_login_path.filter(|s| !s.is_empty()) {
            Some(existing) => Some(format!("{prefix}{sep}{existing}")),
            None => Some(prefix),
        }
    };

    (env, secret_env, final_login_path)
}

/// Collects cached Kubernetes Event records targeting `pod_name` in `namespace`.
#[must_use]
pub fn cached_events_for_pod<'a>(
    snapshot: &'a ClusterSnapshot,
    namespace: Option<&str>,
    pod_name: &str,
) -> Vec<&'a ResourceRecord> {
    snapshot
        .resources_by_kind
        .iter()
        .filter(|(k, _)| k.ends_with("/Event"))
        .flat_map(|(_, rows)| rows.iter())
        .filter(|ev| {
            ev.key.namespace.as_deref() == namespace
                && (ev
                    .summary_json
                    .as_ref()
                    .and_then(|j| {
                        j.pointer("/regarding/name")
                            .or_else(|| j.pointer("/involvedObject/name"))
                    })
                    .and_then(Value::as_str)
                    == Some(pod_name)
                    || ev.key.name.contains(pod_name))
        })
        .collect()
}

/// Loads sanitizer suppressions from SQLite into `(suppressed_rule_ids, suppressed_targets)`.
pub fn load_sanitizer_suppressions(
    store: &LocalStore,
    cluster_id: &ClusterId,
) -> (HashSet<String>, HashSet<(String, String)>) {
    let mut rule_ids = HashSet::new();
    let mut targets = HashSet::new();
    if let Ok(entries) = store.list_sanitizer_suppressions(cluster_id) {
        for sup in entries {
            if sup.object_uid == "*" || sup.object_uid.is_empty() {
                rule_ids.insert(sup.rule_id);
            } else {
                targets.insert((sup.rule_id, sup.object_uid));
            }
        }
    }
    (rule_ids, targets)
}

/// Strips volatile Kubernetes metadata lines from YAML strings for clean drift diffs.
#[must_use]
pub fn strip_volatile_yaml_fields(yaml: &str) -> String {
    yaml.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with("uid:")
                && !trimmed.starts_with("resourceVersion:")
                && !trimmed.starts_with("creationTimestamp:")
                && !trimmed.starts_with("generation:")
                && !trimmed.starts_with("selfLink:")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Strips a leading Kubernetes RFC3339 timestamp prefix (plus one space separator) from `raw`
/// before ANSI SGR parsing so `LogLine.plain_text` never duplicates timestamps (`BUG-P2-01`).
#[must_use]
pub fn strip_leading_rfc3339_timestamp<'a>(raw: &'a str, known_timestamp: Option<&str>) -> &'a str {
    if let Some(ts) = known_timestamp.map(str::trim).filter(|s| !s.is_empty())
        && let Some(rest) = raw.strip_prefix(ts)
    {
        if let Some(after_space) = rest.strip_prefix(' ') {
            return after_space;
        }
        if rest.is_empty() {
            return "";
        }
    }
    if let Some((first, rest)) = raw.split_once(' ')
        && looks_like_rfc3339_timestamp(first)
    {
        return rest;
    }
    raw
}

fn looks_like_rfc3339_timestamp(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    // Minimum RFC3339: `YYYY-MM-DDTHH:MM:SSZ` (20 bytes)
    if bytes.len() < 20 {
        return false;
    }
    bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && (bytes[8..10].iter().all(u8::is_ascii_digit))
        && (bytes[10] == b'T' || bytes[10] == b't')
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[13] == b':'
        && bytes[14..16].iter().all(u8::is_ascii_digit)
        && bytes[16] == b':'
        && bytes[17..19].iter().all(u8::is_ascii_digit)
        && (bytes.ends_with(b"Z")
            || bytes.ends_with(b"z")
            || (bytes.len() >= 25
                && matches!(bytes[bytes.len() - 6], b'+' | b'-')
                && bytes[bytes.len() - 3] == b':'))
}

/// Converts binary-safe [`DecodedSecretEntry`] records into the `(decoded_keys, raw_base64,
/// binary_keys)` fields emitted on `CoreEvent::SecretRevealed` (`BUG-P1-01`).
#[must_use]
pub fn decoded_secret_entries_to_event_fields(
    entries: &[DecodedSecretEntry],
) -> (
    BTreeMap<String, String>,
    BTreeMap<String, String>,
    Vec<String>,
) {
    let mut decoded_keys = BTreeMap::new();
    let mut raw_base64 = BTreeMap::new();
    let mut binary_keys = Vec::new();
    for entry in entries {
        raw_base64.insert(entry.key.clone(), entry.raw_base64.clone());
        if entry.is_binary {
            binary_keys.push(entry.key.clone());
            decoded_keys.insert(
                entry.key.clone(),
                format!("<binary:{} bytes>", entry.byte_len),
            );
        } else {
            decoded_keys.insert(
                entry.key.clone(),
                entry.utf8_text.clone().unwrap_or_default(),
            );
        }
    }
    (decoded_keys, raw_base64, binary_keys)
}

/// Converts [`SecretPatchEntry`] items into `(base64_updates, remove_keys)` for binary-safe
/// `patch_secret_data_raw` without forcing `String::from_utf8` on `value_base64` (`BUG-P1-01`).
pub fn secret_entries_to_base64_updates_and_removals(
    entries: &[SecretPatchEntry],
) -> Result<(BTreeMap<String, String>, Vec<String>), AppError> {
    let mut updates_b64 = BTreeMap::new();
    let mut remove_keys = Vec::new();
    for entry in entries {
        let key = entry.key.trim();
        if key.is_empty() {
            return Err(AppError::validation("secret patch key must not be empty"));
        }
        if entry.delete {
            remove_keys.push(key.to_owned());
        } else if let Some(ref utf8) = entry.value_utf8 {
            updates_b64.insert(key.to_owned(), base64_encode(utf8.as_bytes()));
        } else if let Some(ref b64) = entry.value_base64 {
            let decoded = base64_decode(b64)?;
            updates_b64.insert(key.to_owned(), base64_encode(&decoded));
        }
    }
    Ok((updates_b64, remove_keys))
}

/// Converts [`SecretPatchEntry`] items into `(utf8_updates, remove_keys)` for `patch_secret_data`.
#[allow(dead_code)]
pub fn secret_entries_to_updates_and_removals(
    entries: &[SecretPatchEntry],
) -> Result<(BTreeMap<String, String>, Vec<String>), AppError> {
    let mut updates = BTreeMap::new();
    let mut remove_keys = Vec::new();
    for entry in entries {
        let key = entry.key.trim();
        if key.is_empty() {
            return Err(AppError::validation("secret patch key must not be empty"));
        }
        if entry.delete {
            remove_keys.push(key.to_owned());
        } else if let Some(ref utf8) = entry.value_utf8 {
            updates.insert(key.to_owned(), utf8.clone());
        } else if let Some(ref b64) = entry.value_base64 {
            let decoded = base64_decode(b64)?;
            let text = String::from_utf8(decoded).map_err(|_| {
                AppError::validation(format!(
                    "secret key `{key}` base64 payload is not valid UTF-8"
                ))
            })?;
            updates.insert(key.to_owned(), text);
        }
    }
    Ok((updates, remove_keys))
}

/// Returns a copy of `snapshot` with all Kubernetes `Secret` payloads, sensitive annotations
/// (including `kubectl.kubernetes.io/last-applied-configuration`), and `extra_columns` redacted
/// prior to SQLite snapshot storage or external inspection (`SEC-08`).
#[must_use]
pub fn redact_snapshot_for_storage(snapshot: &ClusterSnapshot) -> ClusterSnapshot {
    let mut copy = snapshot.clone();
    for records in copy.resources_by_kind.values_mut() {
        for rec in records.iter_mut() {
            let is_secret = rec.key.kind.kind.eq_ignore_ascii_case("Secret");
            if let Some(ref json_val) = rec.summary_json {
                rec.summary_json = Some(SafetyGuard::redact_json_secrets(json_val));
            }
            for (k, v) in &mut rec.annotations {
                if k == "kubectl.kubernetes.io/last-applied-configuration" {
                    if let Ok(parsed) = serde_json::from_str::<Value>(v) {
                        *v = SafetyGuard::redact_json_secrets(&parsed).to_string();
                    } else {
                        *v = REDACTED_MARKER.to_owned();
                    }
                } else if is_sensitive_key(k) {
                    *v = REDACTED_MARKER.to_owned();
                } else if is_secret {
                    *v = SafetyGuard::redact_text_secrets(v);
                }
            }
            for (k, v) in &mut rec.extra_columns {
                if is_sensitive_key(k) {
                    *v = REDACTED_MARKER.to_owned();
                } else {
                    *v = SafetyGuard::redact_text_secrets(v);
                }
            }
        }
    }
    copy
}

/// Returns a copy of `detail` with `manifest_yaml`, `user_values_yaml`, `default_values_yaml`,
/// and `computed_values_yaml` unconditionally redacted via [`SafetyGuard::redact_yaml_secrets`]
/// (`SEC-10`).
#[must_use]
pub fn redact_helm_release_detail(detail: &HelmReleaseDetail) -> HelmReleaseDetail {
    let mut copy = detail.clone();
    copy.manifest_yaml = SafetyGuard::redact_yaml_secrets(&copy.manifest_yaml);
    copy.user_values_yaml = SafetyGuard::redact_yaml_secrets(&copy.user_values_yaml);
    copy.default_values_yaml = SafetyGuard::redact_yaml_secrets(&copy.default_values_yaml);
    copy.computed_values_yaml = SafetyGuard::redact_yaml_secrets(&copy.computed_values_yaml);
    copy
}

/// Extracts GitOps applications (`Application`, `ApplicationSet`, `AppProject`, Flux `Kustomization`,
/// Flux `HelmRelease`) cached inside `snapshot`.
#[must_use]
pub fn collect_gitops_apps_from_snapshot(snapshot: &ClusterSnapshot) -> Vec<GitOpsAppSummary> {
    let mut out = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records {
            let Some(ref raw) = rec.summary_json else {
                continue;
            };
            if let Ok(app) = parse_gitops_object(&snapshot.cluster_id, raw) {
                out.push(app);
                continue;
            }
            if rec.key.kind.kind == "ApplicationSet"
                && let Ok(appset) = parse_argocd_application_set(&snapshot.cluster_id, raw)
            {
                let err_msg = appset
                    .conditions
                    .iter()
                    .find(|c| c.condition_type.contains("Error"))
                    .map(|c| c.message.clone());
                out.push(GitOpsAppSummary {
                    cluster_id: snapshot.cluster_id.clone(),
                    tool: GitOpsTool::ArgoCd,
                    namespace: appset.namespace,
                    name: appset.name,
                    sync_status: format!("{} generators", appset.generators.len()),
                    health_status: if err_msg.is_none() {
                        "Healthy".to_owned()
                    } else {
                        "Degraded".to_owned()
                    },
                    revision: appset.template_target_revision,
                    source_url: appset.template_repo_url,
                    suspended: false,
                    message: err_msg,
                });
            } else if rec.key.kind.kind == "AppProject"
                && let Ok(proj) = parse_argocd_app_project(&snapshot.cluster_id, raw)
            {
                out.push(GitOpsAppSummary {
                    cluster_id: snapshot.cluster_id.clone(),
                    tool: GitOpsTool::ArgoCd,
                    namespace: proj.namespace,
                    name: format!("project/{}", proj.name),
                    sync_status: format!("{} repos", proj.source_repos.len()),
                    health_status: "Healthy".to_owned(),
                    revision: String::new(),
                    source_url: proj.source_repos.first().cloned().unwrap_or_default(),
                    suspended: false,
                    message: (!proj.description.is_empty()).then_some(proj.description),
                });
            }
        }
    }
    out
}

/// Builds a [`HelmCliScope`] pinned to the cluster's kubeconfig, context, and namespace.
#[must_use]
pub fn build_helm_cli_scope(
    config: &AppConfig,
    catalog_entries: &[clustivo_types::ClusterCatalogEntry],
    cluster_id: &ClusterId,
    namespace: &str,
) -> HelmCliScope {
    let entry = catalog_entries.iter().find(|e| &e.cluster_id == cluster_id);
    let kubeconfig = entry
        .map(|e| PathBuf::from(&e.kubeconfig_path))
        .or_else(|| config.kubeconfig_paths.first().map(PathBuf::from));
    let kube_context = entry
        .map(|e| e.context_name.clone())
        .or_else(|| Some(cluster_id.0.clone()));
    HelmCliScope {
        kubeconfig,
        kube_context,
        namespace: (!namespace.is_empty()).then(|| namespace.to_owned()),
    }
}

/// Converts `clustivo_analysis::NodeTopology` into serializable `clustivo_types::NodeTopology`.
#[must_use]
pub fn convert_node_topology(src: clustivo_analysis::NodeTopology) -> clustivo_types::NodeTopology {
    let conv_ratio = |r: clustivo_analysis::ResourceRatio| clustivo_types::ResourceRatio {
        allocatable: r.allocatable,
        requested: r.requested,
        actual: r.actual,
        requested_ratio: r.requested_ratio,
        actual_ratio: r.actual_ratio,
    };
    clustivo_types::NodeTopology {
        cluster_id: src.cluster_id,
        regions: src
            .regions
            .into_iter()
            .map(|rg| clustivo_types::RegionTopologyGroup {
                region: rg.region,
                zones: rg
                    .zones
                    .into_iter()
                    .map(|zg| clustivo_types::ZoneTopologyGroup {
                        zone: zg.zone,
                        nodes: zg
                            .nodes
                            .into_iter()
                            .map(|nc| clustivo_types::NodeTopologyCard {
                                key: nc.key,
                                node_name: nc.node_name,
                                node_pool: nc.node_pool,
                                zone: nc.zone,
                                arch: nc.arch,
                                is_spot: nc.is_spot,
                                kubelet_version: nc.kubelet_version,
                                kubelet_version_skew: nc.kubelet_version_skew,
                                health: nc.health,
                                status: nc.status,
                                schedulable: nc.schedulable,
                                roles: nc.roles,
                                taints: nc.taints,
                                cpu: conv_ratio(nc.cpu),
                                memory: conv_ratio(nc.memory),
                                pods_ratio: conv_ratio(nc.pods_ratio),
                                gpu_allocatable: nc.gpu_allocatable,
                                gpu_requested: nc.gpu_requested,
                                dra_slices: nc.dra_slices,
                                dra_devices: nc.dra_devices,
                                pods: nc
                                    .pods
                                    .into_iter()
                                    .map(|p| clustivo_types::NodePodSummary {
                                        key: p.key,
                                        status: p.status,
                                        health: p.health,
                                        cpu_request_m: p.cpu_request_m,
                                        mem_request_bytes: p.mem_request_bytes,
                                        gpu_request: p.gpu_request,
                                    })
                                    .collect(),
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect(),
        total_nodes: src.total_nodes,
        total_pods: src.total_pods,
        total_gpus: src.total_gpus,
        total_dra_devices: src.total_dra_devices,
    }
}

/// Resolves the current OS user's home directory using platform-native precedence
/// (`USERPROFILE` before `HOME` on Windows, `HOME` before `USERPROFILE` on Unix).
#[must_use]
pub fn resolve_user_home_dir() -> PathBuf {
    clustivo_platform::paths::resolve_os_home_dir().unwrap_or_else(std::env::temp_dir)
}

/// Shared map from `(cluster_id, namespace, pod_name)` to active `LogStreamId`.
pub type LogStreamIndex =
    Arc<RwLock<BTreeMap<(ClusterId, String, String), clustivo_types::LogStreamId>>>;

/// Normalizes and deduplicates keymap bindings by action using `clustivo_platform::upsert_keymap_binding`.
#[must_use]
pub fn normalize_keymap_bindings(bindings: Vec<KeymapBinding>) -> Vec<KeymapBinding> {
    let mut normalized = Vec::with_capacity(bindings.len());
    for binding in bindings {
        upsert_keymap_binding(&mut normalized, binding);
    }
    normalized
}

fn strip_managed_fields_in_place(value: &mut Value) {
    if let Some(meta) = value
        .as_object_mut()
        .and_then(|o| o.get_mut("metadata"))
        .and_then(Value::as_object_mut)
    {
        meta.remove("managedFields");
    }
}

/// Formats a Kubernetes manifest in [`ExportFormat::RawYaml`], [`ExportFormat::CleanYaml`],
/// [`ExportFormat::NeatYaml`] (via `clustivo_k8s::codec::strip_neat_gitops_yaml`), or
/// [`ExportFormat::Json`], always redacting `Secret` data and sensitive fields (`F-06.10`, `SEC-10`).
pub fn format_resource_export(
    yaml: &str,
    raw_json: Option<&Value>,
    format: ExportFormat,
) -> Result<String, AppError> {
    if let Some(json_val) = raw_json {
        let mut safe_val = SafetyGuard::redact_json_secrets(json_val);
        return match format {
            ExportFormat::RawYaml => {
                if !yaml.trim().is_empty() {
                    Ok(SafetyGuard::redact_yaml_secrets(yaml))
                } else {
                    json_to_yaml(&safe_val)
                }
            }
            ExportFormat::CleanYaml => {
                strip_managed_fields_in_place(&mut safe_val);
                json_to_yaml(&safe_val)
            }
            ExportFormat::NeatYaml => {
                strip_neat_gitops_fields_in_place(&mut safe_val);
                json_to_yaml(&safe_val)
            }
            ExportFormat::Json => Ok(serde_json::to_string_pretty(&safe_val)?),
        };
    }

    let safe_yaml = SafetyGuard::redact_yaml_secrets(yaml);

    match format {
        ExportFormat::RawYaml => Ok(safe_yaml),
        ExportFormat::CleanYaml => {
            let mut docs = parse_yaml_documents(&safe_yaml)?;
            let mut out = Vec::with_capacity(docs.len());
            for doc in &mut docs {
                *doc = SafetyGuard::redact_json_secrets(doc);
                strip_managed_fields_in_place(doc);
                out.push(json_to_yaml(doc)?.trim_end().to_owned());
            }
            Ok(out.join("\n---\n"))
        }
        ExportFormat::NeatYaml => strip_neat_gitops_yaml(&safe_yaml),
        ExportFormat::Json => {
            let docs: Vec<Value> = parse_yaml_documents(&safe_yaml)?
                .into_iter()
                .map(|doc| SafetyGuard::redact_json_secrets(&doc))
                .collect();
            if docs.len() == 1 {
                Ok(serde_json::to_string_pretty(&docs[0])?)
            } else {
                Ok(serde_json::to_string_pretty(&docs)?)
            }
        }
    }
}

/// Ensures `apiVersion`, `kind`, `metadata.name`, and `metadata.namespace` are populated on a
/// [`ResourceRecord`]'s JSON representation for analyzers and drift engines.
pub(crate) fn ensure_record_json(rec: &ResourceRecord) -> Option<Value> {
    let mut val = rec.summary_json.clone()?;
    let map = val.as_object_mut()?;
    map.entry("apiVersion".to_owned())
        .or_insert_with(|| Value::String(rec.key.kind.api_version()));
    map.entry("kind".to_owned())
        .or_insert_with(|| Value::String(rec.key.kind.kind.clone()));
    let meta = map
        .entry("metadata".to_owned())
        .or_insert_with(|| Value::Object(Default::default()));
    if let Some(meta_map) = meta.as_object_mut() {
        meta_map
            .entry("name".to_owned())
            .or_insert_with(|| Value::String(rec.key.name.clone()));
        if let Some(ref ns) = rec.key.namespace {
            meta_map
                .entry("namespace".to_owned())
                .or_insert_with(|| Value::String(ns.clone()));
        }
    }
    Some(val)
}

/// Extracts all JSON objects matching `kind` from a [`ClusterSnapshot`].
pub(crate) fn extract_snapshot_objects_of_kind(
    snapshot: &ClusterSnapshot,
    kind: &str,
) -> Vec<Value> {
    let mut out = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records {
            if rec.key.kind.kind == kind
                && let Some(val) = ensure_record_json(rec)
            {
                out.push(val);
            }
        }
    }
    out
}

/// Extracts all manifest JSON objects from a [`ClusterSnapshot`], optionally filtered by namespace.
pub(crate) fn extract_all_snapshot_manifests(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records {
            if let Some(ns) = namespace
                && rec.key.namespace.as_deref().is_some_and(|rns| rns != ns)
            {
                continue;
            }
            if let Some(val) = ensure_record_json(rec) {
                out.push(val);
            }
        }
    }
    out
}

/// Computes the aggregate CPU CFS throttling percentage (`0..=100`) for `node_name` from Prometheus
/// CFS throttling series, scoping to pods scheduled on `node_name` when known (`F-10.5`).
#[must_use]
pub(crate) fn compute_node_cfs_throttled_percent(
    snapshot: &ClusterSnapshot,
    node_name: &str,
    series: &[MetricsSeries],
) -> Option<f32> {
    if series.is_empty() {
        return None;
    }

    let mut pods_on_node: HashSet<(Option<String>, String)> = HashSet::new();
    for records in snapshot.resources_by_kind.values() {
        for rec in records {
            if rec.key.kind.kind != "Pod" {
                continue;
            }
            let scheduled = rec
                .summary_json
                .as_ref()
                .and_then(|j| j.pointer("/spec/nodeName"))
                .and_then(Value::as_str);
            if scheduled == Some(node_name) {
                pods_on_node.insert((rec.key.namespace.clone(), rec.key.name.clone()));
            }
        }
    }

    let mut matched_values = Vec::new();
    let mut fallback_values = Vec::new();
    for s in series {
        let Some(val) = s
            .points
            .last()
            .map(|p| p.value)
            .filter(|v| v.is_finite() && *v >= 0.0)
        else {
            continue;
        };
        fallback_values.push(val);

        let label_matches_node =
            s.label == node_name || s.label.starts_with(&format!("{node_name}:"));
        let label_matches_pod = pods_on_node.iter().any(|(ns, pod)| {
            if let Some(ns) = ns {
                s.label == format!("{ns}/{pod}") || s.label == *pod
            } else {
                s.label == *pod
            }
        });
        if label_matches_node || label_matches_pod {
            matched_values.push(val);
        }
    }

    let values = if !matched_values.is_empty() {
        matched_values
    } else if pods_on_node.is_empty() {
        fallback_values
    } else {
        return None;
    };

    if values.is_empty() {
        return None;
    }
    let avg = values.iter().sum::<f64>() / (values.len() as f64);
    Some((avg as f32).clamp(0.0, 100.0))
}

/// Tags PromQL series with a descriptive metric prefix in `id` and `label`.
pub(crate) fn label_prom_series(
    mut series: Vec<MetricsSeries>,
    metric_prefix: &str,
) -> Vec<MetricsSeries> {
    let prefix_colon = format!("{metric_prefix}:");
    for s in &mut series {
        if !s.id.starts_with(&prefix_colon) {
            s.id = format!("{metric_prefix}:{}", s.id);
        }
        if !s.label.starts_with(&prefix_colon) {
            s.label = if s.label.trim().is_empty() {
                metric_prefix.to_owned()
            } else {
                format!("{metric_prefix}: {}", s.label)
            };
        }
    }
    series
}

/// Merges `incoming` [`MetricsSeries`] into `existing`, replacing series with identical
/// `id` while preserving unrelated series (e.g. CPU/memory + GPU/OOM).
#[must_use]
pub(crate) fn merge_metrics_series(
    existing: &[MetricsSeries],
    incoming: Vec<MetricsSeries>,
) -> Vec<MetricsSeries> {
    let mut out = existing.to_vec();
    for s in incoming {
        if let Some(pos) = out.iter().position(|e| e.id == s.id) {
            out[pos] = s;
        } else {
            out.push(s);
        }
    }
    out
}

/// Live [`McpDataSource`] backed by [`crate::real::RealCoreBackend`]'s sharded snapshots &
/// `LogEngine`.
pub struct RealMcpDataSource {
    pub snapshots: SnapshotShardMap,
    pub logs: Arc<LogEngine>,
    pub log_streams: LogStreamIndex,
}

impl McpDataSource for RealMcpDataSource {
    fn list_cluster_ids(&self) -> Vec<ClusterId> {
        self.snapshots
            .read()
            .ok()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn get_snapshot(&self, cluster_id: &ClusterId) -> Option<ClusterSnapshot> {
        let shard = self
            .snapshots
            .read()
            .ok()
            .and_then(|g| g.get(cluster_id).cloned())?;
        shard.read().ok().map(|s| s.snapshot.clone())
    }

    fn get_recent_logs(&self, cluster_id: &ClusterId, namespace: &str, pod: &str) -> Vec<String> {
        let stream_id = self.log_streams.read().ok().and_then(|g| {
            g.get(&(cluster_id.clone(), namespace.to_owned(), pod.to_owned()))
                .cloned()
        });
        let Some(sid) = stream_id else {
            return Vec::new();
        };
        self.logs
            .merged_lines(&sid)
            .into_iter()
            .filter(|l| l.pod_name == pod)
            .map(|l| l.plain_text)
            .collect()
    }
}

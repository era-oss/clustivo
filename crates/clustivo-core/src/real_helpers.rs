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
    HelmReleaseDetail, KeymapBinding, KubeBinaryOverride, MetricsSeries, MetricsSourceKind,
    NetworkProfile, NetworkTransport, ObjectKey, ResourceCategory, ResourceKindRef, ResourceRecord,
    ResourceUid, SecretPatchEntry,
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
    let list = entry.snapshot.kind_records_mut(key.clone());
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
    let list = snapshot.kind_records_mut(key);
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

/// Maximum number of Helm revisions cached/fetched per `(namespace, release_name)`.
pub(crate) const MAX_HELM_REVISIONS_PER_RELEASE: usize = 10;
/// Maximum total Helm release entries retained per cluster in `helm_cache`.
pub(crate) const MAX_HELM_CACHE_ENTRIES_PER_CLUSTER: usize = 500;

/// Prunes cached Helm release entries to keep at most [`MAX_HELM_REVISIONS_PER_RELEASE`] newest
/// revisions per release and at most [`MAX_HELM_CACHE_ENTRIES_PER_CLUSTER`] total entries.
pub(crate) fn prune_helm_cache_entries(
    entries: &mut BTreeMap<(String, String, u32), HelmReleaseDetail>,
) {
    let mut revs_by_rel: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();
    for (ns, name, rev) in entries.keys() {
        revs_by_rel
            .entry((ns.clone(), name.clone()))
            .or_default()
            .push(*rev);
    }
    let mut to_remove: Vec<(String, String, u32)> = Vec::new();
    for ((ns, name), revs) in revs_by_rel {
        if revs.len() > MAX_HELM_REVISIONS_PER_RELEASE {
            // BTreeMap keys are sorted ascending by rev; drop the oldest excess revisions.
            let drop_count = revs.len() - MAX_HELM_REVISIONS_PER_RELEASE;
            for rev in revs.into_iter().take(drop_count) {
                to_remove.push((ns.clone(), name.clone(), rev));
            }
        }
    }
    for k in to_remove {
        entries.remove(&k);
    }
    if entries.len() > MAX_HELM_CACHE_ENTRIES_PER_CLUSTER {
        let mut by_updated: Vec<(i64, (String, String, u32))> = entries
            .iter()
            .map(|(k, v)| (v.summary.updated_epoch_ms, k.clone()))
            .collect();
        by_updated.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.2.cmp(&b.1.2)));
        let drop_count = entries.len() - MAX_HELM_CACHE_ENTRIES_PER_CLUSTER;
        for (_, k) in by_updated.into_iter().take(drop_count) {
            entries.remove(&k);
        }
    }
}

/// Returns `true` for core built-in kinds retained in snapshots even after `UnwatchResourceKind`
/// because overview/topology/sanitizer views depend on them.
pub(crate) fn is_core_retained_kind(kind: &ResourceKindRef) -> bool {
    matches!(
        (kind.group.as_str(), kind.kind.as_str()),
        (
            "",
            "Pod"
                | "Node"
                | "Namespace"
                | "Service"
                | "Event"
                | "PersistentVolumeClaim"
                | "ConfigMap"
                | "Secret"
        ) | (
            "apps",
            "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet"
        ) | ("batch", "Job" | "CronJob")
            | ("events.k8s.io", "Event")
    )
}

/// Lists and decodes Helm v3 release objects (`sh.helm.release.v1.*`) from Secrets (and
/// ConfigMaps fallback) using pure-Rust [`clustivo_helm::decode_helm_storage_object`].
///
/// NOTE: Once `clustivo-k8s` exposes a label-selector overload for `list_namespaces_fallback`,
/// pass `ListParams::default().labels("owner=helm")` so the API server filters out non-Helm
/// Secrets/ConfigMaps before sending them over the wire.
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
        let client = session.effective_client();
        let records = match session
            .watches
            .list_namespaces_fallback(&client, &session.discovery, &kind, &target_namespaces)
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

        // Group matching Helm storage objects by `(namespace, release_name)` so we only fetch
        // the newest `MAX_HELM_REVISIONS_PER_RELEASE` revisions over the network.
        let mut candidates: BTreeMap<(String, String), Vec<(u32, ObjectKey)>> = BTreeMap::new();
        for rec in records.into_iter() {
            let Some((rel_name, rev)) = parse_helm_storage_name(&rec.key.name) else {
                continue;
            };
            let ns = rec.key.namespace.clone().unwrap_or_default();
            candidates
                .entry((ns, rel_name))
                .or_default()
                .push((rev, rec.key));
        }

        for list in candidates.values_mut() {
            list.sort_by_key(|a| std::cmp::Reverse(a.0));
            list.truncate(MAX_HELM_REVISIONS_PER_RELEASE);
        }

        for (_rel_key, list) in candidates {
            for (_rev, key) in list {
                let raw_json = match pool.fetch_resource_yaml(&key, true).await {
                    Ok((_, json)) => json,
                    Err(err) => {
                        tracing::debug!(
                            cluster = %cluster_id,
                            object = %key.display_qualified(),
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
                            object = %key.display_qualified(),
                            error = %err,
                            "failed decoding helm v3 release payload"
                        );
                    }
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
    prune_helm_cache_entries(&mut releases);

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
        for pod in pods.iter() {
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
            for ing in records.iter() {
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
            for binding in records.iter() {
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
        for rec in records.iter() {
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
        for rec in records.iter() {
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
        for svc in Arc::make_mut(records).iter_mut() {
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
///
/// Expects the full merged cluster metrics cache (not an unmerged single-namespace slice): for
/// each metric class (`node:cpu`, `node:memory`, `pod:cpu`, `pod:memory`), if `series` contains at
/// least one valid point from an authoritative usage source (`MetricsServer`, `PrometheusProxy`,
/// or `PrometheusExternal`), absent nodes/pods have that field cleared to `None` so terminated or
/// scaled-to-zero workloads do not keep stale values (matching GUI
/// `apply_metrics_to_cluster_resources`). Partial polls lacking authoritative series for a class
/// preserve existing cached values for that class.
/// Escapes a PromQL label matcher value (matching `clustivo-k8s`).
pub(crate) fn escape_promql_label_value(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Hydrates authoritative usage series onto cached `Node` and `Pod` records inside `snapshot`
/// (`T3-17`, `F-10.4`).
///
/// Expects the full merged cluster metrics cache:
/// - When `polled_namespace` is `None` (cluster-wide poll), absent nodes and pods in all
///   namespaces have a metric field cleared to `None` whenever `series` contains at least one
///   valid point from an authoritative usage source for that class.
/// - When `polled_namespace` is `Some(ns)`, only absent pods inside `ns` are cleared; nodes and
///   pods in other namespaces are never cleared (present entries may still be updated).
pub(crate) fn hydrate_metrics_onto_snapshot(
    snapshot: &mut ClusterSnapshot,
    series: &[MetricsSeries],
    polled_namespace: Option<&str>,
) {
    if series.is_empty() {
        return;
    }
    let mut node_cpu: HashMap<String, u64> = HashMap::new();
    let mut node_mem: HashMap<String, u64> = HashMap::new();
    let mut pod_cpu: HashMap<(String, String), u64> = HashMap::new();
    let mut pod_mem: HashMap<(String, String), u64> = HashMap::new();
    let mut has_auth_node_cpu = false;
    let mut has_auth_node_mem = false;
    let mut has_auth_pod_cpu = false;
    let mut has_auth_pod_mem = false;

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
        let is_auth = is_authoritative_usage_source(s.source);
        if let Some(rest) = s.id.strip_prefix("node:") {
            if let Some(name) = rest.strip_suffix(":cpu") {
                node_cpu.insert(name.to_owned(), rounded);
                if is_auth {
                    has_auth_node_cpu = true;
                }
            } else if let Some(name) = rest.strip_suffix(":memory") {
                node_mem.insert(name.to_owned(), rounded);
                if is_auth {
                    has_auth_node_mem = true;
                }
            }
        } else if let Some(rest) = s.id.strip_prefix("pod:") {
            if let Some(ns_pod) = rest.strip_suffix(":cpu")
                && let Some((ns, pod)) = ns_pod.split_once('/')
            {
                pod_cpu.insert((ns.to_owned(), pod.to_owned()), rounded);
                if is_auth {
                    has_auth_pod_cpu = true;
                }
            } else if let Some(ns_pod) = rest.strip_suffix(":memory")
                && let Some((ns, pod)) = ns_pod.split_once('/')
            {
                pod_mem.insert((ns.to_owned(), pod.to_owned()), rounded);
                if is_auth {
                    has_auth_pod_mem = true;
                }
            }
        }
    }

    if node_cpu.is_empty() && node_mem.is_empty() && pod_cpu.is_empty() && pod_mem.is_empty() {
        return;
    }

    for (kind_key, records) in &mut snapshot.resources_by_kind {
        if kind_key.ends_with("/Node") {
            let clear_absent = polled_namespace.is_none();
            for node in Arc::make_mut(records).iter_mut() {
                if clear_absent && has_auth_node_cpu {
                    node.cpu_usage_m = node_cpu.get(&node.key.name).copied();
                } else if let Some(&cpu) = node_cpu.get(&node.key.name) {
                    node.cpu_usage_m = Some(cpu);
                }
                if clear_absent && has_auth_node_mem {
                    node.mem_usage_bytes = node_mem.get(&node.key.name).copied();
                } else if let Some(&mem) = node_mem.get(&node.key.name) {
                    node.mem_usage_bytes = Some(mem);
                }
            }
        } else if kind_key.ends_with("/Pod") {
            for pod in Arc::make_mut(records).iter_mut() {
                let ns = pod.key.namespace.as_deref().unwrap_or("default");
                let in_scope = polled_namespace.is_none_or(|scope_ns| scope_ns == ns);
                let key = (ns.to_owned(), pod.key.name.clone());
                if in_scope && has_auth_pod_cpu {
                    pod.cpu_usage_m = pod_cpu.get(&key).copied();
                } else if let Some(&cpu) = pod_cpu.get(&key) {
                    pod.cpu_usage_m = Some(cpu);
                }
                if in_scope && has_auth_pod_mem {
                    pod.mem_usage_bytes = pod_mem.get(&key).copied();
                } else if let Some(&mem) = pod_mem.get(&key) {
                    pod.mem_usage_bytes = Some(mem);
                }
            }
        }
    }
}

/// Extracted kubeconfig credentials and cluster-level transport options (`tls-server-name`,
/// `proxy-url`) resolved across one or more merged kubeconfig files (`#62` #4, #10).
#[derive(Clone, Debug, Default)]
pub(crate) struct ExtractedKubeconfigAuth {
    pub(crate) ca_data_b64: Option<String>,
    pub(crate) insecure_skip_tls_verify: bool,
    pub(crate) tls_server_name: Option<String>,
    pub(crate) proxy_url: Option<String>,
    pub(crate) auth: EphemeralKubeconfigAuth,
}

/// Extracts full authentication credentials (`token`, `tokenFile`, client cert/key data & files,
/// CA data/file, `insecure-skip-tls-verify`, `tls-server-name`, `proxy-url`, basic auth,
/// impersonation, `auth-provider`, and `exec` plugin block) for `context_name` from a single
/// kubeconfig file on disk (`T3-05`, `F-08.3`).
#[must_use]
#[allow(dead_code)]
pub(crate) fn extract_ephemeral_kubeconfig_auth(
    kubeconfig_path: &Path,
    context_name: &str,
) -> (Option<String>, bool, EphemeralKubeconfigAuth) {
    let extracted = extract_ephemeral_kubeconfig_details_from_paths(
        &[kubeconfig_path.to_path_buf()],
        context_name,
    );
    (
        extracted.ca_data_b64,
        extracted.insecure_skip_tls_verify,
        extracted.auth,
    )
}

/// Resolves kubeconfig auth credentials and cluster transport settings across merged
/// `KUBECONFIG=file1:file2` paths, resolving relative cert/key/CA/token paths against the
/// **defining** file's parent directory (first file defining each named entry wins per kubeconfig
/// merge rules).
#[must_use]
pub(crate) fn extract_ephemeral_kubeconfig_details_from_paths(
    kubeconfig_paths: &[PathBuf],
    context_name: &str,
) -> ExtractedKubeconfigAuth {
    let mut parsed_docs: Vec<(PathBuf, Value)> = Vec::new();
    for path in kubeconfig_paths {
        let Ok(raw) = std::fs::read_to_string(path) else {
            continue;
        };
        let Ok(docs) = parse_yaml_documents(&raw) else {
            continue;
        };
        if let Some(doc) = docs.into_iter().next() {
            parsed_docs.push((path.clone(), doc));
        }
    }

    let resolve_relative = |defining_path: &Path, raw_path: &str| -> String {
        let p = Path::new(raw_path);
        if p.is_absolute() {
            raw_path.to_owned()
        } else {
            let base_dir = defining_path.parent().unwrap_or_else(|| Path::new("."));
            base_dir.join(p).to_string_lossy().into_owned()
        }
    };

    // First file defining `context_name` wins.
    let ctx_entry = parsed_docs.iter().find_map(|(_, doc)| {
        doc.get("contexts")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|c| c.get("name").and_then(Value::as_str) == Some(context_name))
            })
            .and_then(|c| c.get("context"))
    });
    let cluster_name = ctx_entry
        .and_then(|c| c.get("cluster"))
        .and_then(Value::as_str);
    let user_name = ctx_entry
        .and_then(|c| c.get("user"))
        .and_then(Value::as_str);

    // First file defining `cluster_name` / `user_name` wins; track its defining path!
    let cluster_found = cluster_name.and_then(|cname| {
        parsed_docs.iter().find_map(|(path, doc)| {
            doc.get("clusters")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
                })
                .and_then(|c| c.get("cluster"))
                .map(|obj| (path.as_path(), obj))
        })
    });
    let user_found = user_name.and_then(|uname| {
        parsed_docs.iter().find_map(|(path, doc)| {
            doc.get("users")
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .find(|u| u.get("name").and_then(Value::as_str) == Some(uname))
                })
                .and_then(|u| u.get("user"))
                .map(|obj| (path.as_path(), obj))
        })
    });

    let mut out = ExtractedKubeconfigAuth::default();
    if let Some((cluster_path, cluster_obj)) = cluster_found {
        out.ca_data_b64 = cluster_obj
            .get("certificate-authority-data")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.insecure_skip_tls_verify = cluster_obj
            .get("insecure-skip-tls-verify")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        out.tls_server_name = cluster_obj
            .get("tls-server-name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.proxy_url = cluster_obj
            .get("proxy-url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ca_file) = cluster_obj
            .get("certificate-authority")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.auth.certificate_authority = Some(resolve_relative(cluster_path, ca_file));
        }
    }

    if let Some((user_path, user)) = user_found {
        out.auth.client_certificate_data = user
            .get("client-certificate-data")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.auth.client_key_data = user
            .get("client-key-data")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.auth.client_certificate = user
            .get("client-certificate")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| resolve_relative(user_path, p));
        out.auth.client_key = user
            .get("client-key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| resolve_relative(user_path, p));
        out.auth.token = user
            .get("token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.auth.token_file = user
            .get("tokenFile")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| resolve_relative(user_path, p));
        out.auth.username = user
            .get("username")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.auth.password = user
            .get("password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        // Impersonation fields (`as`, `as-uid`, `as-groups`, `as-user-extra`).
        out.auth.impersonate = user
            .get("as")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        out.auth.impersonate_uid = user
            .get("as-uid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(groups) = user.get("as-groups").and_then(Value::as_array) {
            out.auth.impersonate_groups = groups
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
        if let Some(extra) = user.get("as-user-extra").and_then(Value::as_object) {
            for (k, v) in extra {
                if let Some(vals) = v.as_array() {
                    out.auth.impersonate_user_extra.insert(
                        k.clone(),
                        vals.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect(),
                    );
                }
            }
        }

        // Legacy `auth-provider` block (`name` + `config`).
        if let Some(ap) = user.get("auth-provider").and_then(Value::as_object) {
            out.auth.auth_provider_name = ap
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(cfg) = ap.get("config").and_then(Value::as_object) {
                for (k, v) in cfg {
                    if let Some(s) = v.as_str() {
                        out.auth
                            .auth_provider_config
                            .insert(k.clone(), s.to_owned());
                    }
                }
            }
        }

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
            if let Some(drop_env) = exec_val.get("dropEnv").and_then(Value::as_array) {
                exec.drop_env = drop_env
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
            }
            exec.install_hint = exec_val
                .get("installHint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            exec.interactive_mode = exec_val
                .get("interactiveMode")
                .and_then(Value::as_str)
                .map(str::to_owned);
            exec.provide_cluster_info = exec_val.get("provideClusterInfo").and_then(Value::as_bool);
            out.auth.exec = Some(exec);
        }
    }

    out
}

/// RFC 3986 unreserved-only percent encoder for proxy userinfo (`user` / `pass`).
pub(crate) fn percent_encode_userinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            let hi = byte >> 4;
            let lo = byte & 0x0f;
            out.push(char::from(if hi < 10 {
                b'0' + hi
            } else {
                b'A' + (hi - 10)
            }));
            out.push(char::from(if lo < 10 {
                b'0' + lo
            } else {
                b'A' + (lo - 10)
            }));
        }
    }
    out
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
                    let enc_user = percent_encode_userinfo(user);
                    let enc_pass = percent_encode_userinfo(pass);
                    Some((format!("{scheme}://{enc_user}:{enc_pass}@{rest}"), true))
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
        let needs_redaction = records.iter().any(|rec| {
            let is_secret = rec.key.kind.kind.eq_ignore_ascii_case("Secret");
            is_secret
                || rec.summary_json.is_some()
                || rec.annotations.iter().any(|(k, v)| {
                    (k == "kubectl.kubernetes.io/last-applied-configuration"
                        && v != REDACTED_MARKER
                        && !v.is_empty())
                        || (is_sensitive_key(k) && v != REDACTED_MARKER)
                })
                || rec.extra_columns.iter().any(|(_, v)| v != REDACTED_MARKER)
        });
        if !needs_redaction {
            continue;
        }
        for rec in Arc::make_mut(records).iter_mut() {
            let is_secret = rec.key.kind.kind.eq_ignore_ascii_case("Secret");
            if let Some(ref json_val) = rec.summary_json {
                let redacted = SafetyGuard::redact_json_secrets(json_val);
                if redacted != **json_val {
                    rec.summary_json = Some(Arc::new(redacted));
                }
            }
            for (k, v) in &mut rec.annotations {
                if k == "kubectl.kubernetes.io/last-applied-configuration" {
                    if v == REDACTED_MARKER || v.is_empty() {
                        continue;
                    }
                    if let Ok(parsed) = serde_json::from_str::<Value>(v) {
                        *v = SafetyGuard::redact_json_secrets(&parsed).to_string();
                    } else {
                        *v = REDACTED_MARKER.to_owned();
                    }
                } else if is_sensitive_key(k) {
                    if v != REDACTED_MARKER {
                        *v = REDACTED_MARKER.to_owned();
                    }
                } else if is_secret {
                    *v = SafetyGuard::redact_text_secrets(v);
                }
            }
            for (k, v) in &mut rec.extra_columns {
                if is_sensitive_key(k) {
                    if v != REDACTED_MARKER {
                        *v = REDACTED_MARKER.to_owned();
                    }
                } else {
                    let clean = SafetyGuard::redact_text_secrets(v);
                    if clean != *v {
                        *v = clean;
                    }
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
        for rec in records.iter() {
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

/// Builds a [`HelmCliScope`] pinned to the cluster's kubeconfig, context, namespace, and any
/// active RBAC impersonation identity.
#[must_use]
pub fn build_helm_cli_scope(
    config: &AppConfig,
    catalog_entries: &[clustivo_types::ClusterCatalogEntry],
    cluster_id: &ClusterId,
    namespace: &str,
    impersonation: Option<&clustivo_types::ImpersonationSpec>,
) -> HelmCliScope {
    let entry = catalog_entries.iter().find(|e| &e.cluster_id == cluster_id);
    let kubeconfig = entry
        .map(|e| PathBuf::from(&e.kubeconfig_path))
        .or_else(|| config.kubeconfig_paths.first().map(PathBuf::from));
    let kube_context = entry
        .map(|e| e.context_name.clone())
        .or_else(|| Some(cluster_id.0.clone()));
    let (kube_as_user, kube_as_groups, kube_as_uid) = match impersonation {
        Some(spec) => (
            (!spec.user.trim().is_empty()).then(|| spec.user.trim().to_owned()),
            spec.groups
                .iter()
                .map(|g| g.trim().to_owned())
                .filter(|g| !g.is_empty())
                .collect(),
            spec.uid
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(str::to_owned),
        ),
        None => (None, Vec::new(), None),
    };
    HelmCliScope {
        kubeconfig,
        kube_context,
        namespace: (!namespace.is_empty()).then(|| namespace.to_owned()),
        kube_as_user,
        kube_as_groups,
        kube_as_uid,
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
    let mut val = rec.summary_json.as_deref()?.clone();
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
        if !rec.labels.is_empty() {
            let labels_val = meta_map
                .entry("labels".to_owned())
                .or_insert_with(|| Value::Object(Default::default()));
            if let Some(labels_map) = labels_val.as_object_mut() {
                for (k, v) in &rec.labels {
                    labels_map
                        .entry(k.clone())
                        .or_insert_with(|| Value::String(v.clone()));
                }
            }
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
        for rec in records.iter() {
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
        for rec in records.iter() {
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
        for rec in records.iter() {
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

/// Maximum distinct metrics series cached per cluster to bound memory on high-churn clusters.
/// Sized at 16,384 to support ~8,000 pods (CPU + memory pairs) plus nodes and auxiliary series
/// (~2.9 MiB serialized NDJSON, well under the 16 MiB daemon frame limit).
pub(crate) const MAX_METRICS_SERIES_PER_CLUSTER: usize = 16_384;
/// Maximum recent log lines returned by [`RealMcpDataSource::get_recent_logs`].
const MAX_MCP_RECENT_LOG_LINES: usize = 500;

fn latest_metric_ts(series: &MetricsSeries) -> i64 {
    series
        .points
        .iter()
        .map(|p| p.timestamp_epoch_ms)
        .max()
        .unwrap_or(i64::MIN)
}

/// Classifies a series into eviction tier and atomic group key:
/// - Tier 2: `node:<name>:{cpu,memory}` (highest priority — protected ahead of pods & aux)
/// - Tier 1: `pod:<ns>/<name>:{cpu,memory}` (evicted/kept atomically as a CPU+Memory pair)
/// - Tier 0: auxiliary series (`pvc:*`, `cfs:*`, `oom:*`, `dcgm_*`, sparklines, etc.)
fn metrics_eviction_group_key(id: &str) -> (u8, &str) {
    if let Some(base) = id
        .strip_prefix("node:")
        .and_then(|r| r.strip_suffix(":cpu").or_else(|| r.strip_suffix(":memory")))
    {
        (2, base)
    } else if let Some(base) = id
        .strip_prefix("pod:")
        .and_then(|r| r.strip_suffix(":cpu").or_else(|| r.strip_suffix(":memory")))
    {
        (1, base)
    } else {
        (0, id)
    }
}

fn is_authoritative_usage_source(source: MetricsSourceKind) -> bool {
    matches!(
        source,
        MetricsSourceKind::MetricsServer
            | MetricsSourceKind::PrometheusProxy
            | MetricsSourceKind::PrometheusExternal
    )
}

/// Merges `incoming` [`MetricsSeries`] into `out`, replacing series with identical `id` while
/// preserving unrelated series (e.g. CPU/memory + GPU/OOM).
///
/// When `is_cluster_wide_poll` is `true` and `incoming` contains fresh authoritative `node:*`
/// and/or `pod:*` usage series (from Metrics Server or Prometheus), older-timestamp entries of
/// the same class absent from `incoming` are pruned so terminated pods/removed nodes do not
/// accumulate in cache.
///
/// When `out.len()` exceeds [`MAX_METRICS_SERIES_PER_CLUSTER`], eviction is tier-aware (auxiliary
/// first, `pod:*` second, `node:*` last), pair-atomic (`pod:<ns>/<name>:{cpu,memory}` and
/// `node:<name>:{cpu,memory}` move together), and deterministic (timestamp ties break by canonical
/// group ID, never insertion index).
/// Classifies an authoritative `node:*`/`pod:*` series into `(tier, is_memory)`.
fn metrics_freshness_class(id: &str) -> Option<(u8, bool)> {
    if let Some(rest) = id.strip_prefix("node:") {
        if rest.ends_with(":cpu") {
            Some((2, false))
        } else if rest.ends_with(":memory") {
            Some((2, true))
        } else {
            None
        }
    } else if let Some(rest) = id.strip_prefix("pod:") {
        if rest.ends_with(":cpu") {
            Some((1, false))
        } else if rest.ends_with(":memory") {
            Some((1, true))
        } else {
            None
        }
    } else {
        None
    }
}

pub(crate) fn merge_metrics_series_with_scope_in_place(
    out: &mut Vec<MetricsSeries>,
    incoming: Vec<MetricsSeries>,
    is_cluster_wide_poll: bool,
) {
    let mut fresh_ids: HashSet<String> = HashSet::new();

    let mut index: HashMap<String, usize> = out
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.clone(), i))
        .collect();
    for s in incoming {
        if is_cluster_wide_poll
            && is_authoritative_usage_source(s.source)
            && !s.points.is_empty()
            && metrics_freshness_class(&s.id).is_some()
        {
            fresh_ids.insert(s.id.clone());
        }
        if let Some(&pos) = index.get(&s.id) {
            out[pos] = s;
        } else {
            let pos = out.len();
            index.insert(s.id.clone(), pos);
            out.push(s);
        }
    }

    if is_cluster_wide_poll && !fresh_ids.is_empty() {
        let mut class_min_ts: HashMap<(u8, bool), i64> = HashMap::new();
        let mut class_source_min_ts: HashMap<(u8, bool, MetricsSourceKind), i64> = HashMap::new();
        for s in out.iter() {
            if !fresh_ids.contains(&s.id) {
                continue;
            }
            let Some(class) = metrics_freshness_class(&s.id) else {
                continue;
            };
            if !is_authoritative_usage_source(s.source) || s.points.is_empty() {
                continue;
            }
            let ts = latest_metric_ts(s);
            class_min_ts
                .entry(class)
                .and_modify(|prev| *prev = (*prev).min(ts))
                .or_insert(ts);
            class_source_min_ts
                .entry((class.0, class.1, s.source))
                .and_modify(|prev| *prev = (*prev).min(ts))
                .or_insert(ts);
        }

        if !class_min_ts.is_empty() {
            out.retain(|s| {
                let Some(class) = metrics_freshness_class(&s.id) else {
                    return true;
                };
                if !class_min_ts.contains_key(&class) || fresh_ids.contains(&s.id) {
                    return true;
                }
                // Compare against the matching source's cutoff first so `T_prom` vs `T_now` skew
                // cannot retain stale series from another source; fall back to the class cutoff
                // when the poll switched sources entirely.
                let cutoff = class_source_min_ts
                    .get(&(class.0, class.1, s.source))
                    .copied()
                    .or_else(|| class_min_ts.get(&class).copied());
                match cutoff {
                    Some(min_ts) => latest_metric_ts(s) >= min_ts,
                    None => true,
                }
            });
        }
    }

    if out.len() > MAX_METRICS_SERIES_PER_CLUSTER {
        let excess = out.len() - MAX_METRICS_SERIES_PER_CLUSTER;
        // Group by `(tier, canonical_group_id)` so CPU/memory pairs move atomically and ties never
        // depend on insertion order.
        let mut groups: HashMap<(u8, &str), (i64, Vec<usize>)> = HashMap::new();
        for (idx, s) in out.iter().enumerate() {
            let key = metrics_eviction_group_key(&s.id);
            let ts = latest_metric_ts(s);
            let entry = groups.entry(key).or_insert((i64::MIN, Vec::new()));
            if ts > entry.0 {
                entry.0 = ts;
            }
            entry.1.push(idx);
        }
        let mut ranked: Vec<(u8, i64, &str, Vec<usize>)> = groups
            .into_iter()
            .map(|((tier, group_id), (ts, indices))| (tier, ts, group_id, indices))
            .collect();
        ranked.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(b.2))
        });

        let mut drop_mask = vec![false; out.len()];
        let mut dropped = 0usize;
        for (_, _, _, indices) in ranked {
            if dropped >= excess {
                break;
            }
            for idx in indices {
                drop_mask[idx] = true;
                dropped += 1;
            }
        }

        let mut idx = 0usize;
        out.retain(|_| {
            let keep = !drop_mask[idx];
            idx += 1;
            keep
        });
    }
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
        let mut matched: Vec<String> = self
            .logs
            .recent_lines(&sid, MAX_MCP_RECENT_LOG_LINES * 4)
            .into_iter()
            .filter(|l| l.pod_name.as_ref() == pod)
            .map(|l| l.plain_text)
            .collect();
        if matched.len() > MAX_MCP_RECENT_LOG_LINES {
            let excess = matched.len() - MAX_MCP_RECENT_LOG_LINES;
            matched.drain(..excess);
        }
        matched
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod helper_fix_tests {
    use super::*;
    use clustivo_types::{MetricPoint, MetricUnit};

    #[test]
    fn percent_encode_userinfo_escapes_special_proxy_creds() {
        assert_eq!(percent_encode_userinfo("alice"), "alice");
        assert_eq!(
            percent_encode_userinfo("p@ss:w/rd?a#b%20!"),
            "p%40ss%3Aw%2Frd%3Fa%23b%2520%21"
        );
    }

    #[test]
    fn merged_kubeconfig_resolves_relative_paths_and_auth_extensions() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("a");
        let dir_b = tmp.path().join("b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let kc1 = dir_a.join("kube1.yaml");
        let kc2 = dir_b.join("kube2.yaml");
        std::fs::write(
            &kc1,
            r#"
apiVersion: v1
kind: Config
clusters:
  - name: corp-cluster
    cluster:
      server: https://corp.example.com:6443
      certificate-authority: ca.pem
      tls-server-name: api.corp.internal
      proxy-url: http://proxy.internal:8080
contexts:
  - name: corp
    context:
      cluster: corp-cluster
      user: corp-user
"#,
        )
        .unwrap();
        std::fs::write(
            &kc2,
            r#"
apiVersion: v1
kind: Config
users:
  - name: corp-user
    user:
      client-certificate: cert.pem
      client-key: key.pem
      as: admin-sa
      as-uid: "1234"
      as-groups: ["system:masters"]
      as-user-extra:
        team: ["platform"]
      auth-provider:
        name: oidc
        config:
          id-token: tok-123
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: aws
        args: ["eks", "get-token"]
        dropEnv: ["AWS_PROFILE"]
        installHint: "brew install awscli"
"#,
        )
        .unwrap();

        let extracted = extract_ephemeral_kubeconfig_details_from_paths(&[kc1, kc2], "corp");
        assert_eq!(
            extracted.tls_server_name.as_deref(),
            Some("api.corp.internal")
        );
        assert_eq!(
            extracted.proxy_url.as_deref(),
            Some("http://proxy.internal:8080")
        );
        assert_eq!(
            extracted.auth.certificate_authority,
            Some(dir_a.join("ca.pem").to_string_lossy().into_owned())
        );
        assert_eq!(
            extracted.auth.client_certificate,
            Some(dir_b.join("cert.pem").to_string_lossy().into_owned())
        );
        assert_eq!(
            extracted.auth.client_key,
            Some(dir_b.join("key.pem").to_string_lossy().into_owned())
        );
        assert_eq!(extracted.auth.impersonate.as_deref(), Some("admin-sa"));
        assert_eq!(extracted.auth.impersonate_uid.as_deref(), Some("1234"));
        assert_eq!(extracted.auth.impersonate_groups, vec!["system:masters"]);
        assert_eq!(
            extracted.auth.impersonate_user_extra.get("team"),
            Some(&vec!["platform".to_owned()])
        );
        assert_eq!(extracted.auth.auth_provider_name.as_deref(), Some("oidc"));
        assert_eq!(
            extracted.auth.auth_provider_config.get("id-token"),
            Some(&"tok-123".to_owned())
        );
        let exec = extracted.auth.exec.expect("exec block parsed");
        assert_eq!(exec.drop_env, vec!["AWS_PROFILE"]);
        assert_eq!(exec.install_hint.as_deref(), Some("brew install awscli"));
    }

    #[test]
    fn merge_metrics_series_evicts_stalest_not_freshly_updated_core_series() {
        let mk = |id: &str, ts: i64| MetricsSeries {
            id: id.to_owned(),
            label: id.to_owned(),
            unit: MetricUnit::Millicores,
            source: clustivo_types::MetricsSourceKind::MetricsServer,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: 1.0,
            }],
        };

        let mut out: Vec<MetricsSeries> = (0..MAX_METRICS_SERIES_PER_CLUSTER)
            .map(|i| mk(&format!("s-{i}"), i as i64))
            .collect();
        // Refresh index 0 (`s-0`) to the newest timestamp while adding a new series `s-new`.
        merge_metrics_series_with_scope_in_place(
            &mut out,
            vec![mk("s-0", 999_999), mk("s-new", 999_998)],
            false,
        );
        assert_eq!(out.len(), MAX_METRICS_SERIES_PER_CLUSTER);
        assert!(
            out.iter().any(|s| s.id == "s-0"),
            "freshly refreshed earliest series must NOT be evicted"
        );
        assert!(
            !out.iter().any(|s| s.id == "s-1"),
            "stalest series `s-1` must be evicted first"
        );
        assert!(out.iter().any(|s| s.id == "s-new"));
    }

    #[test]
    fn merge_metrics_series_retains_over_512_nodes_and_pods_without_flip_flop() {
        let mk = |id: &str, unit: MetricUnit, ts: i64, val: f64| MetricsSeries {
            id: id.to_owned(),
            label: id.to_owned(),
            unit,
            source: MetricsSourceKind::MetricsServer,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: val,
            }],
        };
        let build_poll = |ts: i64| -> Vec<MetricsSeries> {
            let mut batch = Vec::with_capacity(5 * 2 + 600 * 2);
            for n in 0..5 {
                batch.push(mk(
                    &format!("node:n-{n}:cpu"),
                    MetricUnit::Millicores,
                    ts,
                    100.0,
                ));
                batch.push(mk(
                    &format!("node:n-{n}:memory"),
                    MetricUnit::Bytes,
                    ts,
                    1024.0,
                ));
            }
            for p in 0..600 {
                let ns = format!("ns-{:02}", p % 30);
                batch.push(mk(
                    &format!("pod:{ns}/p-{p:04}:cpu"),
                    MetricUnit::Millicores,
                    ts,
                    10.0,
                ));
                batch.push(mk(
                    &format!("pod:{ns}/p-{p:04}:memory"),
                    MetricUnit::Bytes,
                    ts,
                    2048.0,
                ));
            }
            batch
        };

        let mut cache = Vec::new();
        for poll_idx in 1..=3 {
            let ts = poll_idx * 20_000;
            merge_metrics_series_with_scope_in_place(&mut cache, build_poll(ts), true);
            assert_eq!(
                cache.len(),
                1_210,
                "poll {poll_idx} must retain all 5 nodes + 600 pods (1,210 series)"
            );
            for n in 0..5 {
                assert!(cache.iter().any(|s| s.id == format!("node:n-{n}:cpu")));
                assert!(cache.iter().any(|s| s.id == format!("node:n-{n}:memory")));
            }
            for p in 0..600 {
                let ns = format!("ns-{:02}", p % 30);
                assert!(
                    cache
                        .iter()
                        .any(|s| s.id == format!("pod:{ns}/p-{p:04}:cpu"))
                );
                assert!(
                    cache
                        .iter()
                        .any(|s| s.id == format!("pod:{ns}/p-{p:04}:memory"))
                );
            }
        }
    }

    #[test]
    fn merge_metrics_series_cap_overflow_protects_nodes_breaks_ties_deterministically_and_keeps_pairs()
     {
        let mk = |id: &str, unit: MetricUnit, source: MetricsSourceKind, ts: i64| MetricsSeries {
            id: id.to_owned(),
            label: id.to_owned(),
            unit,
            source,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: 1.0,
            }],
        };

        let node_pairs = 5usize;
        let pod_pairs = MAX_METRICS_SERIES_PER_CLUSTER / 2; // Exceeds cap by node_pairs * 2 + aux.
        let build_poll = |ts: i64| -> Vec<MetricsSeries> {
            let mut batch = Vec::with_capacity(node_pairs * 2 + pod_pairs * 2 + 1);
            for n in 0..node_pairs {
                batch.push(mk(
                    &format!("node:node-{n}:cpu"),
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    ts,
                ));
                batch.push(mk(
                    &format!("node:node-{n}:memory"),
                    MetricUnit::Bytes,
                    MetricsSourceKind::MetricsServer,
                    ts,
                ));
            }
            for p in 0..pod_pairs {
                batch.push(mk(
                    &format!("pod:default/p-{p:05}:cpu"),
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    ts,
                ));
                batch.push(mk(
                    &format!("pod:default/p-{p:05}:memory"),
                    MetricUnit::Bytes,
                    MetricsSourceKind::MetricsServer,
                    ts,
                ));
            }
            // Newer auxiliary series (odd count) must NEVER evict nodes or split a pod pair.
            batch.push(mk(
                "pvc:default/data:used_bytes",
                MetricUnit::Bytes,
                MetricsSourceKind::KubeletStats,
                ts + 5_000,
            ));
            batch
        };

        let mut cache = Vec::new();
        merge_metrics_series_with_scope_in_place(&mut cache, build_poll(10_000), true);
        let ids_poll_1: HashSet<String> = cache.iter().map(|s| s.id.clone()).collect();

        // Cap respected.
        assert!(cache.len() <= MAX_METRICS_SERIES_PER_CLUSTER);
        // All nodes retained even though auxiliary series had a newer timestamp.
        for n in 0..node_pairs {
            assert!(ids_poll_1.contains(&format!("node:node-{n}:cpu")));
            assert!(ids_poll_1.contains(&format!("node:node-{n}:memory")));
        }
        // Auxiliary series evicted before pods/nodes.
        assert!(!ids_poll_1.contains("pvc:default/data:used_bytes"));
        // No pod loses only one of :cpu or :memory.
        for p in 0..pod_pairs {
            let has_cpu = ids_poll_1.contains(&format!("pod:default/p-{p:05}:cpu"));
            let has_mem = ids_poll_1.contains(&format!("pod:default/p-{p:05}:memory"));
            assert_eq!(has_cpu, has_mem, "pod p-{p:05} pair must not be split");
        }
        // Deterministic canonical tie-breaking: first `node_pairs` pods dropped, rest kept.
        for p in 0..node_pairs {
            assert!(!ids_poll_1.contains(&format!("pod:default/p-{p:05}:cpu")));
        }
        for p in node_pairs..pod_pairs {
            assert!(ids_poll_1.contains(&format!("pod:default/p-{p:05}:cpu")));
        }

        // Subsequent polls with identical per-poll timestamps must produce the exact same ID set
        // (zero ping-pong flip-flop).
        merge_metrics_series_with_scope_in_place(&mut cache, build_poll(30_000), true);
        let ids_poll_2: HashSet<String> = cache.iter().map(|s| s.id.clone()).collect();
        assert_eq!(
            ids_poll_1, ids_poll_2,
            "poll 2 must not flip-flop evicted pods"
        );
    }

    #[test]
    fn merge_metrics_series_cluster_wide_poll_prunes_terminated_pods_and_nodes() {
        let mk = |id: &str, unit: MetricUnit, source: MetricsSourceKind, ts: i64| MetricsSeries {
            id: id.to_owned(),
            label: id.to_owned(),
            unit,
            source,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: 1.0,
            }],
        };

        let mut cache = vec![
            mk(
                "node:alive:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "node:alive:memory",
                MetricUnit::Bytes,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "node:gone:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "node:gone:memory",
                MetricUnit::Bytes,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "pod:app/alive:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "pod:app/alive:memory",
                MetricUnit::Bytes,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "pod:app/term:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "pod:app/term:memory",
                MetricUnit::Bytes,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "pvc:app/vol:used_bytes",
                MetricUnit::Bytes,
                MetricsSourceKind::KubeletStats,
                1_000,
            ),
        ];

        // Namespaced poll must NOT prune pods/nodes from other namespaces.
        merge_metrics_series_with_scope_in_place(
            &mut cache,
            vec![
                mk(
                    "pod:other/new:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    1_500,
                ),
                mk(
                    "pod:other/new:memory",
                    MetricUnit::Bytes,
                    MetricsSourceKind::MetricsServer,
                    1_500,
                ),
            ],
            false,
        );
        assert!(cache.iter().any(|s| s.id == "pod:app/term:cpu"));
        assert!(cache.iter().any(|s| s.id == "node:gone:cpu"));

        // Cluster-wide poll with fresh node + pod series prunes older absent nodes/pods,
        // while keeping auxiliary PVC stats intact.
        merge_metrics_series_with_scope_in_place(
            &mut cache,
            vec![
                mk(
                    "node:alive:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    2_000,
                ),
                mk(
                    "node:alive:memory",
                    MetricUnit::Bytes,
                    MetricsSourceKind::MetricsServer,
                    2_000,
                ),
                mk(
                    "pod:app/alive:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    2_000,
                ),
                mk(
                    "pod:app/alive:memory",
                    MetricUnit::Bytes,
                    MetricsSourceKind::MetricsServer,
                    2_000,
                ),
            ],
            true,
        );
        let ids: HashSet<&str> = cache.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains("node:alive:cpu"));
        assert!(ids.contains("node:alive:memory"));
        assert!(ids.contains("pod:app/alive:cpu"));
        assert!(ids.contains("pod:app/alive:memory"));
        assert!(ids.contains("pvc:app/vol:used_bytes"));
        assert!(!ids.contains("node:gone:cpu"));
        assert!(!ids.contains("node:gone:memory"));
        assert!(!ids.contains("pod:app/term:cpu"));
        assert!(!ids.contains("pod:app/term:memory"));
        assert!(!ids.contains("pod:other/new:cpu"));
        assert!(!ids.contains("pod:other/new:memory"));
    }

    #[test]
    fn ensure_record_json_injects_metadata_labels_without_clobbering_existing() {
        let mut labels = BTreeMap::new();
        labels.insert(
            "kubernetes.io/service-name".to_owned(),
            "cnpg-webhook-service".to_owned(),
        );
        labels.insert("app".to_owned(), "from-record".to_owned());
        let rec = ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: "discovery.k8s.io".to_owned(),
                    version: "v1".to_owned(),
                    kind: "EndpointSlice".to_owned(),
                    plural: "endpointslices".to_owned(),
                    namespaced: true,
                    ..ResourceKindRef::default()
                },
                namespace: Some("cnpg-system".to_owned()),
                name: "cnpg-webhook-service-xyz".to_owned(),
                uid: ResourceUid::new("es-1"),
            },
            labels,
            summary_json: Some(Arc::new(serde_json::json!({
                "metadata": { "labels": { "app": "existing" } },
                "endpoints": [{ "addresses": ["10.0.0.5"], "conditions": { "ready": true } }]
            }))),
            ..ResourceRecord::default()
        };

        let val = ensure_record_json(&rec).expect("json");
        assert_eq!(
            val.pointer("/metadata/namespace").and_then(Value::as_str),
            Some("cnpg-system")
        );
        assert_eq!(
            val.pointer("/metadata/labels/kubernetes.io~1service-name")
                .and_then(Value::as_str),
            Some("cnpg-webhook-service")
        );
        assert_eq!(
            val.pointer("/metadata/labels/app").and_then(Value::as_str),
            Some("existing")
        );
    }

    #[test]
    fn hydrate_metrics_clears_absent_entries_only_for_authoritative_classes() {
        let mk_node = |name: &str, cpu: Option<u64>, mem: Option<u64>| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Node".to_owned(),
                    plural: "nodes".to_owned(),
                    namespaced: false,
                    ..ResourceKindRef::default()
                },
                namespace: None,
                name: name.to_owned(),
                uid: ResourceUid::new(format!("node-{name}")),
            },
            cpu_usage_m: cpu,
            mem_usage_bytes: mem,
            ..ResourceRecord::default()
        };
        let mk_pod = |ns: &str, name: &str, cpu: Option<u64>, mem: Option<u64>| ResourceRecord {
            key: ObjectKey {
                cluster_id: ClusterId::new("c1"),
                kind: ResourceKindRef {
                    group: String::new(),
                    version: "v1".to_owned(),
                    kind: "Pod".to_owned(),
                    plural: "pods".to_owned(),
                    namespaced: true,
                    ..ResourceKindRef::default()
                },
                namespace: Some(ns.to_owned()),
                name: name.to_owned(),
                uid: ResourceUid::new(format!("pod-{ns}-{name}")),
            },
            cpu_usage_m: cpu,
            mem_usage_bytes: mem,
            ..ResourceRecord::default()
        };
        let mk_series =
            |id: &str, unit: MetricUnit, source: MetricsSourceKind, val: f64| MetricsSeries {
                id: id.to_owned(),
                label: id.to_owned(),
                unit,
                source,
                points: vec![MetricPoint {
                    timestamp_epoch_ms: 1_000,
                    value: val,
                }],
            };

        let mut snapshot = ClusterSnapshot::default();
        snapshot.resources_by_kind.insert(
            "/v1/Node".to_owned(),
            Arc::new(vec![
                mk_node("n1", Some(100), Some(1024)),
                mk_node("n2", Some(200), Some(2048)),
            ]),
        );
        snapshot.resources_by_kind.insert(
            "/v1/Pod".to_owned(),
            Arc::new(vec![
                mk_pod("app", "alive", Some(50), Some(512)),
                mk_pod("app", "gone", Some(75), Some(768)),
            ]),
        );

        // Non-authoritative series updates present entries without clearing absent ones.
        hydrate_metrics_onto_snapshot(
            &mut snapshot,
            &[mk_series(
                "node:n1:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::KubeletStats,
                150.0,
            )],
            None,
        );
        let nodes = &snapshot.resources_by_kind["/v1/Node"];
        assert_eq!(nodes[0].cpu_usage_m, Some(150));
        assert_eq!(nodes[1].cpu_usage_m, Some(200));
        assert_eq!(nodes[1].mem_usage_bytes, Some(2048));

        // Authoritative pod CPU series clears absent pod CPU while preserving pod memory
        // and all node metrics (no authoritative series for those classes).
        hydrate_metrics_onto_snapshot(
            &mut snapshot,
            &[mk_series(
                "pod:app/alive:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::MetricsServer,
                90.0,
            )],
            None,
        );
        let pods = &snapshot.resources_by_kind["/v1/Pod"];
        assert_eq!(pods[0].cpu_usage_m, Some(90));
        assert_eq!(pods[0].mem_usage_bytes, Some(512));
        assert_eq!(pods[1].cpu_usage_m, None);
        assert_eq!(pods[1].mem_usage_bytes, Some(768));
        let nodes = &snapshot.resources_by_kind["/v1/Node"];
        assert_eq!(nodes[0].cpu_usage_m, Some(150));
        assert_eq!(nodes[1].cpu_usage_m, Some(200));

        // Authoritative node CPU + memory series clears absent node entries.
        hydrate_metrics_onto_snapshot(
            &mut snapshot,
            &[
                mk_series(
                    "node:n1:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::PrometheusProxy,
                    250.0,
                ),
                mk_series(
                    "node:n1:memory",
                    MetricUnit::Bytes,
                    MetricsSourceKind::PrometheusExternal,
                    4096.0,
                ),
            ],
            None,
        );
        let nodes = &snapshot.resources_by_kind["/v1/Node"];
        assert_eq!(nodes[0].cpu_usage_m, Some(250));
        assert_eq!(nodes[0].mem_usage_bytes, Some(4096));
        assert_eq!(nodes[1].cpu_usage_m, None);
        assert_eq!(nodes[1].mem_usage_bytes, None);

        // Namespace-scoped poll clears only absent pods in that namespace and leaves nodes and
        // other namespaces untouched.
        snapshot.resources_by_kind.insert(
            "/v1/Node".to_owned(),
            Arc::new(vec![mk_node("n1", Some(111), Some(2222))]),
        );
        snapshot.resources_by_kind.insert(
            "/v1/Pod".to_owned(),
            Arc::new(vec![
                mk_pod("app", "gone", Some(40), Some(400)),
                mk_pod("other", "keep", Some(80), Some(800)),
            ]),
        );
        hydrate_metrics_onto_snapshot(
            &mut snapshot,
            &[
                mk_series(
                    "pod:app/present:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    12.0,
                ),
                mk_series(
                    "node:other:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    999.0,
                ),
            ],
            Some("app"),
        );
        let pods = &snapshot.resources_by_kind["/v1/Pod"];
        assert_eq!(pods[0].cpu_usage_m, None);
        assert_eq!(pods[1].cpu_usage_m, Some(80));
        assert_eq!(
            snapshot.resources_by_kind["/v1/Node"][0].cpu_usage_m,
            Some(111)
        );
    }

    #[test]
    fn merge_metrics_series_tracks_cutoffs_per_suffix_and_source() {
        let mk = |id: &str, unit: MetricUnit, source: MetricsSourceKind, ts: i64| MetricsSeries {
            id: id.to_owned(),
            label: id.to_owned(),
            unit,
            source,
            points: vec![MetricPoint {
                timestamp_epoch_ms: ts,
                value: 1.0,
            }],
        };

        let mut cache = vec![
            mk(
                "pod:app/alive:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "pod:app/alive:memory",
                MetricUnit::Bytes,
                MetricsSourceKind::MetricsServer,
                1_000,
            ),
            mk(
                "pod:app/gone:cpu",
                MetricUnit::Millicores,
                MetricsSourceKind::MetricsServer,
                1_005,
            ),
        ];

        // Partial :cpu poll with mixed PrometheusExternal (older ts) and MetricsServer (newer ts)
        // must prune stale MetricsServer `gone:cpu` while preserving `:memory` series.
        merge_metrics_series_with_scope_in_place(
            &mut cache,
            vec![
                mk(
                    "pod:app/prom-only:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::PrometheusExternal,
                    990,
                ),
                mk(
                    "pod:app/alive:cpu",
                    MetricUnit::Millicores,
                    MetricsSourceKind::MetricsServer,
                    1_010,
                ),
            ],
            true,
        );
        let ids: HashSet<&str> = cache.iter().map(|s| s.id.as_str()).collect();
        assert!(ids.contains("pod:app/alive:cpu"));
        assert!(ids.contains("pod:app/prom-only:cpu"));
        assert!(ids.contains("pod:app/alive:memory"));
        assert!(!ids.contains("pod:app/gone:cpu"));
    }

    #[test]
    fn prune_helm_cache_entries_caps_revisions_per_release_and_retains_core_kinds() {
        let mut entries = BTreeMap::new();
        for rev in 1..=(MAX_HELM_REVISIONS_PER_RELEASE as u32 + 5) {
            let detail = HelmReleaseDetail {
                summary: clustivo_types::HelmReleaseSummary {
                    cluster_id: ClusterId::from("dev"),
                    namespace: "default".to_owned(),
                    name: "api".to_owned(),
                    revision: rev,
                    status: "deployed".to_owned(),
                    chart_name: "api".to_owned(),
                    chart_version: "1.0.0".to_owned(),
                    app_version: "1.0.0".to_owned(),
                    updated_epoch_ms: i64::from(rev) * 1000,
                    storage_driver: clustivo_types::HelmStorageDriver::Secret,
                },
                description: String::new(),
                notes: String::new(),
                first_deployed: String::new(),
                last_deployed: String::new(),
                user_values_yaml: String::new(),
                default_values_yaml: String::new(),
                computed_values_yaml: String::new(),
                manifest_yaml: String::new(),
                hooks: Vec::new(),
                available_revisions: Vec::new(),
            };
            entries.insert(("default".to_owned(), "api".to_owned(), rev), detail);
        }
        prune_helm_cache_entries(&mut entries);
        assert_eq!(entries.len(), MAX_HELM_REVISIONS_PER_RELEASE);
        assert!(!entries.contains_key(&("default".to_owned(), "api".to_owned(), 1)));
        assert!(entries.contains_key(&(
            "default".to_owned(),
            "api".to_owned(),
            MAX_HELM_REVISIONS_PER_RELEASE as u32 + 5,
        )));

        assert!(is_core_retained_kind(&ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            plural: "pods".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Workloads,
        }));
        assert!(!is_core_retained_kind(&ResourceKindRef {
            group: "example.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Widget".to_owned(),
            plural: "widgets".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        }));
        assert!(!is_core_retained_kind(&ResourceKindRef {
            group: "example.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Secret".to_owned(),
            plural: "secrets".to_owned(),
            namespaced: true,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        }));
    }
}

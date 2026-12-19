//! Internal snapshot, Helm storage discovery, YAML sanitization, and reference helpers
//! supporting [`crate::real::RealCoreBackend`].

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clustivo_helm::{decode_helm_storage_object, parse_helm_storage_name};
use clustivo_k8s::{ClusterPool, KubeconfigCatalog, WatchBatch};
use clustivo_platform::LocalStore;
use clustivo_types::{
    AppConfig, AppError, ClusterId, ClusterSnapshot, HelmReleaseDetail, ObjectKey,
    ResourceCategory, ResourceKindRef, ResourceRecord,
};
use serde_json::Value;

/// Returns current Unix epoch time in milliseconds.
#[must_use]
pub fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Builds a [`KubeconfigCatalog`] honoring `config.kubeconfig_paths` when non-empty.
#[must_use]
pub fn catalog_for_config(config: &AppConfig) -> KubeconfigCatalog {
    if config.kubeconfig_paths.is_empty() {
        KubeconfigCatalog::new()
    } else {
        let paths: Vec<PathBuf> = config.kubeconfig_paths.iter().map(PathBuf::from).collect();
        KubeconfigCatalog::from_paths(paths)
    }
}

/// Applies a [`WatchBatch`] delta or reset onto an in-memory [`ClusterSnapshot`].
pub fn apply_watch_batch_to_snapshot(snapshot: &mut ClusterSnapshot, batch: &WatchBatch) {
    let key = batch.kind.canonical_key();
    let list = snapshot.resources_by_kind.entry(key).or_default();
    if batch.is_reset {
        list.clear();
        list.extend(batch.upserts.iter().cloned());
    } else {
        if !batch.deletes.is_empty() {
            let deleted: HashSet<&str> = batch.deletes.iter().map(|u| u.as_str()).collect();
            list.retain(|rec| !deleted.contains(rec.key.uid.as_str()));
        }
        for rec in &batch.upserts {
            if let Some(pos) = list.iter().position(|r| r.key.uid == rec.key.uid) {
                list[pos] = rec.clone();
            } else {
                list.push(rec.clone());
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
            _ => vec!["default".to_owned()],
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

/// Computes reverse `"used by"` references (Pods mounting a ConfigMap, Secret, or PVC)
/// from the cached [`ClusterSnapshot`].
#[must_use]
pub fn compute_used_by_refs(snapshot: &ClusterSnapshot, key: &ObjectKey) -> Vec<ObjectKey> {
    if !matches!(
        key.kind.kind.as_str(),
        "ConfigMap" | "Secret" | "PersistentVolumeClaim"
    ) {
        return Vec::new();
    }
    let Some(pods) = snapshot
        .resources_by_kind
        .get(&ResourceKindRef::pod().canonical_key())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pod in pods {
        if pod.key.namespace != key.namespace {
            continue;
        }
        let Some(volumes) = pod
            .summary_json
            .as_ref()
            .and_then(|j| j.pointer("/spec/volumes"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let referenced = volumes.iter().any(|vol| match key.kind.kind.as_str() {
            "ConfigMap" => {
                vol.pointer("/configMap/name").and_then(Value::as_str) == Some(key.name.as_str())
            }
            "Secret" => {
                vol.pointer("/secret/secretName").and_then(Value::as_str) == Some(key.name.as_str())
            }
            "PersistentVolumeClaim" => {
                vol.pointer("/persistentVolumeClaim/claimName")
                    .and_then(Value::as_str)
                    == Some(key.name.as_str())
            }
            _ => false,
        });
        if referenced {
            out.push(pod.key.clone());
        }
    }
    out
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

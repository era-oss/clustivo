//! Aggregated Kubernetes API discovery cache (with legacy fallback) and CRD
//! `additionalPrinterColumns` metadata extraction.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};

use clustivo_types::{
    AppError, ClusterId, ResourceCategory, ResourceKindRef, SweepAllFilter, SweepAllResult,
};
use kube::Client;
use kube::api::{Api, DynamicObject, GroupVersionKind, ListParams};
use kube::discovery::{ApiCapabilities, ApiResource, Discovery, Scope, verbs};
use tokio::sync::Semaphore;

use crate::codec::now_epoch_ms;
use crate::error::map_kube_error;
use crate::projection::project_dynamic_object;

/// Default hard cap on total records returned by an exhaustive `:all` (`ketall`) sweep.
pub const DEFAULT_SWEEP_ALL_MAX_RECORDS: usize = 10_000;
const MAX_SWEEP_CONCURRENCY: usize = 8;

/// Descriptor for a CRD `additionalPrinterColumns` entry used when projecting `DynamicObject`s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrinterColumnSpec {
    pub name: String,
    pub column_type: String,
    pub json_path: String,
    pub priority: i32,
}

/// Cached entry for a discovered Kubernetes API resource.
#[derive(Clone, Debug)]
pub struct DiscoveredResource {
    pub kind_ref: ResourceKindRef,
    pub api_resource: ApiResource,
    pub capabilities: ApiCapabilities,
    pub printer_columns: Vec<PrinterColumnSpec>,
}

/// Per-cluster API discovery cache holding built-in resources and CRDs + printer columns.
#[derive(Default)]
pub struct DiscoveryCache {
    resources: RwLock<BTreeMap<String, DiscoveredResource>>,
    used_aggregated: RwLock<bool>,
}

impl std::fmt::Debug for DiscoveryCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.resources.read().map(|g| g.len()).unwrap_or(0);
        let agg = self.used_aggregated.read().map(|g| *g).unwrap_or(false);
        f.debug_struct("DiscoveryCache")
            .field("resource_count", &count)
            .field("used_aggregated", &agg)
            .finish()
    }
}

impl DiscoveryCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `Discovery::run_aggregated()` first (2 HTTP requests on K8s >=1.26) and automatically
    /// falls back to legacy `Discovery::run()` when aggregated discovery is unsupported.
    /// Also best-effort fetches CRD `additionalPrinterColumns` from `apiextensions.k8s.io/v1`.
    pub async fn refresh(&self, client: &Client) -> Result<Vec<ResourceKindRef>, AppError> {
        let (discovery, used_agg) = match Discovery::new(client.clone()).run_aggregated().await {
            Ok(d) => (d, true),
            Err(agg_err) => {
                tracing::debug!(
                    error = %agg_err,
                    "aggregated discovery unavailable, falling back to legacy group discovery"
                );
                let d = Discovery::new(client.clone())
                    .run()
                    .await
                    .map_err(|err| map_kube_error("API discovery", &err))?;
                (d, false)
            }
        };

        let printer_columns_by_gvk = fetch_crd_printer_columns(client, &discovery).await;
        let mut map = BTreeMap::new();

        for group in discovery.groups() {
            for (ar, caps) in group.recommended_resources() {
                if !caps.supports_operation(verbs::LIST) && !caps.supports_operation(verbs::GET) {
                    continue;
                }
                let kind_ref = api_resource_to_kind_ref(&ar, &caps);
                let key = kind_ref.canonical_key();
                let printer_columns = printer_columns_by_gvk
                    .get(&key)
                    .cloned()
                    .unwrap_or_default();
                map.insert(
                    key,
                    DiscoveredResource {
                        kind_ref,
                        api_resource: ar,
                        capabilities: caps,
                        printer_columns,
                    },
                );
            }
        }

        let kinds: Vec<ResourceKindRef> = map.values().map(|r| r.kind_ref.clone()).collect();
        if let Ok(mut guard) = self.resources.write() {
            *guard = map;
        }
        if let Ok(mut guard) = self.used_aggregated.write() {
            *guard = used_agg;
        }
        Ok(kinds)
    }

    /// Returns `true` if the most recent refresh succeeded via Aggregated Discovery v2.
    #[must_use]
    pub fn used_aggregated(&self) -> bool {
        self.used_aggregated.read().map(|g| *g).unwrap_or(false)
    }

    /// Returns all discovered resource kinds in deterministic canonical order.
    #[must_use]
    pub fn list_kinds(&self) -> Vec<ResourceKindRef> {
        self.resources
            .read()
            .map(|guard| guard.values().map(|r| r.kind_ref.clone()).collect())
            .unwrap_or_default()
    }

    /// Returns all discovered resources (including [`ApiResource`], [`ApiCapabilities`], and
    /// CRD printer columns) in deterministic canonical order.
    #[must_use]
    pub fn list_discovered_resources(&self) -> Vec<DiscoveredResource> {
        self.resources
            .read()
            .map(|guard| guard.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Resolves a [`ResourceKindRef`] to its cached [`DiscoveredResource`].
    #[must_use]
    pub fn resolve_kind(&self, kind: &ResourceKindRef) -> Option<DiscoveredResource> {
        let key = kind.canonical_key();
        let guard = self.resources.read().ok()?;
        if let Some(found) = guard.get(&key) {
            return Some(found.clone());
        }
        // Fallback match by (group, kind) or plural/short name when version differs.
        guard
            .values()
            .find(|r| {
                (r.kind_ref.group == kind.group && r.kind_ref.kind == kind.kind)
                    || (!kind.plural.is_empty()
                        && r.kind_ref.group == kind.group
                        && r.kind_ref.plural == kind.plural)
            })
            .cloned()
    }

    /// Resolves by `(api_version, kind)` extracted from a YAML/JSON Kubernetes manifest.
    #[must_use]
    pub fn resolve_api_version_kind(
        &self,
        api_version: &str,
        kind: &str,
    ) -> Option<DiscoveredResource> {
        let (group, version) = split_api_version(api_version);
        let canonical = format!("{group}/{version}/{kind}");
        let guard = self.resources.read().ok()?;
        if let Some(found) = guard.get(&canonical) {
            return Some(found.clone());
        }
        guard
            .values()
            .find(|r| r.kind_ref.group == group && r.kind_ref.kind == kind)
            .cloned()
    }

    /// Resolves an [`ApiResource`] for `kind`, falling back to synthesizing one from `kind` when
    /// discovery has not yet been populated (e.g. direct unit calls).
    #[must_use]
    pub fn api_resource_for(
        &self,
        kind: &ResourceKindRef,
    ) -> (ApiResource, Vec<PrinterColumnSpec>) {
        if let Some(discovered) = self.resolve_kind(kind) {
            return (discovered.api_resource, discovered.printer_columns);
        }
        let gvk = GroupVersionKind::gvk(&kind.group, &kind.version, &kind.kind);
        let ar = if kind.plural.is_empty() {
            ApiResource::from_gvk(&gvk)
        } else {
            ApiResource::from_gvk_with_plural(&gvk, &kind.plural)
        };
        (ar, Vec::new())
    }

    /// Returns cached CRD `additionalPrinterColumns` for a canonical `"group/version/kind"` key.
    #[must_use]
    pub fn printer_columns(&self, kind: &ResourceKindRef) -> Vec<PrinterColumnSpec> {
        self.resolve_kind(kind)
            .map(|r| r.printer_columns)
            .unwrap_or_default()
    }
}

/// Converts a Kubernetes `(ApiResource, ApiCapabilities)` pair into a [`ResourceKindRef`].
#[must_use]
pub fn api_resource_to_kind_ref(ar: &ApiResource, caps: &ApiCapabilities) -> ResourceKindRef {
    let namespaced = caps.scope == Scope::Namespaced;
    let category = classify_resource_category(&ar.group, &ar.kind);
    let short_names = well_known_short_names(&ar.group, &ar.kind);
    ResourceKindRef {
        group: ar.group.clone(),
        version: ar.version.clone(),
        kind: ar.kind.clone(),
        plural: ar.plural.clone(),
        namespaced,
        short_names,
        category,
    }
}

/// Splits a Kubernetes `apiVersion` (`"v1"` or `"apps/v1"`) into `(group, version)`.
#[must_use]
pub fn split_api_version(api_version: &str) -> (&str, &str) {
    match api_version.split_once('/') {
        Some((group, version)) => (group, version),
        None => ("", api_version),
    }
}

/// Classifies a `(group, kind)` pair into a Clustivo sidebar [`ResourceCategory`].
#[must_use]
pub fn classify_resource_category(group: &str, kind: &str) -> ResourceCategory {
    match group {
        "" => match kind {
            "Pod" | "ReplicationController" => ResourceCategory::Workloads,
            "Service" | "Endpoints" => ResourceCategory::Networking,
            "PersistentVolume" | "PersistentVolumeClaim" => ResourceCategory::Storage,
            "ConfigMap" | "Secret" | "ResourceQuota" | "LimitRange" => ResourceCategory::Config,
            "ServiceAccount" => ResourceCategory::Rbac,
            "Node" | "Namespace" | "Event" => ResourceCategory::Cluster,
            _ => ResourceCategory::Cluster,
        },
        "apps" | "batch" | "autoscaling" | "policy" => ResourceCategory::Workloads,
        "networking.k8s.io" | "discovery.k8s.io" | "gateway.networking.k8s.io" => {
            ResourceCategory::Networking
        }
        "storage.k8s.io" | "snapshot.storage.k8s.io" => ResourceCategory::Storage,
        "rbac.authorization.k8s.io" | "certificates.k8s.io" => ResourceCategory::Rbac,
        "resource.k8s.io" => ResourceCategory::Dra,
        "scheduling.k8s.io"
        | "coordination.k8s.io"
        | "node.k8s.io"
        | "events.k8s.io"
        | "admissionregistration.k8s.io"
        | "apiextensions.k8s.io"
        | "apiregistration.k8s.io" => ResourceCategory::Cluster,
        _ => ResourceCategory::Custom,
    }
}

fn well_known_short_names(group: &str, kind: &str) -> Vec<String> {
    let names: &[&str] = match (group, kind) {
        ("", "Pod") => &["po"],
        ("", "Service") => &["svc"],
        ("", "Endpoints") => &["ep"],
        ("", "ConfigMap") => &["cm"],
        ("", "Secret") => &["sec"],
        ("", "Namespace") => &["ns"],
        ("", "Node") => &["no"],
        ("", "PersistentVolume") => &["pv"],
        ("", "PersistentVolumeClaim") => &["pvc"],
        ("", "ServiceAccount") => &["sa"],
        ("", "Event") | ("events.k8s.io", "Event") => &["ev"],
        ("apps", "Deployment") => &["deploy", "dp"],
        ("apps", "StatefulSet") => &["sts"],
        ("apps", "DaemonSet") => &["ds"],
        ("apps", "ReplicaSet") => &["rs"],
        ("batch", "CronJob") => &["cj"],
        ("autoscaling", "HorizontalPodAutoscaler") => &["hpa"],
        ("policy", "PodDisruptionBudget") => &["pdb"],
        ("networking.k8s.io", "Ingress") => &["ing"],
        ("networking.k8s.io", "NetworkPolicy") => &["netpol"],
        ("gateway.networking.k8s.io", "Gateway") => &["gtw", "gw"],
        ("storage.k8s.io", "StorageClass") => &["sc"],
        ("apiextensions.k8s.io", "CustomResourceDefinition") => &["crd", "crds"],
        _ => &[],
    };
    names.iter().map(|s| (*s).to_owned()).collect()
}

/// Best-effort fetches `CustomResourceDefinition` objects to extract `additionalPrinterColumns`.
/// Returns an empty map if CRDs are forbidden (`403`) or absent.
async fn fetch_crd_printer_columns(
    client: &Client,
    discovery: &Discovery,
) -> BTreeMap<String, Vec<PrinterColumnSpec>> {
    let crd_gvk = GroupVersionKind::gvk("apiextensions.k8s.io", "v1", "CustomResourceDefinition");
    let Some((crd_ar, caps)) = discovery.resolve_gvk(&crd_gvk) else {
        return BTreeMap::new();
    };
    if !caps.supports_operation(verbs::LIST) {
        return BTreeMap::new();
    }

    let api: Api<DynamicObject> = Api::all_with(client.clone(), &crd_ar);
    let Ok(list) = api.list(&ListParams::default()).await else {
        return BTreeMap::new();
    };

    let mut by_gvk = BTreeMap::new();
    for crd in list.items {
        extract_printer_columns_from_crd(&crd.data, &mut by_gvk);
    }
    by_gvk
}

/// Parses `spec.group`, `spec.names.kind`, and `spec.versions[*].additionalPrinterColumns` from a
/// CRD JSON document into `by_gvk` (keyed by `"group/version/kind"`).
pub fn extract_printer_columns_from_crd(
    crd_data: &serde_json::Value,
    by_gvk: &mut BTreeMap<String, Vec<PrinterColumnSpec>>,
) {
    let Some(spec) = crd_data.get("spec") else {
        return;
    };
    let Some(group) = spec.get("group").and_then(serde_json::Value::as_str) else {
        return;
    };
    let Some(kind) = spec
        .pointer("/names/kind")
        .and_then(serde_json::Value::as_str)
    else {
        return;
    };
    let Some(versions) = spec.get("versions").and_then(serde_json::Value::as_array) else {
        return;
    };

    for ver in versions {
        let Some(version_name) = ver.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(cols) = ver
            .get("additionalPrinterColumns")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };

        let mut specs = Vec::new();
        for col in cols {
            let Some(name) = col.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(json_path) = col.get("jsonPath").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let column_type = col
                .get("type")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("string")
                .to_owned();
            let priority = col
                .get("priority")
                .and_then(serde_json::Value::as_i64)
                .and_then(|p| i32::try_from(p).ok())
                .unwrap_or(0);
            specs.push(PrinterColumnSpec {
                name: name.to_owned(),
                column_type,
                json_path: json_path.to_owned(),
                priority,
            });
        }
        if !specs.is_empty() {
            by_gvk.insert(format!("{group}/{version_name}/{kind}"), specs);
        }
    }
}

/// Performs an exhaustive `:all` (`ketall`-style) sweep across all discoverable listable kinds
/// in a cluster, applying exclude filters, optional namespace/label selector, optional creation
/// recency window (`since_seconds`), partial-RBAC tolerance (`403`/`404`/`405` skipped), and
/// bounded concurrency (`F-03.6`).
pub async fn sweep_all_resources(
    client: &Client,
    cluster_id: &ClusterId,
    discovery: &DiscoveryCache,
    filter: &SweepAllFilter,
    max_records: usize,
) -> Result<SweepAllResult, AppError> {
    let mut discovered = discovery.list_discovered_resources();
    if discovered.is_empty() {
        let _ = discovery.refresh(client).await?;
        discovered = discovery.list_discovered_resources();
    }

    let exclude_lower: HashSet<String> = filter
        .exclude_kinds
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let ns_scope = filter
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let candidates: Vec<DiscoveredResource> = discovered
        .into_iter()
        .filter(|res| res.capabilities.supports_operation(verbs::LIST))
        .filter(|res| {
            // When scoped to a specific namespace, only list namespaced resources.
            ns_scope.is_none() || res.kind_ref.namespaced
        })
        .filter(|res| !is_kind_excluded(&res.kind_ref, &exclude_lower))
        .collect();

    let scanned_kinds = candidates.len();
    let cap = max_records.max(1);
    let cutoff_epoch_ms = filter
        .since_seconds
        .filter(|&s| s > 0)
        .map(|s| now_epoch_ms().saturating_sub(s.saturating_mul(1000)));

    let sem = Arc::new(Semaphore::new(MAX_SWEEP_CONCURRENCY));
    let mut join_set = tokio::task::JoinSet::new();

    for res in candidates {
        let permit_sem = Arc::clone(&sem);
        let client = client.clone();
        let cid = cluster_id.clone();
        let ns_owned = ns_scope.map(str::to_owned);
        let label_selector = filter.label_selector.clone();

        join_set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return Vec::new();
            };
            let api: Api<DynamicObject> = match (&ns_owned, res.kind_ref.namespaced) {
                (Some(ns), true) => Api::namespaced_with(client, ns, &res.api_resource),
                _ => Api::all_with(client, &res.api_resource),
            };
            let mut lp = ListParams::default();
            if let Some(ref sel) = label_selector
                && !sel.trim().is_empty()
            {
                lp = lp.labels(sel.trim());
            }
            match api.list(&lp).await {
                Ok(list) => list
                    .items
                    .into_iter()
                    .map(|obj| {
                        project_dynamic_object(&cid, &res.kind_ref, &obj, &res.printer_columns)
                    })
                    .filter(|rec| {
                        cutoff_epoch_ms.is_none_or(|cutoff| rec.created_at_epoch_ms >= cutoff)
                    })
                    .collect(),
                Err(kube::Error::Api(status)) if matches!(status.code, 403 | 404 | 405 | 422) => {
                    Vec::new()
                }
                Err(err) => {
                    tracing::debug!(
                        kind = %res.kind_ref.canonical_key(),
                        error = %err,
                        "skipping kind during :all sweep"
                    );
                    Vec::new()
                }
            }
        });
    }

    let mut records = Vec::new();
    let mut truncated = false;
    while let Some(res) = join_set.join_next().await {
        if let Ok(mut batch) = res {
            if records.len() >= cap {
                if !batch.is_empty() {
                    truncated = true;
                    break;
                }
                continue;
            }
            let remaining = cap - records.len();
            if batch.len() > remaining {
                batch.truncate(remaining);
                truncated = true;
            }
            records.extend(batch);
            if truncated && records.len() >= cap {
                break;
            }
        }
    }
    // Dropping `join_set` automatically aborts any remaining tasks if cap truncation occurred.
    drop(join_set);

    records.sort_by(|a, b| {
        a.key
            .kind
            .kind
            .cmp(&b.key.kind.kind)
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    Ok(SweepAllResult {
        records,
        scanned_kinds,
        truncated,
    })
}

fn is_kind_excluded(kind_ref: &ResourceKindRef, excluded: &HashSet<String>) -> bool {
    if excluded.is_empty() {
        return false;
    }
    let kind_l = kind_ref.kind.to_ascii_lowercase();
    let plural_l = kind_ref.plural.to_ascii_lowercase();
    let canonical_l = kind_ref.canonical_key().to_ascii_lowercase();
    excluded.contains(&kind_l)
        || excluded.contains(&plural_l)
        || excluded.contains(&canonical_l)
        || kind_ref
            .short_names
            .iter()
            .any(|s| excluded.contains(&s.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_core_gateway_dra_and_custom_categories() {
        assert_eq!(
            classify_resource_category("", "Pod"),
            ResourceCategory::Workloads
        );
        assert_eq!(
            classify_resource_category("apps", "Deployment"),
            ResourceCategory::Workloads
        );
        assert_eq!(
            classify_resource_category("gateway.networking.k8s.io", "HTTPRoute"),
            ResourceCategory::Networking
        );
        assert_eq!(
            classify_resource_category("storage.k8s.io", "StorageClass"),
            ResourceCategory::Storage
        );
        assert_eq!(
            classify_resource_category("rbac.authorization.k8s.io", "ClusterRole"),
            ResourceCategory::Rbac
        );
        assert_eq!(
            classify_resource_category("resource.k8s.io", "ResourceSlice"),
            ResourceCategory::Dra
        );
        assert_eq!(
            classify_resource_category("cert-manager.io", "Certificate"),
            ResourceCategory::Custom
        );
    }

    #[test]
    fn extracts_crd_additional_printer_columns() {
        let crd = serde_json::json!({
            "spec": {
                "group": "widgets.example.io",
                "names": { "kind": "Widget", "plural": "widgets" },
                "versions": [{
                    "name": "v1alpha1",
                    "served": true,
                    "storage": true,
                    "additionalPrinterColumns": [
                        { "name": "Phase", "type": "string", "jsonPath": ".status.phase" },
                        { "name": "Replicas", "type": "integer", "jsonPath": ".spec.replicas", "priority": 1 }
                    ]
                }]
            }
        });
        let mut map = BTreeMap::new();
        extract_printer_columns_from_crd(&crd, &mut map);
        let cols = map.get("widgets.example.io/v1alpha1/Widget").unwrap();
        assert_eq!(cols.len(), 2);
        assert_eq!(cols[0].name, "Phase");
        assert_eq!(cols[0].json_path, ".status.phase");
        assert_eq!(cols[1].priority, 1);
    }
}

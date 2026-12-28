//! Aggregated Kubernetes API discovery cache (with legacy fallback) and CRD
//! `additionalPrinterColumns` metadata extraction.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, RwLock};

use clustivo_types::{
    AppError, ClusterId, ErrorKind, ResourceCategory, ResourceKindRef, SweepAllFilter,
    SweepAllResult,
};
use k8s_openapi::api::core::v1::{ConfigMap, Pod, Secret};
use kube::Client;
use kube::api::{Api, DynamicObject, GroupVersionKind, ListParams};
use kube::discovery::{ApiCapabilities, ApiResource, Discovery, Scope, verbs};
use tokio::sync::Semaphore;

use crate::codec::now_epoch_ms;
use crate::error::{is_transient_transport_error, map_kube_error};
use crate::projection::{
    REDACTED_ANNOTATION_VALUE, is_sensitive_secret_annotation_key, project_dynamic_object,
    redact_eso_object_in_place,
};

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
    /// Preferred/recommended version per discovered resource (canonical `"group/version/kind"`).
    resources: RwLock<BTreeMap<String, DiscoveredResource>>,
    /// All served versions across all discovered groups/CRDs (canonical `"group/version/kind"`).
    all_versions: RwLock<BTreeMap<String, DiscoveredResource>>,
    /// CRD deprecation hints keyed by canonical `"group/version/kind"`.
    crd_deprecation_warnings: RwLock<BTreeMap<String, String>>,
    used_aggregated: RwLock<bool>,
    used_fallback: RwLock<bool>,
}

impl std::fmt::Debug for DiscoveryCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.resources.read().map(|g| g.len()).unwrap_or(0);
        let agg = self.used_aggregated.read().map(|g| *g).unwrap_or(false);
        let fb = self.used_fallback.read().map(|g| *g).unwrap_or(false);
        f.debug_struct("DiscoveryCache")
            .field("resource_count", &count)
            .field("used_aggregated", &agg)
            .field("used_fallback", &fb)
            .finish()
    }
}

/// Returns `true` only when an aggregated discovery error indicates an older API server
/// that lacks aggregated discovery support rather than a transport, auth, RBAC, or cancel failure.
fn should_fallback_to_legacy_discovery(err: &kube::Error, mapped: &AppError) -> bool {
    match mapped.kind {
        ErrorKind::Network
        | ErrorKind::SignInNeeded
        | ErrorKind::Auth
        | ErrorKind::Forbidden
        | ErrorKind::Cancelled => false,
        _ => !matches!(err, kube::Error::HyperError(_) | kube::Error::Service(_)),
    }
}

impl DiscoveryCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `Discovery::run_aggregated()` first (2 HTTP requests on K8s >=1.26) and automatically
    /// falls back to legacy `Discovery::run()` ONLY when aggregated discovery is unsupported or
    /// unparsable (never retrying transport/network/TLS/DNS/auth/403 failures).
    /// When discovery returns `403 Forbidden` (partial-RBAC cluster), seeds a standard built-in
    /// resource table with a non-fatal warning rather than failing connection.
    /// Indexes all served versions alongside preferred versions and fetches paginated CRD
    /// `additionalPrinterColumns` from `apiextensions.k8s.io/v1`.
    pub async fn refresh(&self, client: &Client) -> Result<Vec<ResourceKindRef>, AppError> {
        let mut agg_attempt = Discovery::new(client.clone()).run_aggregated().await;
        if let Err(ref first_err) = agg_attempt {
            let first_mapped = map_kube_error("API discovery", first_err);
            // Retry aggregated discovery once on a transient dropped-stream/reset error
            // (e.g. idle HTTP/2 `SendRequest`, `GOAWAY`, proxy EOF) without retrying
            // `ConnectionRefused`, DNS, TLS, auth, or `403`.
            if is_transient_transport_error(&first_mapped) {
                tracing::debug!(
                    error = %first_mapped,
                    "aggregated API discovery hit transient transport error; retrying once"
                );
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                agg_attempt = Discovery::new(client.clone()).run_aggregated().await;
            }
        }
        let (discovery, used_agg) = match agg_attempt {
            Ok(d) => (d, true),
            Err(agg_err) => {
                let agg_mapped = map_kube_error("API discovery", &agg_err);
                if agg_mapped.kind == ErrorKind::Forbidden {
                    let kinds = self.seed_builtin_fallback();
                    tracing::warn!(
                        error = %agg_mapped,
                        fallback_kinds = kinds.len(),
                        "API discovery returned 403 Forbidden; seeded built-in fallback resource table"
                    );
                    return Ok(kinds);
                }
                if !should_fallback_to_legacy_discovery(&agg_err, &agg_mapped) {
                    return Err(agg_mapped);
                }
                tracing::debug!(
                    error = %agg_mapped,
                    "aggregated discovery unavailable, falling back to legacy group discovery"
                );
                match Discovery::new(client.clone()).run().await {
                    Ok(d) => (d, false),
                    Err(err) => {
                        let mapped = map_kube_error("API discovery", &err);
                        if mapped.kind == ErrorKind::Forbidden {
                            let kinds = self.seed_builtin_fallback();
                            tracing::warn!(
                                error = %mapped,
                                fallback_kinds = kinds.len(),
                                "API discovery returned 403 Forbidden; seeded built-in fallback resource table"
                            );
                            return Ok(kinds);
                        }
                        return Err(mapped);
                    }
                }
            }
        };

        let (printer_columns_by_gvk, deprecation_warnings_by_gvk) =
            fetch_crd_metadata(client, &discovery).await;
        if !deprecation_warnings_by_gvk.is_empty() {
            tracing::debug!(
                count = deprecation_warnings_by_gvk.len(),
                "API discovery recorded deprecated CRD served versions"
            );
        }
        let mut preferred_map = BTreeMap::new();
        let mut all_versions_map = BTreeMap::new();
        let mut seen_preferred_group_kind: HashSet<(String, String)> = HashSet::new();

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
                let entry = DiscoveredResource {
                    kind_ref,
                    api_resource: ar,
                    capabilities: caps,
                    printer_columns,
                };
                seen_preferred_group_kind
                    .insert((entry.kind_ref.group.clone(), entry.kind_ref.kind.clone()));
                all_versions_map
                    .entry(key.clone())
                    .or_insert_with(|| entry.clone());
                preferred_map.insert(key, entry);
            }

            // Index ALL served versions so `resolve_api_version_kind` honors exact served
            // apiVersion, and also surface beta/alpha-only kinds (e.g. MutatingAdmissionPolicy in
            // admissionregistration.k8s.io/v1beta1 or VolumeAttributesClass in storage.k8s.io/v1beta1)
            // that do not yet exist in the group's recommended `v1` version.
            for ver in group.versions() {
                for (ar, caps) in group.versioned_resources(ver) {
                    if !caps.supports_operation(verbs::LIST) && !caps.supports_operation(verbs::GET)
                    {
                        continue;
                    }
                    let kind_ref = api_resource_to_kind_ref(&ar, &caps);
                    let key = kind_ref.canonical_key();
                    let printer_columns = printer_columns_by_gvk
                        .get(&key)
                        .cloned()
                        .unwrap_or_default();
                    let entry = DiscoveredResource {
                        kind_ref,
                        api_resource: ar,
                        capabilities: caps,
                        printer_columns,
                    };
                    if seen_preferred_group_kind
                        .insert((entry.kind_ref.group.clone(), entry.kind_ref.kind.clone()))
                    {
                        preferred_map.insert(key.clone(), entry.clone());
                    }
                    all_versions_map.insert(key, entry);
                }
            }
        }

        let kinds: Vec<ResourceKindRef> =
            preferred_map.values().map(|r| r.kind_ref.clone()).collect();
        if let Ok(mut guard) = self.resources.write() {
            *guard = preferred_map;
        }
        if let Ok(mut guard) = self.all_versions.write() {
            *guard = all_versions_map;
        }
        if let Ok(mut guard) = self.crd_deprecation_warnings.write() {
            *guard = deprecation_warnings_by_gvk;
        }
        if let Ok(mut guard) = self.used_aggregated.write() {
            *guard = used_agg;
        }
        if let Ok(mut guard) = self.used_fallback.write() {
            *guard = false;
        }
        Ok(kinds)
    }

    /// Seeds `DiscoveryCache` with a standard built-in Kubernetes resource table (core, apps,
    /// batch, networking, storage, rbac, policy, autoscaling) for partial-RBAC (`403`) clusters.
    pub fn seed_builtin_fallback(&self) -> Vec<ResourceKindRef> {
        const BUILTINS: &[(&str, &str, &str, &str, bool)] = &[
            ("", "v1", "Pod", "pods", true),
            ("", "v1", "Service", "services", true),
            ("", "v1", "Endpoints", "endpoints", true),
            ("", "v1", "ConfigMap", "configmaps", true),
            ("", "v1", "Secret", "secrets", true),
            (
                "",
                "v1",
                "PersistentVolumeClaim",
                "persistentvolumeclaims",
                true,
            ),
            ("", "v1", "Event", "events", true),
            ("", "v1", "ServiceAccount", "serviceaccounts", true),
            ("", "v1", "ResourceQuota", "resourcequotas", true),
            ("", "v1", "LimitRange", "limitranges", true),
            ("", "v1", "Namespace", "namespaces", false),
            ("", "v1", "Node", "nodes", false),
            ("", "v1", "PersistentVolume", "persistentvolumes", false),
            ("apps", "v1", "Deployment", "deployments", true),
            ("apps", "v1", "StatefulSet", "statefulsets", true),
            ("apps", "v1", "DaemonSet", "daemonsets", true),
            ("apps", "v1", "ReplicaSet", "replicasets", true),
            ("batch", "v1", "Job", "jobs", true),
            ("batch", "v1", "CronJob", "cronjobs", true),
            ("networking.k8s.io", "v1", "Ingress", "ingresses", true),
            (
                "networking.k8s.io",
                "v1",
                "NetworkPolicy",
                "networkpolicies",
                true,
            ),
            (
                "networking.k8s.io",
                "v1",
                "IngressClass",
                "ingressclasses",
                false,
            ),
            (
                "storage.k8s.io",
                "v1",
                "StorageClass",
                "storageclasses",
                false,
            ),
            ("rbac.authorization.k8s.io", "v1", "Role", "roles", true),
            (
                "rbac.authorization.k8s.io",
                "v1",
                "RoleBinding",
                "rolebindings",
                true,
            ),
            (
                "rbac.authorization.k8s.io",
                "v1",
                "ClusterRole",
                "clusterroles",
                false,
            ),
            (
                "rbac.authorization.k8s.io",
                "v1",
                "ClusterRoleBinding",
                "clusterrolebindings",
                false,
            ),
            (
                "autoscaling",
                "v2",
                "HorizontalPodAutoscaler",
                "horizontalpodautoscalers",
                true,
            ),
            (
                "policy",
                "v1",
                "PodDisruptionBudget",
                "poddisruptionbudgets",
                true,
            ),
        ];

        let mut map = BTreeMap::new();
        for &(group, version, kind, plural, namespaced) in BUILTINS {
            let gvk = GroupVersionKind::gvk(group, version, kind);
            let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
            let caps = ApiCapabilities {
                scope: if namespaced {
                    Scope::Namespaced
                } else {
                    Scope::Cluster
                },
                subresources: Vec::new(),
                operations: vec![
                    verbs::GET.to_owned(),
                    verbs::LIST.to_owned(),
                    verbs::WATCH.to_owned(),
                    verbs::CREATE.to_owned(),
                    verbs::UPDATE.to_owned(),
                    verbs::PATCH.to_owned(),
                    verbs::DELETE.to_owned(),
                ],
            };
            let kind_ref = api_resource_to_kind_ref(&ar, &caps);
            let key = kind_ref.canonical_key();
            map.insert(
                key,
                DiscoveredResource {
                    kind_ref,
                    api_resource: ar,
                    capabilities: caps,
                    printer_columns: Vec::new(),
                },
            );
        }

        let kinds: Vec<ResourceKindRef> = map.values().map(|r| r.kind_ref.clone()).collect();
        if let Ok(mut guard) = self.resources.write() {
            *guard = map.clone();
        }
        if let Ok(mut guard) = self.all_versions.write() {
            *guard = map;
        }
        if let Ok(mut guard) = self.used_aggregated.write() {
            *guard = false;
        }
        if let Ok(mut guard) = self.used_fallback.write() {
            *guard = true;
        }
        kinds
    }

    /// Registers a single discovered resource version (and optionally marks it as the preferred
    /// version for listing). Useful for seeding multi-version CRD entries in tests or fallbacks.
    pub fn register_resource(&self, resource: DiscoveredResource, preferred: bool) {
        let key = resource.kind_ref.canonical_key();
        if let Ok(mut guard) = self.all_versions.write() {
            guard.insert(key.clone(), resource.clone());
        }
        if preferred && let Ok(mut guard) = self.resources.write() {
            guard.insert(key, resource);
        }
    }

    /// Merges manually pinned GVKs into the discovery cache (`F-21.5`) so restricted-RBAC
    /// clusters can watch/list user-registered CRDs even when CRD discovery returns `403`.
    /// Existing discovered entries with the same canonical key are preserved.
    pub fn merge_pinned_gvks(&self, gvks: &[ResourceKindRef]) {
        for raw in gvks {
            let kind = raw.kind.trim();
            let version = raw.version.trim();
            if kind.is_empty() || version.is_empty() {
                continue;
            }
            let group = raw.group.trim().to_owned();
            let plural = if raw.plural.trim().is_empty() {
                format!("{}s", kind.to_ascii_lowercase())
            } else {
                raw.plural.trim().to_owned()
            };
            let api_version = if group.is_empty() {
                version.to_owned()
            } else {
                format!("{group}/{version}")
            };
            let kind_ref = ResourceKindRef {
                group: group.clone(),
                version: version.to_owned(),
                kind: kind.to_owned(),
                plural: plural.clone(),
                short_names: raw.short_names.clone(),
                namespaced: raw.namespaced,
                category: classify_resource_category(&group, kind),
            };
            let key = kind_ref.canonical_key();
            let already_present = self
                .all_versions
                .read()
                .map(|g| g.contains_key(&key))
                .unwrap_or(false);
            if already_present {
                continue;
            }
            let api_resource = ApiResource {
                group,
                version: version.to_owned(),
                api_version,
                kind: kind.to_owned(),
                plural,
            };
            let capabilities = ApiCapabilities {
                scope: if kind_ref.namespaced {
                    Scope::Namespaced
                } else {
                    Scope::Cluster
                },
                subresources: Vec::new(),
                operations: vec![
                    verbs::GET.to_owned(),
                    verbs::LIST.to_owned(),
                    verbs::WATCH.to_owned(),
                ],
            };
            let discovered = DiscoveredResource {
                kind_ref,
                api_resource,
                capabilities,
                printer_columns: Vec::new(),
            };
            self.register_resource(discovered, true);
        }
    }

    /// Returns a cloned snapshot of the discovery cache (e.g. for fanning out multi-namespace tasks).
    #[must_use]
    pub fn clone_snapshot(&self) -> Self {
        Self {
            resources: RwLock::new(self.resources.read().map(|g| g.clone()).unwrap_or_default()),
            all_versions: RwLock::new(
                self.all_versions
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default(),
            ),
            crd_deprecation_warnings: RwLock::new(self.deprecation_warnings()),
            used_aggregated: RwLock::new(self.used_aggregated()),
            used_fallback: RwLock::new(self.used_fallback()),
        }
    }

    /// Returns `true` if the most recent refresh succeeded via Aggregated Discovery v2.
    #[must_use]
    pub fn used_aggregated(&self) -> bool {
        self.used_aggregated.read().map(|g| *g).unwrap_or(false)
    }

    /// Returns `true` if discovery fell back to the built-in static table due to `403 Forbidden`.
    #[must_use]
    pub fn used_fallback(&self) -> bool {
        self.used_fallback.read().map(|g| *g).unwrap_or(false)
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
        if let Ok(all) = self.all_versions.read()
            && let Some(found) = all.get(&key)
        {
            return Some(found.clone());
        }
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

    /// Resolves by `(api_version, kind)` extracted from a YAML/JSON Kubernetes manifest,
    /// honoring exact served versions before falling back to the preferred version.
    #[must_use]
    pub fn resolve_api_version_kind(
        &self,
        api_version: &str,
        kind: &str,
    ) -> Option<DiscoveredResource> {
        let (group, version) = split_api_version(api_version);
        let canonical = format!("{group}/{version}/{kind}");
        if let Ok(all) = self.all_versions.read()
            && let Some(found) = all.get(&canonical)
        {
            return Some(found.clone());
        }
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

    /// Returns any CRD served-version deprecation warning recorded for `kind`.
    #[must_use]
    pub fn deprecation_warning(&self, kind: &ResourceKindRef) -> Option<String> {
        let key = kind.canonical_key();
        self.crd_deprecation_warnings
            .read()
            .ok()
            .and_then(|g| g.get(&key).cloned())
    }

    /// Returns a snapshot of all recorded CRD served-version deprecation warnings.
    #[must_use]
    pub fn deprecation_warnings(&self) -> BTreeMap<String, String> {
        self.crd_deprecation_warnings
            .read()
            .map(|g| g.clone())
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
        | "wgpolicyk8s.io"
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
        ("storage.k8s.io", "VolumeAttributesClass") => &["vac"],
        ("admissionregistration.k8s.io", "ValidatingAdmissionPolicy") => &["vap"],
        ("admissionregistration.k8s.io", "ValidatingAdmissionPolicyBinding") => &["vapb"],
        ("admissionregistration.k8s.io", "MutatingAdmissionPolicy") => &["map"],
        ("admissionregistration.k8s.io", "MutatingAdmissionPolicyBinding") => &["mapb"],
        ("certificates.k8s.io", "PodCertificateRequest") => &["pcr"],
        ("wgpolicyk8s.io", "PolicyReport") => &["polr"],
        ("wgpolicyk8s.io", "ClusterPolicyReport") => &["cpolr"],
        ("apiextensions.k8s.io", "CustomResourceDefinition") => &["crd", "crds"],
        _ => &[],
    };
    names.iter().map(|s| (*s).to_owned()).collect()
}

/// Lists cluster-scoped `VolumeAttributesClass` objects (`storage.k8s.io/v1`, falling back to
/// `v1beta1` on `404`), returning an empty list gracefully on `403`/`404` (`F-20.5`).
pub async fn list_volume_attributes_classes(
    client: &Client,
) -> Result<Vec<serde_json::Value>, AppError> {
    list_cluster_resource_with_version_fallback(
        client,
        "storage.k8s.io",
        &["v1", "v1beta1"],
        "VolumeAttributesClass",
        "volumeattributesclasses",
    )
    .await
}

/// Lists cluster-scoped `ServiceCIDR` objects (`networking.k8s.io/v1`, falling back to `v1beta1`
/// on `404`), returning an empty list gracefully on `403`/`404` (`F-20.5`).
pub async fn list_service_cidrs(client: &Client) -> Result<Vec<serde_json::Value>, AppError> {
    list_cluster_resource_with_version_fallback(
        client,
        "networking.k8s.io",
        &["v1", "v1beta1"],
        "ServiceCIDR",
        "servicecidrs",
    )
    .await
}

/// Lists cluster-scoped `IPAddress` objects (`networking.k8s.io/v1`, falling back to `v1beta1`
/// on `404`), returning an empty list gracefully on `403`/`404` (`F-20.5`).
pub async fn list_ip_addresses(client: &Client) -> Result<Vec<serde_json::Value>, AppError> {
    list_cluster_resource_with_version_fallback(
        client,
        "networking.k8s.io",
        &["v1", "v1beta1"],
        "IPAddress",
        "ipaddresses",
    )
    .await
}

async fn list_cluster_resource_with_version_fallback(
    client: &Client,
    group: &str,
    versions: &[&str],
    kind: &str,
    plural: &str,
) -> Result<Vec<serde_json::Value>, AppError> {
    list_optional_resource_with_version_fallback(client, group, versions, kind, plural, None).await
}

/// Lists an optional CRD resource across fallback versions (`404` falls through to next version,
/// `403` and final `404` return an empty list without failing cluster connect; `401` and
/// transport errors always propagate).
async fn list_optional_resource_with_version_fallback(
    client: &Client,
    group: &str,
    versions: &[&str],
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
) -> Result<Vec<serde_json::Value>, AppError> {
    let (_, items) = list_optional_resource_with_version_fallback_tracked(
        client, group, versions, kind, plural, namespace,
    )
    .await?;
    Ok(items)
}

async fn list_optional_resource_with_version_fallback_tracked(
    client: &Client,
    group: &str,
    versions: &[&str],
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
) -> Result<(Option<String>, Vec<serde_json::Value>), AppError> {
    let ns_scope = namespace.map(str::trim).filter(|s| !s.is_empty());
    for version in versions {
        let gvk = GroupVersionKind::gvk(group, version, kind);
        let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
        let api: Api<DynamicObject> = match ns_scope {
            Some(ns) => Api::namespaced_with(client.clone(), ns, &ar),
            None => Api::all_with(client.clone(), &ar),
        };
        match api.list(&ListParams::default()).await {
            Ok(list) => {
                let api_version = format!("{group}/{version}");
                let mut out = Vec::with_capacity(list.items.len());
                for obj in list.items {
                    let mut val = serde_json::to_value(&obj)?;
                    if let Some(map) = val.as_object_mut() {
                        map.entry("apiVersion")
                            .or_insert_with(|| serde_json::Value::String(api_version.clone()));
                        map.entry("kind")
                            .or_insert_with(|| serde_json::Value::String(kind.to_owned()));
                    }
                    out.push(val);
                }
                return Ok((Some((*version).to_owned()), out));
            }
            Err(kube::Error::Api(status)) if status.code == 404 => continue,
            Err(kube::Error::Api(status)) if status.code == 403 => return Ok((None, Vec::new())),
            Err(err) => {
                return Err(map_kube_error(
                    &format!("list {kind} ({group}/{version})"),
                    &err,
                ));
            }
        }
    }
    Ok((None, Vec::new()))
}

fn pick_preferred_version<'a>(
    priority: &[&str],
    observed: impl IntoIterator<Item = Option<&'a str>>,
) -> Option<String> {
    let seen: Vec<&'a str> = observed.into_iter().flatten().collect();
    for ver in priority {
        if seen.contains(ver) {
            return Some((*ver).to_owned());
        }
    }
    seen.into_iter().next().map(str::to_owned)
}

async fn get_optional_configmap(
    client: &Client,
    namespace: &str,
    name: &str,
) -> Result<Option<serde_json::Value>, AppError> {
    let api: Api<ConfigMap> = Api::namespaced(client.clone(), namespace);
    match api.get(name).await {
        Ok(cm) => Ok(Some(serde_json::to_value(&cm)?)),
        Err(kube::Error::Api(status)) if status.code == 403 || status.code == 404 => Ok(None),
        Err(err) => Err(map_kube_error(
            &format!("get ConfigMap {namespace}/{name}"),
            &err,
        )),
    }
}

fn is_sensitive_argocd_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "sshprivatekey"
            | "tlsclientcertkey"
            | "githubappprivatekey"
            | "config"
            | "bearertoken"
            | "accesstoken"
            | "clientsecret"
            | "privatekey"
            | "apikey"
            | "api-key"
            | "api_key"
            | "token"
    ) || lower.contains("password")
        || lower.contains("privatekey")
        || lower.contains("private-key")
        || lower.contains("private_key")
        || lower.contains("secret")
        || lower.contains("token")
}

/// Strips sensitive keys (`password`, `sshPrivateKey`, `tlsClientCertKey`, `githubAppPrivateKey`,
/// `config`, tokens, etc.) and redacts sensitive annotations from an Argo CD settings `Secret`
/// BEFORE serializing to JSON so credential material never enters the snapshot.
fn redact_argocd_settings_secret(mut secret: Secret) -> Result<serde_json::Value, AppError> {
    if let Some(ref mut data) = secret.data {
        data.retain(|k, _| !is_sensitive_argocd_secret_key(k));
    }
    if let Some(ref mut string_data) = secret.string_data {
        string_data.retain(|k, _| !is_sensitive_argocd_secret_key(k));
    }
    if let Some(ref mut anns) = secret.metadata.annotations {
        for (k, v) in anns.iter_mut() {
            if is_sensitive_secret_annotation_key(k) {
                *v = REDACTED_ANNOTATION_VALUE.to_owned();
            }
        }
    }
    Ok(serde_json::to_value(&secret)?)
}

async fn list_redacted_argocd_settings_secrets(
    client: &Client,
    install_namespace: &str,
) -> Result<Vec<serde_json::Value>, AppError> {
    let api: Api<Secret> = Api::namespaced(client.clone(), install_namespace);
    let lp = ListParams::default()
        .labels("argocd.argoproj.io/secret-type in (repository,repo-creds,cluster)");
    match api.list(&lp).await {
        Ok(list) => {
            let mut out = Vec::with_capacity(list.items.len());
            for sec in list.items {
                out.push(redact_argocd_settings_secret(sec)?);
            }
            Ok(out)
        }
        Err(kube::Error::Api(status)) if status.code == 403 || status.code == 404 => Ok(Vec::new()),
        Err(err) => Err(map_kube_error(
            &format!("list Argo CD settings secrets in {install_namespace}"),
            &err,
        )),
    }
}

/// Raw autoscaling resources fetched gracefully for the free local-first Auto Scaling Dashboard
/// (HPA, KEDA, Karpenter, VPA, and optional `kube-system/cluster-autoscaler-status` ConfigMap).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AutoScalingRawSnapshot {
    pub detected_keda: bool,
    pub detected_karpenter: bool,
    pub detected_vpa: bool,
    pub detected_cluster_autoscaler: bool,
    pub hpas: Vec<serde_json::Value>,
    pub scaled_objects: Vec<serde_json::Value>,
    pub scaled_jobs: Vec<serde_json::Value>,
    pub node_pools: Vec<serde_json::Value>,
    pub node_claims: Vec<serde_json::Value>,
    pub ec2_node_classes: Vec<serde_json::Value>,
    pub vpas: Vec<serde_json::Value>,
    pub cluster_autoscaler_status_cm: Option<serde_json::Value>,
}

impl AutoScalingRawSnapshot {
    /// Returns all fetched autoscaling raw JSON objects concatenated in deterministic order.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.hpas.len()
                + self.scaled_objects.len()
                + self.scaled_jobs.len()
                + self.node_pools.len()
                + self.node_claims.len()
                + self.ec2_node_classes.len()
                + self.vpas.len()
                + usize::from(self.cluster_autoscaler_status_cm.is_some()),
        );
        out.extend(self.hpas.iter().cloned());
        out.extend(self.scaled_objects.iter().cloned());
        out.extend(self.scaled_jobs.iter().cloned());
        out.extend(self.node_pools.iter().cloned());
        out.extend(self.node_claims.iter().cloned());
        out.extend(self.ec2_node_classes.iter().cloned());
        out.extend(self.vpas.iter().cloned());
        if let Some(cm) = &self.cluster_autoscaler_status_cm {
            out.push(cm.clone());
        }
        out
    }
}

/// Gracefully probes and fetches autoscaling resources across `autoscaling/{v2,v1}`,
/// `keda.sh/v1alpha1`, `karpenter.sh/{v1,v1beta1}`, `karpenter.k8s.aws/{v1,v1beta1}`,
/// `autoscaling.k8s.io/v1`, and optional `kube-system/cluster-autoscaler-status` ConfigMap.
/// Returns empty lists / `None` on `403`/`404`; `401`/transport errors propagate.
pub async fn fetch_autoscaling_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<AutoScalingRawSnapshot, AppError> {
    let (
        hpas,
        scaled_objects,
        scaled_jobs,
        node_pools,
        node_claims,
        ec2_node_classes,
        vpas,
        cluster_autoscaler_status_cm,
    ) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "autoscaling",
            &["v2", "v1"],
            "HorizontalPodAutoscaler",
            "horizontalpodautoscalers",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "keda.sh",
            &["v1alpha1"],
            "ScaledObject",
            "scaledobjects",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "keda.sh",
            &["v1alpha1"],
            "ScaledJob",
            "scaledjobs",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "karpenter.sh",
            &["v1", "v1beta1"],
            "NodePool",
            "nodepools",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "karpenter.sh",
            &["v1", "v1beta1"],
            "NodeClaim",
            "nodeclaims",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "karpenter.k8s.aws",
            &["v1", "v1beta1"],
            "EC2NodeClass",
            "ec2nodeclasses",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "autoscaling.k8s.io",
            &["v1"],
            "VerticalPodAutoscaler",
            "verticalpodautoscalers",
            namespace,
        ),
        get_optional_configmap(client, "kube-system", "cluster-autoscaler-status"),
    )?;

    let detected_keda = !scaled_objects.is_empty() || !scaled_jobs.is_empty();
    let detected_karpenter =
        !node_pools.is_empty() || !node_claims.is_empty() || !ec2_node_classes.is_empty();
    let detected_vpa = !vpas.is_empty();
    let detected_cluster_autoscaler = cluster_autoscaler_status_cm.is_some();

    Ok(AutoScalingRawSnapshot {
        detected_keda,
        detected_karpenter,
        detected_vpa,
        detected_cluster_autoscaler,
        hpas,
        scaled_objects,
        scaled_jobs,
        node_pools,
        node_claims,
        ec2_node_classes,
        vpas,
        cluster_autoscaler_status_cm,
    })
}

/// Raw Kubernetes Dynamic Resource Allocation (`resource.k8s.io/*`) objects fetched gracefully
/// across `v1`, `v1beta2`, `v1beta1`, and `v1alpha3`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DraRawSnapshot {
    pub detected: bool,
    pub dra_api_version: Option<String>,
    pub resource_claims: Vec<serde_json::Value>,
    pub resource_claim_templates: Vec<serde_json::Value>,
    pub device_classes: Vec<serde_json::Value>,
    pub resource_slices: Vec<serde_json::Value>,
}

impl DraRawSnapshot {
    /// Returns all fetched DRA raw JSON objects concatenated in deterministic order.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.resource_claims.len()
                + self.resource_claim_templates.len()
                + self.device_classes.len()
                + self.resource_slices.len(),
        );
        out.extend(self.resource_claims.iter().cloned());
        out.extend(self.resource_claim_templates.iter().cloned());
        out.extend(self.device_classes.iter().cloned());
        out.extend(self.resource_slices.iter().cloned());
        out
    }
}

/// Gracefully probes and fetches DRA resources (`ResourceClaim`, `ResourceClaimTemplate`,
/// `DeviceClass`, `ResourceSlice`) across `resource.k8s.io/{v1,v1beta2,v1beta1,v1alpha3}`.
pub async fn fetch_dra_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<DraRawSnapshot, AppError> {
    const DRA_VERSIONS: &[&str] = &["v1", "v1beta2", "v1beta1", "v1alpha3"];
    let (
        (claims_ver, resource_claims),
        (templates_ver, resource_claim_templates),
        (classes_ver, device_classes),
        (slices_ver, resource_slices),
    ) = tokio::try_join!(
        list_optional_resource_with_version_fallback_tracked(
            client,
            "resource.k8s.io",
            DRA_VERSIONS,
            "ResourceClaim",
            "resourceclaims",
            namespace,
        ),
        list_optional_resource_with_version_fallback_tracked(
            client,
            "resource.k8s.io",
            DRA_VERSIONS,
            "ResourceClaimTemplate",
            "resourceclaimtemplates",
            namespace,
        ),
        list_optional_resource_with_version_fallback_tracked(
            client,
            "resource.k8s.io",
            DRA_VERSIONS,
            "DeviceClass",
            "deviceclasses",
            None,
        ),
        list_optional_resource_with_version_fallback_tracked(
            client,
            "resource.k8s.io",
            DRA_VERSIONS,
            "ResourceSlice",
            "resourceslices",
            None,
        ),
    )?;

    let dra_api_version = pick_preferred_version(
        DRA_VERSIONS,
        [
            claims_ver.as_deref(),
            templates_ver.as_deref(),
            classes_ver.as_deref(),
            slices_ver.as_deref(),
        ],
    );
    let detected = !resource_claims.is_empty()
        || !resource_claim_templates.is_empty()
        || !device_classes.is_empty()
        || !resource_slices.is_empty();

    Ok(DraRawSnapshot {
        detected,
        dra_api_version,
        resource_claims,
        resource_claim_templates,
        device_classes,
        resource_slices,
    })
}

/// Raw Kubernetes Kueue (`kueue.x-k8s.io/*`) and JobSet (`jobset.x-k8s.io/*`) objects fetched
/// gracefully across supported API versions (`P0-5`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KueueJobSetRawSnapshot {
    pub kueue_detected: bool,
    pub jobset_detected: bool,
    pub cluster_queues: Vec<serde_json::Value>,
    pub local_queues: Vec<serde_json::Value>,
    pub workloads: Vec<serde_json::Value>,
    pub resource_flavors: Vec<serde_json::Value>,
    pub jobsets: Vec<serde_json::Value>,
}

impl KueueJobSetRawSnapshot {
    /// Returns all fetched Kueue and JobSet raw JSON objects concatenated deterministically.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.cluster_queues.len()
                + self.local_queues.len()
                + self.workloads.len()
                + self.resource_flavors.len()
                + self.jobsets.len(),
        );
        out.extend(self.cluster_queues.iter().cloned());
        out.extend(self.local_queues.iter().cloned());
        out.extend(self.workloads.iter().cloned());
        out.extend(self.resource_flavors.iter().cloned());
        out.extend(self.jobsets.iter().cloned());
        out
    }
}

/// Gracefully fetches K8s 1.35–1.36 `PodCertificateRequest` objects across
/// `certificates.k8s.io/{v1,v1beta1,v1alpha1}`, returning an empty list on `403`/`404` (`P0-5`).
pub async fn fetch_pod_certificate_requests(
    client: &Client,
    namespace: Option<&str>,
) -> Result<Vec<serde_json::Value>, AppError> {
    const PCR_VERSIONS: &[&str] = &["v1", "v1beta1", "v1alpha1"];
    list_optional_resource_with_version_fallback(
        client,
        "certificates.k8s.io",
        PCR_VERSIONS,
        "PodCertificateRequest",
        "podcertificaterequests",
        namespace,
    )
    .await
}

/// Gracefully probes and fetches Kueue (`ClusterQueue`, `LocalQueue`, `Workload`, `ResourceFlavor`)
/// across `kueue.x-k8s.io/{v1beta1,v1beta2,v1}` and `JobSet` across
/// `jobset.x-k8s.io/{v1alpha2,v1beta1,v1}` concurrently, tolerating `403`/`404` (`P0-5`).
pub async fn fetch_kueue_and_jobset_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<KueueJobSetRawSnapshot, AppError> {
    const KUEUE_VERSIONS: &[&str] = &["v1beta1", "v1beta2", "v1"];
    const JOBSET_VERSIONS: &[&str] = &["v1alpha2", "v1beta1", "v1"];

    let (cluster_queues, local_queues, workloads, resource_flavors, jobsets) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "kueue.x-k8s.io",
            KUEUE_VERSIONS,
            "ClusterQueue",
            "clusterqueues",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "kueue.x-k8s.io",
            KUEUE_VERSIONS,
            "LocalQueue",
            "localqueues",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "kueue.x-k8s.io",
            KUEUE_VERSIONS,
            "Workload",
            "workloads",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "kueue.x-k8s.io",
            KUEUE_VERSIONS,
            "ResourceFlavor",
            "resourceflavors",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "jobset.x-k8s.io",
            JOBSET_VERSIONS,
            "JobSet",
            "jobsets",
            namespace,
        ),
    )?;

    let kueue_detected = !cluster_queues.is_empty()
        || !local_queues.is_empty()
        || !workloads.is_empty()
        || !resource_flavors.is_empty();
    let jobset_detected = !jobsets.is_empty();

    Ok(KueueJobSetRawSnapshot {
        kueue_detected,
        jobset_detected,
        cluster_queues,
        local_queues,
        workloads,
        resource_flavors,
        jobsets,
    })
}

/// Raw Argo CD and Argo Rollouts resources plus redacted read-only settings metadata.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ArgoCdRawSnapshot {
    pub detected_argo_cd: bool,
    pub detected_rollouts: bool,
    pub install_namespace: String,
    pub applications: Vec<serde_json::Value>,
    pub application_sets: Vec<serde_json::Value>,
    pub app_projects: Vec<serde_json::Value>,
    pub rollouts: Vec<serde_json::Value>,
    pub analysis_templates: Vec<serde_json::Value>,
    pub cluster_analysis_templates: Vec<serde_json::Value>,
    pub analysis_runs: Vec<serde_json::Value>,
    pub experiments: Vec<serde_json::Value>,
    /// Argo CD repository / repo-creds / cluster Secrets with all sensitive keys stripped.
    pub settings_secrets: Vec<serde_json::Value>,
    pub argocd_cm: Option<serde_json::Value>,
    pub argocd_rbac_cm: Option<serde_json::Value>,
    pub argocd_gpg_keys_cm: Option<serde_json::Value>,
}

impl ArgoCdRawSnapshot {
    /// Returns all fetched Argo CD & Rollouts CRD objects concatenated in deterministic order
    /// (excluding settings Secrets/ConfigMaps).
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.applications.len()
                + self.application_sets.len()
                + self.app_projects.len()
                + self.rollouts.len()
                + self.analysis_templates.len()
                + self.cluster_analysis_templates.len()
                + self.analysis_runs.len()
                + self.experiments.len(),
        );
        out.extend(self.applications.iter().cloned());
        out.extend(self.application_sets.iter().cloned());
        out.extend(self.app_projects.iter().cloned());
        out.extend(self.rollouts.iter().cloned());
        out.extend(self.analysis_templates.iter().cloned());
        out.extend(self.cluster_analysis_templates.iter().cloned());
        out.extend(self.analysis_runs.iter().cloned());
        out.extend(self.experiments.iter().cloned());
        out
    }
}

fn infer_argocd_install_namespace(
    discovered_install_ns: Option<&str>,
    applications: &[serde_json::Value],
    app_projects: &[serde_json::Value],
) -> String {
    if let Some(ns) = discovered_install_ns
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ns.to_owned();
    }
    for list in [applications, app_projects] {
        for obj in list {
            if let Some(ns) = obj
                .pointer("/metadata/namespace")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return ns.to_owned();
            }
        }
    }
    "argocd".to_owned()
}

/// Gracefully probes and fetches Argo CD (`Application`, `ApplicationSet`, `AppProject`),
/// Argo Rollouts (`Rollout`, `AnalysisTemplate`, `ClusterAnalysisTemplate`, `AnalysisRun`,
/// `Experiment`), and read-only redacted Argo CD settings Secrets/ConfigMaps in the inferred
/// install namespace (falling back to `"argocd"`).
pub async fn fetch_argocd_resources(
    client: &Client,
    namespace: Option<&str>,
    discovered_install_ns: Option<&str>,
) -> Result<ArgoCdRawSnapshot, AppError> {
    const ARGO_VER: &[&str] = &["v1alpha1"];
    let (
        applications,
        application_sets,
        app_projects,
        rollouts,
        analysis_templates,
        cluster_analysis_templates,
        analysis_runs,
        experiments,
    ) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "Application",
            "applications",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "ApplicationSet",
            "applicationsets",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "AppProject",
            "appprojects",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "Rollout",
            "rollouts",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "AnalysisTemplate",
            "analysistemplates",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "ClusterAnalysisTemplate",
            "clusteranalysistemplates",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "AnalysisRun",
            "analysisruns",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            ARGO_VER,
            "Experiment",
            "experiments",
            namespace,
        ),
    )?;

    let install_namespace =
        infer_argocd_install_namespace(discovered_install_ns, &applications, &app_projects);

    let (settings_secrets, argocd_cm, argocd_rbac_cm, argocd_gpg_keys_cm) = tokio::try_join!(
        list_redacted_argocd_settings_secrets(client, &install_namespace),
        get_optional_configmap(client, &install_namespace, "argocd-cm"),
        get_optional_configmap(client, &install_namespace, "argocd-rbac-cm"),
        get_optional_configmap(client, &install_namespace, "argocd-gpg-keys-cm"),
    )?;

    let detected_argo_cd =
        !applications.is_empty() || !application_sets.is_empty() || !app_projects.is_empty();
    let detected_rollouts = !rollouts.is_empty()
        || !analysis_templates.is_empty()
        || !cluster_analysis_templates.is_empty()
        || !analysis_runs.is_empty()
        || !experiments.is_empty();

    Ok(ArgoCdRawSnapshot {
        detected_argo_cd,
        detected_rollouts,
        install_namespace,
        applications,
        application_sets,
        app_projects,
        rollouts,
        analysis_templates,
        cluster_analysis_templates,
        analysis_runs,
        experiments,
        settings_secrets,
        argocd_cm,
        argocd_rbac_cm,
        argocd_gpg_keys_cm,
    })
}

/// Raw Flux CD resources across classic toolkit, Flux Operator (`fluxcd.controlplane.io`),
/// source extensions (`source.extensions.fluxcd.io`), and image automation (`image.toolkit.fluxcd.io`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FluxRawSnapshot {
    pub detected: bool,
    pub kustomizations: Vec<serde_json::Value>,
    pub helm_releases: Vec<serde_json::Value>,
    pub git_repositories: Vec<serde_json::Value>,
    pub helm_repositories: Vec<serde_json::Value>,
    pub helm_charts: Vec<serde_json::Value>,
    pub oci_repositories: Vec<serde_json::Value>,
    pub buckets: Vec<serde_json::Value>,
    pub alerts: Vec<serde_json::Value>,
    pub providers: Vec<serde_json::Value>,
    pub receivers: Vec<serde_json::Value>,
    // FL-02: Flux Operator, Source Extensions & Image Automation CRDs
    pub flux_instances: Vec<serde_json::Value>,
    pub flux_reports: Vec<serde_json::Value>,
    pub resource_sets: Vec<serde_json::Value>,
    pub resource_set_input_providers: Vec<serde_json::Value>,
    pub artifact_generators: Vec<serde_json::Value>,
    pub external_artifacts: Vec<serde_json::Value>,
    pub image_repositories: Vec<serde_json::Value>,
    pub image_policies: Vec<serde_json::Value>,
    pub image_update_automations: Vec<serde_json::Value>,
}

impl FluxRawSnapshot {
    /// Returns all fetched Flux CD raw JSON objects concatenated in deterministic order.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.kustomizations.len()
                + self.helm_releases.len()
                + self.git_repositories.len()
                + self.helm_repositories.len()
                + self.helm_charts.len()
                + self.oci_repositories.len()
                + self.buckets.len()
                + self.alerts.len()
                + self.providers.len()
                + self.receivers.len()
                + self.flux_instances.len()
                + self.flux_reports.len()
                + self.resource_sets.len()
                + self.resource_set_input_providers.len()
                + self.artifact_generators.len()
                + self.external_artifacts.len()
                + self.image_repositories.len()
                + self.image_policies.len()
                + self.image_update_automations.len(),
        );
        out.extend(self.kustomizations.iter().cloned());
        out.extend(self.helm_releases.iter().cloned());
        out.extend(self.git_repositories.iter().cloned());
        out.extend(self.helm_repositories.iter().cloned());
        out.extend(self.helm_charts.iter().cloned());
        out.extend(self.oci_repositories.iter().cloned());
        out.extend(self.buckets.iter().cloned());
        out.extend(self.alerts.iter().cloned());
        out.extend(self.providers.iter().cloned());
        out.extend(self.receivers.iter().cloned());
        out.extend(self.flux_instances.iter().cloned());
        out.extend(self.flux_reports.iter().cloned());
        out.extend(self.resource_sets.iter().cloned());
        out.extend(self.resource_set_input_providers.iter().cloned());
        out.extend(self.artifact_generators.iter().cloned());
        out.extend(self.external_artifacts.iter().cloned());
        out.extend(self.image_repositories.iter().cloned());
        out.extend(self.image_policies.iter().cloned());
        out.extend(self.image_update_automations.iter().cloned());
        out
    }
}

fn discovery_allows_group_kind(
    discovery: Option<&DiscoveryCache>,
    group: &str,
    kind: &str,
) -> bool {
    let Some(cache) = discovery else {
        return true;
    };
    if cache.used_fallback() {
        return true;
    }
    let Ok(all) = cache.all_versions.read() else {
        return true;
    };
    if all.is_empty() {
        return true;
    }
    all.values()
        .any(|r| r.kind_ref.group == group && r.kind_ref.kind == kind)
}

async fn list_optional_if_discovered(
    client: &Client,
    discovery: Option<&DiscoveryCache>,
    group: &str,
    versions: &[&str],
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
) -> Result<Vec<serde_json::Value>, AppError> {
    if !discovery_allows_group_kind(discovery, group, kind) {
        return Ok(Vec::new());
    }
    list_optional_resource_with_version_fallback(client, group, versions, kind, plural, namespace)
        .await
}

async fn list_optional_if_discovered_tracked(
    client: &Client,
    discovery: Option<&DiscoveryCache>,
    group: &str,
    versions: &[&str],
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
) -> Result<(Option<String>, Vec<serde_json::Value>), AppError> {
    if !discovery_allows_group_kind(discovery, group, kind) {
        return Ok((None, Vec::new()));
    }
    list_optional_resource_with_version_fallback_tracked(
        client, group, versions, kind, plural, namespace,
    )
    .await
}

/// Gracefully probes and fetches all Flux CD toolkit, Flux Operator (`fluxcd.controlplane.io/v1`),
/// source extension (`source.extensions.fluxcd.io/v1beta1`), and image automation
/// (`image.toolkit.fluxcd.io`) kinds across preferred and fallback API versions.
pub async fn fetch_flux_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<FluxRawSnapshot, AppError> {
    fetch_flux_resources_with_discovery(client, namespace, None).await
}

/// Same as [`fetch_flux_resources`], but skips HTTP probes for Flux CRD kinds absent from a
/// non-fallback [`DiscoveryCache`].
pub async fn fetch_flux_resources_with_discovery(
    client: &Client,
    namespace: Option<&str>,
    discovery: Option<&DiscoveryCache>,
) -> Result<FluxRawSnapshot, AppError> {
    const KUSTOMIZE_VERS: &[&str] = &["v1", "v1beta2"];
    const HELM_VERS: &[&str] = &["v2", "v2beta2", "v2beta1"];
    const SOURCE_VERS: &[&str] = &["v1", "v1beta2"];
    const NOTIF_VERS: &[&str] = &["v1beta3", "v1beta2"];
    const CONTROLPLANE_VERS: &[&str] = &["v1"];
    const SOURCE_EXT_VERS: &[&str] = &["v1beta1", "v1"];
    const IMAGE_VERS: &[&str] = &["v1", "v1beta2", "v1beta1"];

    let core_fut = async {
        tokio::try_join!(
            list_optional_if_discovered(
                client,
                discovery,
                "kustomize.toolkit.fluxcd.io",
                KUSTOMIZE_VERS,
                "Kustomization",
                "kustomizations",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "helm.toolkit.fluxcd.io",
                HELM_VERS,
                "HelmRelease",
                "helmreleases",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "source.toolkit.fluxcd.io",
                SOURCE_VERS,
                "GitRepository",
                "gitrepositories",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "source.toolkit.fluxcd.io",
                SOURCE_VERS,
                "HelmRepository",
                "helmrepositories",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "source.toolkit.fluxcd.io",
                SOURCE_VERS,
                "HelmChart",
                "helmcharts",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "source.toolkit.fluxcd.io",
                SOURCE_VERS,
                "OCIRepository",
                "ocirepositories",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "source.toolkit.fluxcd.io",
                SOURCE_VERS,
                "Bucket",
                "buckets",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "notification.toolkit.fluxcd.io",
                NOTIF_VERS,
                "Alert",
                "alerts",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "notification.toolkit.fluxcd.io",
                NOTIF_VERS,
                "Provider",
                "providers",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "notification.toolkit.fluxcd.io",
                NOTIF_VERS,
                "Receiver",
                "receivers",
                namespace,
            ),
        )
    };

    let ext_fut = async {
        tokio::try_join!(
            list_optional_if_discovered(
                client,
                discovery,
                "fluxcd.controlplane.io",
                CONTROLPLANE_VERS,
                "FluxInstance",
                "fluxinstances",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "fluxcd.controlplane.io",
                CONTROLPLANE_VERS,
                "FluxReport",
                "fluxreports",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "fluxcd.controlplane.io",
                CONTROLPLANE_VERS,
                "ResourceSet",
                "resourcesets",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "fluxcd.controlplane.io",
                CONTROLPLANE_VERS,
                "ResourceSetInputProvider",
                "resourcesetinputproviders",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "source.extensions.fluxcd.io",
                SOURCE_EXT_VERS,
                "ArtifactGenerator",
                "artifactgenerators",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "source.extensions.fluxcd.io",
                SOURCE_EXT_VERS,
                "ExternalArtifact",
                "externalartifacts",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "image.toolkit.fluxcd.io",
                IMAGE_VERS,
                "ImageRepository",
                "imagerepositories",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "image.toolkit.fluxcd.io",
                IMAGE_VERS,
                "ImagePolicy",
                "imagepolicies",
                namespace,
            ),
            list_optional_if_discovered(
                client,
                discovery,
                "image.toolkit.fluxcd.io",
                IMAGE_VERS,
                "ImageUpdateAutomation",
                "imageupdateautomations",
                namespace,
            ),
        )
    };

    let (
        (
            kustomizations,
            helm_releases,
            git_repositories,
            helm_repositories,
            helm_charts,
            oci_repositories,
            buckets,
            alerts,
            providers,
            receivers,
        ),
        (
            flux_instances,
            flux_reports,
            resource_sets,
            resource_set_input_providers,
            artifact_generators,
            external_artifacts,
            image_repositories,
            image_policies,
            image_update_automations,
        ),
    ) = tokio::try_join!(core_fut, ext_fut)?;

    let detected = !kustomizations.is_empty()
        || !helm_releases.is_empty()
        || !git_repositories.is_empty()
        || !helm_repositories.is_empty()
        || !helm_charts.is_empty()
        || !oci_repositories.is_empty()
        || !buckets.is_empty()
        || !alerts.is_empty()
        || !providers.is_empty()
        || !receivers.is_empty()
        || !flux_instances.is_empty()
        || !flux_reports.is_empty()
        || !resource_sets.is_empty()
        || !resource_set_input_providers.is_empty()
        || !artifact_generators.is_empty()
        || !external_artifacts.is_empty()
        || !image_repositories.is_empty()
        || !image_policies.is_empty()
        || !image_update_automations.is_empty();

    Ok(FluxRawSnapshot {
        detected,
        kustomizations,
        helm_releases,
        git_repositories,
        helm_repositories,
        helm_charts,
        oci_repositories,
        buckets,
        alerts,
        providers,
        receivers,
        flux_instances,
        flux_reports,
        resource_sets,
        resource_set_input_providers,
        artifact_generators,
        external_artifacts,
        image_repositories,
        image_policies,
        image_update_automations,
    })
}

/// Raw External Secrets Operator (`external-secrets.io/*` & `generators.external-secrets.io/*`)
/// resources with sensitive inline fields redacted.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EsoRawSnapshot {
    pub detected: bool,
    pub eso_api_version: Option<String>,
    pub external_secrets: Vec<serde_json::Value>,
    pub secret_stores: Vec<serde_json::Value>,
    pub cluster_secret_stores: Vec<serde_json::Value>,
    pub cluster_external_secrets: Vec<serde_json::Value>,
    pub push_secrets: Vec<serde_json::Value>,
    pub generators: Vec<serde_json::Value>,
}

impl EsoRawSnapshot {
    /// Returns all fetched ESO raw JSON objects concatenated in deterministic order.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.external_secrets.len()
                + self.secret_stores.len()
                + self.cluster_secret_stores.len()
                + self.cluster_external_secrets.len()
                + self.push_secrets.len()
                + self.generators.len(),
        );
        out.extend(self.external_secrets.iter().cloned());
        out.extend(self.secret_stores.iter().cloned());
        out.extend(self.cluster_secret_stores.iter().cloned());
        out.extend(self.cluster_external_secrets.iter().cloned());
        out.extend(self.push_secrets.iter().cloned());
        out.extend(self.generators.iter().cloned());
        out
    }
}

const ESO_GENERATOR_GROUP: &str = "generators.external-secrets.io";
const ESO_FALLBACK_GENERATORS: &[(&str, &str)] = &[
    ("Password", "passwords"),
    ("ECRAuthorizationToken", "ecrauthorizationtokens"),
    ("VaultDynamicSecret", "vaultdynamicsecrets"),
    ("Fake", "fakes"),
    ("GCRAccessToken", "gcraccesstokens"),
    ("ACRAccessToken", "acraccesstokens"),
    ("STSSessionToken", "stssessiontokens"),
    ("UUID", "uuids"),
    ("Webhook", "webhooks"),
    ("GithubAccessToken", "githubaccesstokens"),
    ("Grafana", "grafanas"),
    ("QuayAccessToken", "quayaccesstokens"),
    ("CloudsmithAccessToken", "cloudsmithaccesstokens"),
];

/// Gracefully probes and fetches External Secrets Operator resources across
/// `external-secrets.io/{v1,v1beta1,v1alpha1}` plus all served `generators.external-secrets.io`
/// kinds (discovered dynamically from `discovery` when provided, otherwise probing the common
/// built-in generator list). Redacts sensitive inline fields on `SecretStore`,
/// `ClusterSecretStore`, `Fake`, and `Webhook` objects before returning.
pub async fn fetch_eso_resources(
    client: &Client,
    namespace: Option<&str>,
    discovery: Option<&DiscoveryCache>,
) -> Result<EsoRawSnapshot, AppError> {
    const ESO_CORE_VERS: &[&str] = &["v1", "v1beta1"];
    const ESO_ALPHA_VERS: &[&str] = &["v1alpha1", "v1"];

    let (
        (es_ver, external_secrets),
        (ss_ver, mut secret_stores),
        (css_ver, mut cluster_secret_stores),
        (ces_ver, cluster_external_secrets),
        (ps_ver, push_secrets),
    ) = tokio::try_join!(
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "external-secrets.io",
            ESO_CORE_VERS,
            "ExternalSecret",
            "externalsecrets",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "external-secrets.io",
            ESO_CORE_VERS,
            "SecretStore",
            "secretstores",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "external-secrets.io",
            ESO_CORE_VERS,
            "ClusterSecretStore",
            "clustersecretstores",
            None,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "external-secrets.io",
            ESO_ALPHA_VERS,
            "ClusterExternalSecret",
            "clusterexternalsecrets",
            None,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "external-secrets.io",
            ESO_ALPHA_VERS,
            "PushSecret",
            "pushsecrets",
            namespace,
        ),
    )?;

    for obj in &mut secret_stores {
        redact_eso_object_in_place("external-secrets.io", "SecretStore", obj);
    }
    for obj in &mut cluster_secret_stores {
        redact_eso_object_in_place("external-secrets.io", "ClusterSecretStore", obj);
    }

    let generator_targets: Vec<(String, String, Vec<String>, bool)> = match discovery {
        Some(cache) if !cache.used_fallback() && !cache.list_kinds().is_empty() => {
            let mut by_kind: BTreeMap<String, (String, Vec<String>, bool)> = BTreeMap::new();
            for res in cache.list_discovered_resources() {
                if res.kind_ref.group == ESO_GENERATOR_GROUP {
                    by_kind
                        .entry(res.kind_ref.kind.clone())
                        .and_modify(|(_, vers, _)| {
                            if !vers.contains(&res.kind_ref.version) {
                                vers.push(res.kind_ref.version.clone());
                            }
                        })
                        .or_insert_with(|| {
                            (
                                res.kind_ref.plural.clone(),
                                vec![res.kind_ref.version.clone()],
                                res.kind_ref.namespaced,
                            )
                        });
                }
            }
            by_kind
                .into_iter()
                .map(|(kind, (plural, vers, namespaced))| (kind, plural, vers, namespaced))
                .collect()
        }
        _ => ESO_FALLBACK_GENERATORS
            .iter()
            .map(|(kind, plural)| {
                (
                    (*kind).to_owned(),
                    (*plural).to_owned(),
                    vec!["v1alpha1".to_owned(), "v1".to_owned()],
                    true,
                )
            })
            .collect(),
    };

    let mut gen_futs = Vec::with_capacity(generator_targets.len());
    for (kind, plural, vers, namespaced) in &generator_targets {
        let client_clone = client.clone();
        let kind_owned = kind.clone();
        let plural_owned = plural.clone();
        let vers_owned = vers.clone();
        let ns_owned = if *namespaced {
            namespace.map(str::to_owned)
        } else {
            None
        };
        gen_futs.push(async move {
            let ver_refs: Vec<&str> = vers_owned.iter().map(String::as_str).collect();
            let mut items = list_optional_resource_with_version_fallback(
                &client_clone,
                ESO_GENERATOR_GROUP,
                &ver_refs,
                &kind_owned,
                &plural_owned,
                ns_owned.as_deref(),
            )
            .await?;
            for item in &mut items {
                redact_eso_object_in_place(ESO_GENERATOR_GROUP, &kind_owned, item);
            }
            Ok::<Vec<serde_json::Value>, AppError>(items)
        });
    }

    let gen_batches = futures_util::future::try_join_all(gen_futs).await?;
    let mut generators = Vec::new();
    for batch in gen_batches {
        generators.extend(batch);
    }

    let eso_api_version = pick_preferred_version(
        ESO_CORE_VERS,
        [es_ver.as_deref(), ss_ver.as_deref(), css_ver.as_deref()],
    )
    .or_else(|| pick_preferred_version(ESO_ALPHA_VERS, [ces_ver.as_deref(), ps_ver.as_deref()]));

    let detected = !external_secrets.is_empty()
        || !secret_stores.is_empty()
        || !cluster_secret_stores.is_empty()
        || !cluster_external_secrets.is_empty()
        || !push_secrets.is_empty()
        || !generators.is_empty();

    Ok(EsoRawSnapshot {
        detected,
        eso_api_version,
        external_secrets,
        secret_stores,
        cluster_secret_stores,
        cluster_external_secrets,
        push_secrets,
        generators,
    })
}

/// Raw CloudNativePG (`postgresql.cnpg.io/v1`) resources fetched gracefully on demand.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CnpgRawSnapshot {
    pub detected: bool,
    pub api_version: Option<String>,
    pub clusters: Vec<serde_json::Value>,
    pub backups: Vec<serde_json::Value>,
    pub scheduled_backups: Vec<serde_json::Value>,
    pub poolers: Vec<serde_json::Value>,
    pub databases: Vec<serde_json::Value>,
    pub catalogs: Vec<serde_json::Value>,
}

/// Gracefully probes and fetches CloudNativePG (`postgresql.cnpg.io/v1`) resources.
pub async fn fetch_cnpg_resources(
    client: &Client,
    namespace: Option<&str>,
    discovery: Option<&DiscoveryCache>,
) -> Result<CnpgRawSnapshot, AppError> {
    const CNPG_VERS: &[&str] = &["v1"];
    let (
        (c_ver, clusters),
        (b_ver, backups),
        (sb_ver, scheduled_backups),
        (p_ver, poolers),
        (d_ver, databases),
        (_ic_ver, image_catalogs),
        (_cic_ver, cluster_image_catalogs),
    ) = tokio::try_join!(
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "postgresql.cnpg.io",
            CNPG_VERS,
            "Cluster",
            "clusters",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "postgresql.cnpg.io",
            CNPG_VERS,
            "Backup",
            "backups",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "postgresql.cnpg.io",
            CNPG_VERS,
            "ScheduledBackup",
            "scheduledbackups",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "postgresql.cnpg.io",
            CNPG_VERS,
            "Pooler",
            "poolers",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "postgresql.cnpg.io",
            CNPG_VERS,
            "Database",
            "databases",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "postgresql.cnpg.io",
            CNPG_VERS,
            "ImageCatalog",
            "imagecatalogs",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "postgresql.cnpg.io",
            CNPG_VERS,
            "ClusterImageCatalog",
            "clusterimagecatalogs",
            None,
        ),
    )?;

    let mut catalogs = Vec::with_capacity(image_catalogs.len() + cluster_image_catalogs.len());
    catalogs.extend(image_catalogs);
    catalogs.extend(cluster_image_catalogs);

    let api_version = pick_preferred_version(
        CNPG_VERS,
        [
            c_ver.as_deref(),
            b_ver.as_deref(),
            sb_ver.as_deref(),
            p_ver.as_deref(),
            d_ver.as_deref(),
        ],
    );
    let detected = !clusters.is_empty()
        || !backups.is_empty()
        || !scheduled_backups.is_empty()
        || !poolers.is_empty()
        || !databases.is_empty()
        || !catalogs.is_empty();

    Ok(CnpgRawSnapshot {
        detected,
        api_version,
        clusters,
        backups,
        scheduled_backups,
        poolers,
        databases,
        catalogs,
    })
}

/// Raw OpenEverest v2 (`*.openeverest.io/v1alpha1`) resources with v1 (`everest.percona.com/v1alpha1`)
/// fallback when v2 APIs are absent.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OpenEverestRawSnapshot {
    pub detected: bool,
    pub is_v2: bool,
    pub api_version: Option<String>,
    pub instances: Vec<serde_json::Value>,
    pub providers: Vec<serde_json::Value>,
    pub backups: Vec<serde_json::Value>,
    pub restores: Vec<serde_json::Value>,
    pub storages: Vec<serde_json::Value>,
    pub extensions: Vec<serde_json::Value>,
}

/// Gracefully probes and fetches OpenEverest v2 (`core.openeverest.io`, `backup.openeverest.io`,
/// `monitoring.openeverest.io`, `extensions.openeverest.io`) resources, falling back to legacy
/// v1 (`everest.percona.com`) when v2 APIs are not installed.
pub async fn fetch_openeverest_resources(
    client: &Client,
    namespace: Option<&str>,
    discovery: Option<&DiscoveryCache>,
) -> Result<OpenEverestRawSnapshot, AppError> {
    const OE_VERS: &[&str] = &["v1alpha1"];

    let (
        (inst_ver, instances_v2),
        (prov_ver, providers_v2),
        (_b_ver, backups_v2),
        (_r_ver, restores_v2),
        (_bs_ver, storages_v2),
        (_bsc_ver, storage_classes_v2),
    ) = tokio::try_join!(
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "core.openeverest.io",
            OE_VERS,
            "Instance",
            "instances",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "core.openeverest.io",
            OE_VERS,
            "Provider",
            "providers",
            None,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "backup.openeverest.io",
            OE_VERS,
            "Backup",
            "backups",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "backup.openeverest.io",
            OE_VERS,
            "Restore",
            "restores",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "backup.openeverest.io",
            OE_VERS,
            "BackupStorage",
            "backupstorages",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "backup.openeverest.io",
            OE_VERS,
            "BackupStorageClass",
            "backupstorageclasses",
            None,
        ),
    )?;

    // Isolate optional monitoring/extension CRD fetches so a hard error on an optional CRD never
    // aborts core OpenEverest v2 discovery or blocks v1 fallback.
    let (mb_res, mc_res, md_res, pl_res, ie_res) = tokio::join!(
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "monitoring.openeverest.io",
            OE_VERS,
            "MonitoringBinding",
            "monitoringbindings",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "monitoring.openeverest.io",
            OE_VERS,
            "MonitoringClass",
            "monitoringclasses",
            None,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "monitoring.openeverest.io",
            OE_VERS,
            "MonitoringDestination",
            "monitoringdestinations",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "extensions.openeverest.io",
            OE_VERS,
            "Plugin",
            "plugins",
            None,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "extensions.openeverest.io",
            OE_VERS,
            "InstalledExtension",
            "installedextensions",
            None,
        ),
    );
    let unwrap_opt =
        |label: &str, res: Result<(Option<String>, Vec<serde_json::Value>), AppError>| match res {
            Ok((_, items)) => items,
            Err(err) => {
                tracing::debug!(
                    crd = label,
                    error = %err.message,
                    "optional OpenEverest v2 extension CRD fetch failed; continuing"
                );
                Vec::new()
            }
        };
    let mon_bindings = unwrap_opt("MonitoringBinding", mb_res);
    let mon_classes = unwrap_opt("MonitoringClass", mc_res);
    let mon_dests = unwrap_opt("MonitoringDestination", md_res);
    let plugins = unwrap_opt("Plugin", pl_res);
    let installed_ext = unwrap_opt("InstalledExtension", ie_res);

    let mut storages = Vec::with_capacity(storages_v2.len() + storage_classes_v2.len());
    storages.extend(storages_v2);
    storages.extend(storage_classes_v2);

    let mut extensions = Vec::with_capacity(
        mon_bindings.len()
            + mon_classes.len()
            + mon_dests.len()
            + plugins.len()
            + installed_ext.len(),
    );
    extensions.extend(mon_bindings);
    extensions.extend(mon_classes);
    extensions.extend(mon_dests);
    extensions.extend(plugins);
    extensions.extend(installed_ext);

    let has_v2 = !instances_v2.is_empty()
        || !providers_v2.is_empty()
        || !backups_v2.is_empty()
        || !restores_v2.is_empty()
        || !storages.is_empty()
        || !extensions.is_empty();

    if has_v2 {
        return Ok(OpenEverestRawSnapshot {
            detected: true,
            is_v2: true,
            api_version: pick_preferred_version(
                OE_VERS,
                [inst_ver.as_deref(), prov_ver.as_deref()],
            )
            .or_else(|| Some("v1alpha1".to_owned())),
            instances: instances_v2,
            providers: providers_v2,
            backups: backups_v2,
            restores: restores_v2,
            storages,
            extensions,
        });
    }

    // Legacy OpenEverest v1 fallback (`everest.percona.com/v1alpha1`)
    let (
        (v1_inst_ver, v1_instances),
        (v1_eng_ver, v1_engines),
        (_v1_b_ver, v1_backups),
        (_v1_r_ver, v1_restores),
        (_v1_s_ver, v1_storages),
    ) = tokio::try_join!(
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "everest.percona.com",
            OE_VERS,
            "DatabaseCluster",
            "databaseclusters",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "everest.percona.com",
            OE_VERS,
            "DatabaseEngine",
            "databaseengines",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "everest.percona.com",
            OE_VERS,
            "DatabaseClusterBackup",
            "databaseclusterbackups",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "everest.percona.com",
            OE_VERS,
            "DatabaseClusterRestore",
            "databaseclusterrestores",
            namespace,
        ),
        list_optional_if_discovered_tracked(
            client,
            discovery,
            "everest.percona.com",
            OE_VERS,
            "BackupStorage",
            "backupstorages",
            namespace,
        ),
    )?;

    let detected = !v1_instances.is_empty()
        || !v1_engines.is_empty()
        || !v1_backups.is_empty()
        || !v1_restores.is_empty()
        || !v1_storages.is_empty();

    Ok(OpenEverestRawSnapshot {
        detected,
        is_v2: false,
        api_version: pick_preferred_version(
            OE_VERS,
            [v1_inst_ver.as_deref(), v1_eng_ver.as_deref()],
        ),
        instances: v1_instances,
        providers: v1_engines,
        backups: v1_backups,
        restores: v1_restores,
        storages: v1_storages,
        extensions: Vec::new(),
    })
}

/// Raw Cluster API (`cluster.x-k8s.io/*` & `controlplane.cluster.x-k8s.io/*`) objects fetched
/// gracefully on demand (`F-23.5`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CapiRawSnapshot {
    pub detected: bool,
    pub clusters: Vec<serde_json::Value>,
    pub machine_deployments: Vec<serde_json::Value>,
    pub machine_sets: Vec<serde_json::Value>,
    pub machines: Vec<serde_json::Value>,
    pub cluster_classes: Vec<serde_json::Value>,
    pub kubeadm_control_planes: Vec<serde_json::Value>,
}

impl CapiRawSnapshot {
    /// Returns all fetched CAPI raw JSON objects concatenated in deterministic order.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.clusters.len()
                + self.machine_deployments.len()
                + self.machine_sets.len()
                + self.machines.len()
                + self.cluster_classes.len()
                + self.kubeadm_control_planes.len(),
        );
        out.extend(self.clusters.iter().cloned());
        out.extend(self.machine_deployments.iter().cloned());
        out.extend(self.machine_sets.iter().cloned());
        out.extend(self.machines.iter().cloned());
        out.extend(self.cluster_classes.iter().cloned());
        out.extend(self.kubeadm_control_planes.iter().cloned());
        out
    }
}

/// Returns `true` if `cluster.x-k8s.io` or `controlplane.cluster.x-k8s.io` CRDs are cached
/// in `discovery` (`F-23.5`).
#[must_use]
pub fn has_capi_crds(discovery: &DiscoveryCache) -> bool {
    discovery
        .list_kinds()
        .iter()
        .any(|k| k.group == "cluster.x-k8s.io" || k.group == "controlplane.cluster.x-k8s.io")
}

/// Raw snapshot of Velero (`velero.io/v1`) backup & restore resources (`F-21.4`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VeleroRawSnapshot {
    pub detected: bool,
    pub backups: Vec<serde_json::Value>,
    pub restores: Vec<serde_json::Value>,
    pub schedules: Vec<serde_json::Value>,
}

/// Gracefully probes and fetches Velero (`velero.io/v1`) resources (`F-21.4`).
/// Returns empty lists on `403`/`404`.
pub async fn fetch_velero_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<VeleroRawSnapshot, AppError> {
    const VERSIONS: &[&str] = &["v1"];
    let (backups, restores, schedules) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "velero.io",
            VERSIONS,
            "Backup",
            "backups",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "velero.io",
            VERSIONS,
            "Restore",
            "restores",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "velero.io",
            VERSIONS,
            "Schedule",
            "schedules",
            namespace,
        ),
    )?;
    let detected = !backups.is_empty() || !restores.is_empty() || !schedules.is_empty();
    Ok(VeleroRawSnapshot {
        detected,
        backups,
        restores,
        schedules,
    })
}

/// Raw snapshot of Flagger (`flagger.app/v1beta1`) progressive delivery resources (`F-21.4`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlaggerRawSnapshot {
    pub detected: bool,
    pub canaries: Vec<serde_json::Value>,
    pub metric_templates: Vec<serde_json::Value>,
}

/// Gracefully probes and fetches Flagger (`flagger.app/v1beta1`) resources (`F-21.4`).
/// Returns empty lists on `403`/`404`.
pub async fn fetch_flagger_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<FlaggerRawSnapshot, AppError> {
    const VERSIONS: &[&str] = &["v1beta1", "v1alpha3"];
    let (canaries, metric_templates) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "flagger.app",
            VERSIONS,
            "Canary",
            "canaries",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "flagger.app",
            VERSIONS,
            "MetricTemplate",
            "metrictemplates",
            namespace,
        ),
    )?;
    let detected = !canaries.is_empty() || !metric_templates.is_empty();
    Ok(FlaggerRawSnapshot {
        detected,
        canaries,
        metric_templates,
    })
}

/// Raw snapshot of AI/LLM workload CRDs (`InferencePool`, `LeaderWorkerSet`, `RayCluster`/`RayService`) (`F-22.1`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AiWorkloadRawSnapshot {
    pub detected: bool,
    pub inference_pools: Vec<serde_json::Value>,
    pub leader_worker_sets: Vec<serde_json::Value>,
    pub ray_clusters: Vec<serde_json::Value>,
    pub ray_services: Vec<serde_json::Value>,
}

/// Gracefully probes and fetches AI/LLM workload CRDs (`F-22.1`).
/// Returns empty lists on `403`/`404`.
pub async fn fetch_ai_workload_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<AiWorkloadRawSnapshot, AppError> {
    const INF_VERSIONS: &[&str] = &["v1alpha2", "v1"];
    const LWS_VERSIONS: &[&str] = &["v1", "v1beta1"];
    const RAY_VERSIONS: &[&str] = &["v1", "v1alpha1"];
    let (inference_pools, leader_worker_sets, ray_clusters, ray_services) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "inference.networking.x-k8s.io",
            INF_VERSIONS,
            "InferencePool",
            "inferencepools",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "leaderworkerset.x-k8s.io",
            LWS_VERSIONS,
            "LeaderWorkerSet",
            "leaderworkersets",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "ray.io",
            RAY_VERSIONS,
            "RayCluster",
            "rayclusters",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "ray.io",
            RAY_VERSIONS,
            "RayService",
            "rayservices",
            namespace,
        ),
    )?;
    let detected = !inference_pools.is_empty()
        || !leader_worker_sets.is_empty()
        || !ray_clusters.is_empty()
        || !ray_services.is_empty();
    Ok(AiWorkloadRawSnapshot {
        detected,
        inference_pools,
        leader_worker_sets,
        ray_clusters,
        ray_services,
    })
}

/// Gracefully probes and fetches Cluster API (`cluster.x-k8s.io/*`,
/// `controlplane.cluster.x-k8s.io/*`) resources (`F-23.5`). Returns empty lists on `403`/`404`.
pub async fn fetch_capi_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<CapiRawSnapshot, AppError> {
    const CAPI_VERSIONS: &[&str] = &["v1beta1", "v1beta2", "v1alpha4"];
    let (
        clusters,
        machine_deployments,
        machine_sets,
        machines,
        cluster_classes,
        kubeadm_control_planes,
    ) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "cluster.x-k8s.io",
            CAPI_VERSIONS,
            "Cluster",
            "clusters",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cluster.x-k8s.io",
            CAPI_VERSIONS,
            "MachineDeployment",
            "machinedeployments",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cluster.x-k8s.io",
            CAPI_VERSIONS,
            "MachineSet",
            "machinesets",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cluster.x-k8s.io",
            CAPI_VERSIONS,
            "Machine",
            "machines",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cluster.x-k8s.io",
            CAPI_VERSIONS,
            "ClusterClass",
            "clusterclasses",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "controlplane.cluster.x-k8s.io",
            CAPI_VERSIONS,
            "KubeadmControlPlane",
            "kubeadmcontrolplanes",
            namespace,
        ),
    )?;

    let detected = !clusters.is_empty()
        || !machine_deployments.is_empty()
        || !machine_sets.is_empty()
        || !machines.is_empty()
        || !cluster_classes.is_empty()
        || !kubeadm_control_planes.is_empty();

    Ok(CapiRawSnapshot {
        detected,
        clusters,
        machine_deployments,
        machine_sets,
        machines,
        cluster_classes,
        kubeadm_control_planes,
    })
}

/// Raw CI/CD pipeline resources fetched gracefully from Tekton (`tekton.dev/v1` fallback
/// `v1beta1`) and Argo Workflows (`argoproj.io/v1alpha1`) (`F-23.7`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PipelinesRawSnapshot {
    pub detected_tekton: bool,
    pub detected_argo: bool,
    pub tekton_pipelines: Vec<serde_json::Value>,
    pub tekton_pipeline_runs: Vec<serde_json::Value>,
    pub tekton_task_runs: Vec<serde_json::Value>,
    pub argo_workflows: Vec<serde_json::Value>,
    pub argo_cron_workflows: Vec<serde_json::Value>,
}

impl PipelinesRawSnapshot {
    /// Returns all fetched Tekton and Argo Workflows raw JSON objects concatenated.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.tekton_pipelines.len()
                + self.tekton_pipeline_runs.len()
                + self.tekton_task_runs.len()
                + self.argo_workflows.len()
                + self.argo_cron_workflows.len(),
        );
        out.extend(self.tekton_pipelines.iter().cloned());
        out.extend(self.tekton_pipeline_runs.iter().cloned());
        out.extend(self.tekton_task_runs.iter().cloned());
        out.extend(self.argo_workflows.iter().cloned());
        out.extend(self.argo_cron_workflows.iter().cloned());
        out
    }
}

/// Detects `(has_tekton_crds, has_argo_workflows_crds)` from cached discovery (`F-23.7`).
#[must_use]
pub fn detect_pipeline_crds(discovery: &DiscoveryCache) -> (bool, bool) {
    let kinds = discovery.list_kinds();
    let has_tekton = kinds.iter().any(|k| k.group == "tekton.dev");
    let has_argo = kinds.iter().any(|k| {
        k.group == "argoproj.io" && matches!(k.kind.as_str(), "Workflow" | "CronWorkflow")
    });
    (has_tekton, has_argo)
}

/// Gracefully probes and fetches Tekton (`tekton.dev/v1` fallback `v1beta1`) and Argo Workflows
/// (`argoproj.io/v1alpha1`) resources (`F-23.7`). Returns empty lists on `403`/`404`.
pub async fn fetch_pipeline_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<PipelinesRawSnapshot, AppError> {
    const TEKTON_VERSIONS: &[&str] = &["v1", "v1beta1"];
    let (
        tekton_pipelines,
        tekton_pipeline_runs,
        tekton_task_runs,
        argo_workflows,
        argo_cron_workflows,
    ) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "tekton.dev",
            TEKTON_VERSIONS,
            "Pipeline",
            "pipelines",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "tekton.dev",
            TEKTON_VERSIONS,
            "PipelineRun",
            "pipelineruns",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "tekton.dev",
            TEKTON_VERSIONS,
            "TaskRun",
            "taskruns",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            &["v1alpha1"],
            "Workflow",
            "workflows",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "argoproj.io",
            &["v1alpha1"],
            "CronWorkflow",
            "cronworkflows",
            namespace,
        ),
    )?;

    let detected_tekton = !tekton_pipelines.is_empty()
        || !tekton_pipeline_runs.is_empty()
        || !tekton_task_runs.is_empty();
    let detected_argo = !argo_workflows.is_empty() || !argo_cron_workflows.is_empty();

    Ok(PipelinesRawSnapshot {
        detected_tekton,
        detected_argo,
        tekton_pipelines,
        tekton_pipeline_runs,
        tekton_task_runs,
        argo_workflows,
        argo_cron_workflows,
    })
}

/// Runtime security sensor engine discovered on a DaemonSet pod (`F-23.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuntimeSecurityPodKind {
    Falco,
    Tetragon,
}

/// Discovered Falco or Tetragon DaemonSet pod eligible for JSON runtime log streaming (`F-23.8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeSecurityPodTarget {
    pub kind: RuntimeSecurityPodKind,
    pub namespace: String,
    pub pod_name: String,
    pub container_name: Option<String>,
}

/// Raw Tetragon `TracingPolicy` / `TracingPolicyNamespaced` CRDs and discovered Falco/Tetragon
/// pods (`F-23.8`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuntimeSecurityRawSnapshot {
    pub detected_tetragon: bool,
    pub detected_falco: bool,
    pub tracing_policies: Vec<serde_json::Value>,
    pub tracing_policies_namespaced: Vec<serde_json::Value>,
    pub pods: Vec<RuntimeSecurityPodTarget>,
}

impl RuntimeSecurityRawSnapshot {
    /// Returns all fetched Tetragon tracing policy JSON objects concatenated.
    #[must_use]
    pub fn all_policy_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::with_capacity(
            self.tracing_policies.len() + self.tracing_policies_namespaced.len(),
        );
        out.extend(self.tracing_policies.iter().cloned());
        out.extend(self.tracing_policies_namespaced.iter().cloned());
        out
    }
}

/// Returns `true` if `cilium.io` `TracingPolicy` / `TracingPolicyNamespaced` CRDs are cached
/// in `discovery` (`F-23.8`).
#[must_use]
pub fn has_tetragon_crds(discovery: &DiscoveryCache) -> bool {
    discovery.list_kinds().iter().any(|k| {
        k.group == "cilium.io"
            && matches!(k.kind.as_str(), "TracingPolicy" | "TracingPolicyNamespaced")
    })
}

/// Finds running Falco and Tetragon DaemonSet pods across the cluster using standard labels
/// (`app.kubernetes.io/name in (falco, tetragon)`, `app in (falco, tetragon)`, or
/// `k8s-app in (falco, tetragon)`) (`F-23.8`). Tolerates `403`/`404` gracefully.
pub async fn find_runtime_security_pods(
    client: &Client,
) -> Result<Vec<RuntimeSecurityPodTarget>, AppError> {
    let pods_api: Api<Pod> = Api::all(client.clone());
    let selectors = [
        "app.kubernetes.io/name in (falco,tetragon)",
        "app in (falco,tetragon)",
        "k8s-app in (falco,tetragon)",
    ];
    let lists = futures_util::future::try_join_all(selectors.iter().map(|selector| {
        let pods_api = pods_api.clone();
        async move {
            let lp = ListParams::default().labels(selector);
            match pods_api.list(&lp).await {
                Ok(l) => Ok(l.items),
                Err(kube::Error::Api(status)) if status.code == 403 || status.code == 404 => {
                    Ok(Vec::new())
                }
                Err(err) => Err(map_kube_error("list runtime security pods", &err)),
            }
        }
    }))
    .await?;

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut found: Vec<RuntimeSecurityPodTarget> = Vec::new();

    for items in lists {
        for pod in items {
            let Some(pod_name) = pod.metadata.name.clone().filter(|s| !s.is_empty()) else {
                continue;
            };
            let ns = pod
                .metadata
                .namespace
                .clone()
                .unwrap_or_else(|| "kube-system".to_owned());
            if !seen.insert((ns.clone(), pod_name.clone())) {
                continue;
            }
            let labels = pod.metadata.labels.as_ref();
            let app_label = labels.and_then(|l| {
                l.get("app.kubernetes.io/name")
                    .or_else(|| l.get("app"))
                    .or_else(|| l.get("k8s-app"))
            });
            let kind = if app_label.is_some_and(|v| v.eq_ignore_ascii_case("falco")) {
                RuntimeSecurityPodKind::Falco
            } else if app_label.is_some_and(|v| v.eq_ignore_ascii_case("tetragon")) {
                RuntimeSecurityPodKind::Tetragon
            } else {
                continue;
            };

            let container_name = pod.spec.as_ref().and_then(|spec| {
                let target_name = match kind {
                    RuntimeSecurityPodKind::Falco => "falco",
                    RuntimeSecurityPodKind::Tetragon => "export-stdout",
                };
                spec.containers
                    .iter()
                    .find(|c| c.name == target_name)
                    .or_else(|| {
                        if kind == RuntimeSecurityPodKind::Tetragon {
                            spec.containers.iter().find(|c| c.name == "tetragon")
                        } else {
                            None
                        }
                    })
                    .or_else(|| spec.containers.first())
                    .map(|c| c.name.clone())
            });

            found.push(RuntimeSecurityPodTarget {
                kind,
                namespace: ns,
                pod_name,
                container_name,
            });
        }
    }

    found.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.pod_name.cmp(&b.pod_name))
    });
    Ok(found)
}

/// Gracefully probes and fetches Tetragon `cilium.io/v1alpha1` `TracingPolicy` /
/// `TracingPolicyNamespaced` CRDs and discovers Falco/Tetragon DaemonSet pods (`F-23.8`).
pub async fn fetch_runtime_security_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<RuntimeSecurityRawSnapshot, AppError> {
    let (tracing_policies, tracing_policies_namespaced, pods) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "cilium.io",
            &["v1alpha1"],
            "TracingPolicy",
            "tracingpolicies",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cilium.io",
            &["v1alpha1"],
            "TracingPolicyNamespaced",
            "tracingpoliciesnamespaced",
            namespace,
        ),
        find_runtime_security_pods(client),
    )?;

    let detected_tetragon = !tracing_policies.is_empty()
        || !tracing_policies_namespaced.is_empty()
        || pods
            .iter()
            .any(|p| p.kind == RuntimeSecurityPodKind::Tetragon);
    let detected_falco = pods.iter().any(|p| p.kind == RuntimeSecurityPodKind::Falco);

    Ok(RuntimeSecurityRawSnapshot {
        detected_tetragon,
        detected_falco,
        tracing_policies,
        tracing_policies_namespaced,
        pods,
    })
}

/// Raw multi-cluster federation CRDs fetched gracefully from Karmada, Open Cluster Management
/// (OCM), and Rancher Fleet (`F-23.9`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FederationRawSnapshot {
    pub detected_karmada: bool,
    pub detected_ocm: bool,
    pub detected_fleet: bool,
    pub karmada_clusters: Vec<serde_json::Value>,
    pub karmada_propagation_policies: Vec<serde_json::Value>,
    pub karmada_cluster_propagation_policies: Vec<serde_json::Value>,
    pub karmada_resource_bindings: Vec<serde_json::Value>,
    pub karmada_cluster_resource_bindings: Vec<serde_json::Value>,
    pub ocm_managed_clusters: Vec<serde_json::Value>,
    pub ocm_placements: Vec<serde_json::Value>,
    pub ocm_placement_decisions: Vec<serde_json::Value>,
    pub ocm_manifest_works: Vec<serde_json::Value>,
    pub fleet_git_repos: Vec<serde_json::Value>,
    pub fleet_bundles: Vec<serde_json::Value>,
    pub fleet_bundle_deployments: Vec<serde_json::Value>,
    pub fleet_clusters: Vec<serde_json::Value>,
}

impl FederationRawSnapshot {
    /// Returns all fetched Karmada, OCM, and Rancher Fleet raw JSON objects concatenated.
    #[must_use]
    pub fn all_objects(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        out.extend(self.karmada_clusters.iter().cloned());
        out.extend(self.karmada_propagation_policies.iter().cloned());
        out.extend(self.karmada_cluster_propagation_policies.iter().cloned());
        out.extend(self.karmada_resource_bindings.iter().cloned());
        out.extend(self.karmada_cluster_resource_bindings.iter().cloned());
        out.extend(self.ocm_managed_clusters.iter().cloned());
        out.extend(self.ocm_placements.iter().cloned());
        out.extend(self.ocm_placement_decisions.iter().cloned());
        out.extend(self.ocm_manifest_works.iter().cloned());
        out.extend(self.fleet_git_repos.iter().cloned());
        out.extend(self.fleet_bundles.iter().cloned());
        out.extend(self.fleet_bundle_deployments.iter().cloned());
        out.extend(self.fleet_clusters.iter().cloned());
        out
    }
}

/// Returns `true` if Karmada, OCM, or Rancher Fleet federation CRDs are cached in `discovery`
/// (`F-23.9`).
#[must_use]
pub fn has_federation_crds(discovery: &DiscoveryCache) -> bool {
    discovery.list_kinds().iter().any(|k| {
        matches!(
            k.group.as_str(),
            "cluster.karmada.io"
                | "policy.karmada.io"
                | "work.karmada.io"
                | "cluster.open-cluster-management.io"
                | "work.open-cluster-management.io"
                | "fleet.cattle.io"
        )
    })
}

/// Gracefully probes and fetches Karmada (`cluster.karmada.io/v1alpha1`,
/// `policy.karmada.io/v1alpha1`, `work.karmada.io/v1alpha2`), Open Cluster Management
/// (`cluster.open-cluster-management.io/v1`/`v1beta1`, `work.open-cluster-management.io/v1`),
/// and Rancher Fleet (`fleet.cattle.io/v1alpha1`) CRDs (`F-23.9`). Returns empty lists on `403`/`404`.
pub async fn fetch_federation_resources(
    client: &Client,
    namespace: Option<&str>,
) -> Result<FederationRawSnapshot, AppError> {
    let (
        karmada_clusters,
        karmada_propagation_policies,
        karmada_cluster_propagation_policies,
        karmada_resource_bindings,
        karmada_cluster_resource_bindings,
        ocm_managed_clusters,
        ocm_placements,
        ocm_placement_decisions,
        ocm_manifest_works,
        fleet_git_repos,
        fleet_bundles,
        fleet_bundle_deployments,
        fleet_clusters,
    ) = tokio::try_join!(
        list_optional_resource_with_version_fallback(
            client,
            "cluster.karmada.io",
            &["v1alpha1"],
            "Cluster",
            "clusters",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "policy.karmada.io",
            &["v1alpha1"],
            "PropagationPolicy",
            "propagationpolicies",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "policy.karmada.io",
            &["v1alpha1"],
            "ClusterPropagationPolicy",
            "clusterpropagationpolicies",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "work.karmada.io",
            &["v1alpha2"],
            "ResourceBinding",
            "resourcebindings",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "work.karmada.io",
            &["v1alpha2"],
            "ClusterResourceBinding",
            "clusterresourcebindings",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cluster.open-cluster-management.io",
            &["v1"],
            "ManagedCluster",
            "managedclusters",
            None,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cluster.open-cluster-management.io",
            &["v1beta1"],
            "Placement",
            "placements",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "cluster.open-cluster-management.io",
            &["v1beta1"],
            "PlacementDecision",
            "placementdecisions",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "work.open-cluster-management.io",
            &["v1"],
            "ManifestWork",
            "manifestworks",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "fleet.cattle.io",
            &["v1alpha1"],
            "GitRepo",
            "gitrepos",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "fleet.cattle.io",
            &["v1alpha1"],
            "Bundle",
            "bundles",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "fleet.cattle.io",
            &["v1alpha1"],
            "BundleDeployment",
            "bundledeployments",
            namespace,
        ),
        list_optional_resource_with_version_fallback(
            client,
            "fleet.cattle.io",
            &["v1alpha1"],
            "Cluster",
            "clusters",
            namespace,
        ),
    )?;

    let detected_karmada = !karmada_clusters.is_empty()
        || !karmada_propagation_policies.is_empty()
        || !karmada_cluster_propagation_policies.is_empty()
        || !karmada_resource_bindings.is_empty()
        || !karmada_cluster_resource_bindings.is_empty();
    let detected_ocm = !ocm_managed_clusters.is_empty()
        || !ocm_placements.is_empty()
        || !ocm_placement_decisions.is_empty()
        || !ocm_manifest_works.is_empty();
    let detected_fleet = !fleet_git_repos.is_empty()
        || !fleet_bundles.is_empty()
        || !fleet_bundle_deployments.is_empty()
        || !fleet_clusters.is_empty();

    Ok(FederationRawSnapshot {
        detected_karmada,
        detected_ocm,
        detected_fleet,
        karmada_clusters,
        karmada_propagation_policies,
        karmada_cluster_propagation_policies,
        karmada_resource_bindings,
        karmada_cluster_resource_bindings,
        ocm_managed_clusters,
        ocm_placements,
        ocm_placement_decisions,
        ocm_manifest_works,
        fleet_git_repos,
        fleet_bundles,
        fleet_bundle_deployments,
        fleet_clusters,
    })
}

/// Best-effort fetches `CustomResourceDefinition` objects using paginated `limit=50` requests
/// to extract `additionalPrinterColumns` and served-version deprecation hints. Returns empty maps
/// if CRDs are forbidden (`403`) or absent.
async fn fetch_crd_metadata(
    client: &Client,
    discovery: &Discovery,
) -> (
    BTreeMap<String, Vec<PrinterColumnSpec>>,
    BTreeMap<String, String>,
) {
    const CRD_PAGE_LIMIT: u32 = 500;
    const MAX_CRD_PAGES: usize = 100;

    let crd_gvk = GroupVersionKind::gvk("apiextensions.k8s.io", "v1", "CustomResourceDefinition");
    let Some((crd_ar, caps)) = discovery.resolve_gvk(&crd_gvk) else {
        return (BTreeMap::new(), BTreeMap::new());
    };
    if !caps.supports_operation(verbs::LIST) {
        return (BTreeMap::new(), BTreeMap::new());
    }

    let api: Api<DynamicObject> = Api::all_with(client.clone(), &crd_ar);
    let mut by_gvk = BTreeMap::new();
    let mut warnings_by_gvk = BTreeMap::new();
    let mut continue_token: Option<String> = None;
    let mut seen_tokens: HashSet<String> = HashSet::new();

    for _ in 0..MAX_CRD_PAGES {
        let mut lp = ListParams::default().limit(CRD_PAGE_LIMIT);
        if let Some(ref tok) = continue_token {
            lp = lp.continue_token(tok);
        }
        let Ok(list) = api.list(&lp).await else {
            break;
        };
        for crd in list.items {
            extract_printer_columns_from_crd(&crd.data, &mut by_gvk);
            extract_deprecation_warnings_from_crd(&crd.data, &mut warnings_by_gvk);
        }
        match list.metadata.continue_.filter(|t| !t.is_empty()) {
            Some(next) => {
                if !seen_tokens.insert(next.clone()) {
                    tracing::debug!("repeated continue token during CRD metadata fetch; stopping");
                    break;
                }
                continue_token = Some(next);
            }
            None => break,
        }
    }
    (by_gvk, warnings_by_gvk)
}

/// Parses `spec.versions[*].deprecated` / `deprecationWarning` hints from a CRD JSON document into
/// `warnings_by_gvk` (keyed by `"group/version/kind"`).
pub fn extract_deprecation_warnings_from_crd(
    crd_data: &serde_json::Value,
    warnings_by_gvk: &mut BTreeMap<String, String>,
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
        let deprecated = ver
            .get("deprecated")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let warning = ver
            .get("deprecationWarning")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if deprecated || warning.is_some() {
            let key = format!("{group}/{version_name}/{kind}");
            let msg = warning
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{key} is deprecated"));
            warnings_by_gvk.insert(key, msg);
        }
    }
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
            // Sort `priority == 0` columns first (stable sort preserves author order within priority tiers).
            specs.sort_by_key(|c| c.priority);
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

    const SWEEP_PAGE_LIMIT: u32 = 500;
    const MAX_SWEEP_PAGES: usize = 200;
    let sem = Arc::new(Semaphore::new(MAX_SWEEP_CONCURRENCY));
    let collected = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let truncated_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut join_set = tokio::task::JoinSet::new();

    for res in candidates {
        let permit_sem = Arc::clone(&sem);
        let collected_ref = Arc::clone(&collected);
        let truncated_ref = Arc::clone(&truncated_flag);
        let client = client.clone();
        let cid = cluster_id.clone();
        let ns_owned = ns_scope.map(str::to_owned);
        let label_selector = filter.label_selector.clone();

        join_set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return Vec::new();
            };
            if collected_ref.load(std::sync::atomic::Ordering::Relaxed) >= cap {
                truncated_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                return Vec::new();
            }
            let api: Api<DynamicObject> = match (&ns_owned, res.kind_ref.namespaced) {
                (Some(ns), true) => Api::namespaced_with(client, ns, &res.api_resource),
                _ => Api::all_with(client, &res.api_resource),
            };
            let mut batch = Vec::new();
            let mut continue_token: Option<String> = None;
            let mut seen_tokens: HashSet<String> = HashSet::new();
            let mut pages: usize = 0;
            loop {
                if collected_ref.load(std::sync::atomic::Ordering::Relaxed) >= cap {
                    truncated_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
                let mut lp = ListParams::default().limit(SWEEP_PAGE_LIMIT);
                if let Some(ref sel) = label_selector
                    && !sel.trim().is_empty()
                {
                    lp = lp.labels(sel.trim());
                }
                if let Some(ref tok) = continue_token {
                    lp = lp.continue_token(tok);
                }
                match api.list(&lp).await {
                    Ok(list) => {
                        let next_tok = list.metadata.continue_.filter(|t| !t.is_empty());
                        let mut matched_this_page = 0usize;
                        for obj in list.items {
                            let rec = project_dynamic_object(
                                &cid,
                                &res.kind_ref,
                                &obj,
                                &res.printer_columns,
                            );
                            if cutoff_epoch_ms
                                .is_none_or(|cutoff| rec.created_at_epoch_ms >= cutoff)
                            {
                                batch.push(rec);
                                matched_this_page += 1;
                            }
                        }
                        if matched_this_page > 0 {
                            collected_ref
                                .fetch_add(matched_this_page, std::sync::atomic::Ordering::Relaxed);
                        }
                        match next_tok {
                            Some(tok) => {
                                pages += 1;
                                if pages >= MAX_SWEEP_PAGES || !seen_tokens.insert(tok.clone()) {
                                    truncated_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                                    tracing::debug!(
                                        kind = %res.kind_ref.canonical_key(),
                                        pages,
                                        "continue token cycle or page ceiling hit during :all sweep; marking truncated"
                                    );
                                    break;
                                }
                                continue_token = Some(tok);
                            }
                            None => break,
                        }
                    }
                    Err(kube::Error::Api(status)) if status.code == 410 => {
                        // Expired `continue_token` mid-sweep means remaining pages were skipped.
                        truncated_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                        tracing::debug!(
                            kind = %res.kind_ref.canonical_key(),
                            "continue token expired (410) during :all sweep; marking truncated"
                        );
                        break;
                    }
                    Err(kube::Error::Api(status))
                        if matches!(status.code, 403 | 404 | 405 | 422) =>
                    {
                        break;
                    }
                    Err(err) => {
                        tracing::debug!(
                            kind = %res.kind_ref.canonical_key(),
                            error = %err,
                            "skipping kind during :all sweep"
                        );
                        break;
                    }
                }
            }
            batch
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
    truncated |= truncated_flag.load(std::sync::atomic::Ordering::Relaxed);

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

    #[test]
    fn dom27_resolve_api_version_kind_honors_non_preferred_served_crd_version() {
        let cache = DiscoveryCache::new();
        let make_widget = |ver: &str| {
            let gvk = GroupVersionKind::gvk("example.io", ver, "Widget");
            let ar = ApiResource::from_gvk_with_plural(&gvk, "widgets");
            let caps = ApiCapabilities {
                scope: Scope::Namespaced,
                subresources: Vec::new(),
                operations: vec![verbs::GET.to_owned(), verbs::LIST.to_owned()],
            };
            let kind_ref = api_resource_to_kind_ref(&ar, &caps);
            DiscoveredResource {
                kind_ref,
                api_resource: ar,
                capabilities: caps,
                printer_columns: Vec::new(),
            }
        };

        cache.register_resource(make_widget("v1"), true);
        cache.register_resource(make_widget("v1beta1"), false);

        // Preferred list should not duplicate the CRD across versions.
        assert_eq!(cache.list_kinds().len(), 1);
        assert_eq!(cache.list_kinds()[0].version, "v1");

        // Exact served version lookup preserves `v1beta1`.
        let v1beta1 = cache
            .resolve_api_version_kind("example.io/v1beta1", "Widget")
            .expect("v1beta1 must resolve");
        assert_eq!(v1beta1.api_resource.version, "v1beta1");

        let v1 = cache
            .resolve_api_version_kind("example.io/v1", "Widget")
            .expect("v1 must resolve");
        assert_eq!(v1.api_resource.version, "v1");
    }

    #[test]
    fn redact_argocd_settings_secret_strips_credentials_and_preserves_metadata() {
        use k8s_openapi::ByteString;
        use kube::api::ObjectMeta;

        let mut data = BTreeMap::new();
        data.insert(
            "url".to_owned(),
            ByteString(b"https://github.com/org/repo".to_vec()),
        );
        data.insert("name".to_owned(), ByteString(b"prod-cluster".to_vec()));
        data.insert(
            "server".to_owned(),
            ByteString(b"https://k8s.example.com".to_vec()),
        );
        data.insert("type".to_owned(), ByteString(b"git".to_vec()));
        data.insert(
            "password".to_owned(),
            ByteString(b"super-secret-pw".to_vec()),
        );
        data.insert(
            "sshPrivateKey".to_owned(),
            ByteString(b"BEGIN RSA PRIVATE KEY".to_vec()),
        );
        data.insert(
            "tlsClientCertKey".to_owned(),
            ByteString(b"tls-key-bytes".to_vec()),
        );
        data.insert(
            "githubAppPrivateKey".to_owned(),
            ByteString(b"gh-app-key".to_vec()),
        );
        data.insert(
            "config".to_owned(),
            ByteString(br#"{"bearerToken":"tok"}"#.to_vec()),
        );

        let mut annotations = BTreeMap::new();
        annotations.insert(
            "kubectl.kubernetes.io/last-applied-configuration".to_owned(),
            r#"{"data":{"password":"secret"}}"#.to_owned(),
        );
        annotations.insert("argocd.argoproj.io/note".to_owned(), "keep-me".to_owned());

        let sec = Secret {
            metadata: ObjectMeta {
                name: Some("repo-1".to_owned()),
                namespace: Some("argocd".to_owned()),
                annotations: Some(annotations),
                ..ObjectMeta::default()
            },
            data: Some(data),
            ..Secret::default()
        };

        let val = redact_argocd_settings_secret(sec).unwrap();
        let data_obj = val
            .get("data")
            .and_then(serde_json::Value::as_object)
            .unwrap();
        assert!(data_obj.contains_key("url"));
        assert!(data_obj.contains_key("name"));
        assert!(data_obj.contains_key("server"));
        assert!(data_obj.contains_key("type"));
        for forbidden in [
            "password",
            "sshPrivateKey",
            "tlsClientCertKey",
            "githubAppPrivateKey",
            "config",
        ] {
            assert!(!data_obj.contains_key(forbidden), "must strip {forbidden}");
        }
        assert_eq!(
            val.pointer("/metadata/annotations/kubectl.kubernetes.io~1last-applied-configuration")
                .and_then(serde_json::Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            val.pointer("/metadata/annotations/argocd.argoproj.io~1note")
                .and_then(serde_json::Value::as_str),
            Some("keep-me")
        );
    }

    #[tokio::test]
    async fn dom03_discovery_403_seeds_builtin_fallback_table() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        server.set_path_status_override("/api", Some(403));
        server.set_path_status_override("/apis", Some(403));
        let client = server.kube_client().unwrap();

        let cache = DiscoveryCache::new();
        let kinds = cache
            .refresh(&client)
            .await
            .expect("403 discovery must fall back to built-in table instead of failing");
        assert!(cache.used_fallback());
        assert!(kinds.iter().any(|k| k.kind == "Pod" && k.group.is_empty()));
        assert!(
            kinds
                .iter()
                .any(|k| k.kind == "Deployment" && k.group == "apps")
        );
        assert!(
            kinds
                .iter()
                .any(|k| k.kind == "NetworkPolicy" && k.group == "networking.k8s.io")
        );
        server.shutdown();
    }

    #[test]
    fn merge_pinned_gvks_registers_custom_crds_without_overwriting_existing() {
        let cache = DiscoveryCache::new();
        cache.seed_builtin_fallback();
        let before_count = cache.list_kinds().len();

        let custom = ResourceKindRef {
            group: "example.io".to_owned(),
            version: "v1".to_owned(),
            kind: "Widget".to_owned(),
            plural: "widgets".to_owned(),
            short_names: Vec::new(),
            namespaced: true,
            category: ResourceCategory::Custom,
        };
        let duplicate_pod = ResourceKindRef {
            group: String::new(),
            version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            plural: "pods".to_owned(),
            short_names: Vec::new(),
            namespaced: true,
            category: ResourceCategory::Workloads,
        };
        cache.merge_pinned_gvks(&[custom.clone(), duplicate_pod]);

        assert_eq!(cache.list_kinds().len(), before_count + 1);
        let resolved = cache.resolve_kind(&custom).expect("widget should resolve");
        assert_eq!(resolved.api_resource.plural, "widgets");
        assert_eq!(resolved.api_resource.api_version, "example.io/v1");
    }

    #[tokio::test]
    async fn discovery_connect_failure_surfaces_root_cause_and_skips_legacy_retry() {
        // Bind and immediately drop a loopback TCP listener to guarantee deterministic
        // connection-refused errors without touching the network.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);

        let uri: http::Uri = format!("http://127.0.0.1:{port}")
            .parse()
            .expect("valid uri");
        let cfg = kube::Config::new(uri);
        let client = Client::try_from(cfg).expect("build kube client");

        let cache = DiscoveryCache::new();
        let err = cache
            .refresh(&client)
            .await
            .expect_err("unreachable endpoint must fail discovery");
        assert_eq!(err.kind, ErrorKind::Network);
        assert!(
            err.message.contains("API discovery:"),
            "unexpected message: {}",
            err.message
        );
        // Must surface underlying OS/TCP cause instead of opaque `client error (Connect)` alone.
        assert!(
            err.message.len() > "API discovery: client error (Connect)".len(),
            "expected underlying cause chain in message, got: {}",
            err.message
        );
        let detail = err.detail.as_deref().unwrap_or_default();
        assert!(
            detail.contains("Hint:"),
            "expected troubleshooting hint in detail, got: {detail}"
        );
    }

    #[test]
    fn should_fallback_to_legacy_discovery_skips_transport_auth_and_forbidden() {
        let net_err = kube::Error::Service(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )));
        let mapped_net = map_kube_error("API discovery", &net_err);
        assert!(!should_fallback_to_legacy_discovery(&net_err, &mapped_net));

        let serde_err = kube::Error::SerdeError(
            serde_json::from_str::<serde_json::Value>("not-json").unwrap_err(),
        );
        let mapped_serde = map_kube_error("API discovery", &serde_err);
        assert!(should_fallback_to_legacy_discovery(
            &serde_err,
            &mapped_serde
        ));
    }

    #[tokio::test]
    async fn discovery_retries_once_on_transient_drop_during_aggregated_discovery() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                drop(stream.read(&mut req_buf).await);
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&req_buf);
                if n == 0 {
                    // Simulate proxy / API server dropping the first aggregated discovery stream.
                    drop(stream);
                    continue;
                }
                let body = if req.starts_with("GET /api ") || req.starts_with("GET /api?") {
                    r#"{"kind":"APIGroupDiscoveryList","apiVersion":"apidiscovery.k8s.io/v2","metadata":{},"items":[{"metadata":{"name":""},"versions":[{"version":"v1","freshness":"Current","resources":[{"resource":"pods","responseKind":{"group":"","version":"v1","kind":"Pod"},"scope":"Namespaced","singularResource":"pod","verbs":["get","list","watch"]}]}]}]}"#
                } else if req.starts_with("GET /apis ") || req.starts_with("GET /apis?") {
                    r#"{"kind":"APIGroupDiscoveryList","apiVersion":"apidiscovery.k8s.io/v2","metadata":{},"items":[]}"#
                } else {
                    r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#
                };
                let status_line = if req.starts_with("GET /api ")
                    || req.starts_with("GET /api?")
                    || req.starts_with("GET /apis ")
                    || req.starts_with("GET /apis?")
                {
                    "HTTP/1.1 200 OK"
                } else {
                    "HTTP/1.1 404 Not Found"
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(resp.as_bytes()).await);
                drop(stream.flush().await);
            }
        });

        let uri: http::Uri = format!("http://{addr}").parse().unwrap();
        let cfg = kube::Config::new(uri);
        let client = Client::try_from(cfg).unwrap();
        let cache = DiscoveryCache::new();
        let kinds = cache
            .refresh(&client)
            .await
            .expect("discovery should recover after one transient stream drop");
        assert!(kinds.iter().any(|k| k.kind == "Pod"));
        assert!(attempts.load(Ordering::SeqCst) >= 2);
        srv.abort();
    }

    #[tokio::test]
    async fn sweep_all_resources_sets_truncated_on_cap_skip_and_410_continue() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                drop(stream.read(&mut req_buf).await);
                let req = String::from_utf8_lossy(&req_buf);
                let (status, body) = if req.contains("continue=expired-tok") {
                    (
                        "HTTP/1.1 410 Gone",
                        r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Expired","code":410}"#,
                    )
                } else if req.starts_with("GET /api/v1/pods") {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1","continue":"expired-tok"},"items":[{"metadata":{"name":"p1","namespace":"default","uid":"u1"}}]}"#,
                    )
                } else {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"apiVersion":"v1","kind":"ConfigMapList","metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"cm1","namespace":"default","uid":"u2"}}]}"#,
                    )
                };
                let resp = format!(
                    "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(resp.as_bytes()).await);
                drop(stream.flush().await);
            }
        });

        let client =
            Client::try_from(kube::Config::new(format!("http://{addr}").parse().unwrap())).unwrap();
        let cache = DiscoveryCache::new();
        cache.seed_builtin_fallback();

        // 1. Expired continue token (410) mid-sweep must set `truncated = true`.
        let filter = clustivo_types::SweepAllFilter::default();
        let cid = ClusterId::from("c-sweep");
        let res_410 = sweep_all_resources(&client, &cid, &cache, &filter, 100)
            .await
            .unwrap();
        assert!(
            res_410.truncated,
            "410 expired continue token must mark truncated"
        );

        // 2. Exact cap match when additional kinds exist must still mark `truncated = true`.
        let res_cap = sweep_all_resources(&client, &cid, &cache, &filter, 1)
            .await
            .unwrap();
        assert_eq!(res_cap.records.len(), 1);
        assert!(
            res_cap.truncated,
            "cap hit with remaining kinds/pages must mark truncated"
        );
        srv.abort();
    }

    #[test]
    fn extracts_crd_deprecation_warnings_without_dropping_printer_columns() {
        let crd = serde_json::json!({
            "spec": {
                "group": "example.io",
                "names": { "kind": "Widget" },
                "versions": [
                    {
                        "name": "v1alpha1",
                        "deprecated": true,
                        "deprecationWarning": "example.io/v1alpha1 Widget is deprecated; use v1",
                        "additionalPrinterColumns": [
                            { "name": "Ready", "type": "string", "jsonPath": ".status.ready" }
                        ]
                    },
                    {
                        "name": "v1beta1",
                        "deprecated": true
                    },
                    {
                        "name": "v1",
                        "deprecated": false
                    }
                ]
            }
        });
        let mut cols = BTreeMap::new();
        let mut warnings = BTreeMap::new();
        extract_printer_columns_from_crd(&crd, &mut cols);
        extract_deprecation_warnings_from_crd(&crd, &mut warnings);

        assert_eq!(
            cols.get("example.io/v1alpha1/Widget").map(Vec::len),
            Some(1)
        );
        assert_eq!(
            warnings
                .get("example.io/v1alpha1/Widget")
                .map(String::as_str),
            Some("example.io/v1alpha1 Widget is deprecated; use v1")
        );
        assert_eq!(
            warnings
                .get("example.io/v1beta1/Widget")
                .map(String::as_str),
            Some("example.io/v1beta1/Widget is deprecated")
        );
        assert!(!warnings.contains_key("example.io/v1/Widget"));
    }
}

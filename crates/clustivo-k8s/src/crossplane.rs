//! Crossplane CRD auto-detection, dynamic XRD -> XR / Claim / Composition / Function /
//! Provider / ProviderConfig / Managed Resource discovery, and SafetyGuard-invoked
//! annotation patch helpers (`:crossplane`).
//!
//! Strictly read-only by default. Any write/patch helper in this module MUST ONLY be invoked
//! from `clustivo-core` after `SafetyGuard` has verified read-only locks and Production gates.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{AppError, CrossplaneMutationAction, ErrorKind, ObjectKey, ResourceKindRef};
use kube::Client;
use kube::api::{
    Api, ApiResource, DynamicObject, GroupVersionKind, ListParams, Patch, PatchParams,
};
use serde_json::{Value, json};

use crate::discovery::DiscoveryCache;
use crate::error::map_kube_error;

/// Core Crossplane API extensions group (`CompositeResourceDefinition`, `Composition`).
pub const CROSSPLANE_APIEXTENSIONS_GROUP: &str = "apiextensions.crossplane.io";
/// Core Crossplane package manager group (`Provider`, `Function`, `Configuration`).
pub const CROSSPLANE_PKG_GROUP: &str = "pkg.crossplane.io";
/// Crossplane pause annotation key.
pub const CROSSPLANE_PAUSED_ANNOTATION: &str = "crossplane.io/paused";
/// Non-destructive reconcile trigger annotation key.
pub const CLUSTIVO_RECONCILE_ANNOTATION: &str = "clustivo.io/reconcile-requested-at";

/// Dynamically extracted XR & Claim GVK metadata parsed from a `CompositeResourceDefinition`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrdDynamicGvk {
    pub xrd_name: String,
    pub group: String,
    pub version: String,
    pub xr_kind: String,
    pub xr_plural: String,
    pub claim_kind: Option<String>,
    pub claim_plural: Option<String>,
}

/// Raw JSON snapshot of all discovered Crossplane resources for pure analysis in
/// `clustivo-analysis::crossplane`.
#[derive(Clone, Debug, Default)]
pub struct CrossplaneRawSnapshot {
    pub installed: bool,
    pub xrds: Vec<Value>,
    pub compositions: Vec<Value>,
    pub providers: Vec<Value>,
    pub functions: Vec<Value>,
    pub provider_configs: Vec<Value>,
    pub claims: Vec<Value>,
    pub xrs: Vec<Value>,
    pub managed_resources: Vec<Value>,
    pub events: Vec<Value>,
}

/// Returns `true` when any Crossplane core CRD (`apiextensions.crossplane.io` or
/// `pkg.crossplane.io`) is present in `discovered_kinds`.
#[must_use]
pub fn detect_crossplane_crds(discovered_kinds: &[ResourceKindRef]) -> bool {
    discovered_kinds.iter().any(|k| {
        let g = k.group.trim().to_ascii_lowercase();
        g == CROSSPLANE_APIEXTENSIONS_GROUP
            || g == CROSSPLANE_PKG_GROUP
            || g.ends_with(".crossplane.io")
    })
}

/// Parses dynamic XR and Claim GVKs from raw `CompositeResourceDefinition` JSON objects.
#[must_use]
pub fn extract_xrd_dynamic_gvks(xrds: &[Value]) -> Vec<XrdDynamicGvk> {
    let mut out = Vec::new();
    for xrd in xrds {
        let Some(spec) = xrd.get("spec") else {
            continue;
        };
        let xrd_name = xrd
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let Some(group) = spec.get("group").and_then(Value::as_str) else {
            continue;
        };
        let Some(xr_kind) = spec.pointer("/names/kind").and_then(Value::as_str) else {
            continue;
        };
        let xr_plural = spec
            .pointer("/names/plural")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}s", xr_kind.to_ascii_lowercase()));

        let claim_kind = spec
            .pointer("/claimNames/kind")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let claim_plural = spec
            .pointer("/claimNames/plural")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                claim_kind
                    .as_ref()
                    .map(|k| format!("{}s", k.to_ascii_lowercase()))
            });

        // Pick referenceable+served version first, then any served version, then first version.
        let version = spec
            .get("versions")
            .and_then(Value::as_array)
            .and_then(|vers| {
                vers.iter()
                    .find(|v| {
                        v.get("referenceable").and_then(Value::as_bool) == Some(true)
                            && v.get("served").and_then(Value::as_bool) != Some(false)
                    })
                    .or_else(|| {
                        vers.iter()
                            .find(|v| v.get("served").and_then(Value::as_bool) != Some(false))
                    })
                    .or_else(|| vers.first())
            })
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("v1alpha1")
            .to_owned();

        out.push(XrdDynamicGvk {
            xrd_name,
            group: group.to_owned(),
            version,
            xr_kind: xr_kind.to_owned(),
            xr_plural,
            claim_kind,
            claim_plural,
        });
    }
    out
}

/// Extracts `(api_version, kind, name, namespace)` tuples referenced in XR `spec.resourceRefs[]`.
#[must_use]
pub fn extract_xr_resource_refs(xrs: &[Value]) -> Vec<(String, String, String, Option<String>)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for xr in xrs {
        let Some(refs) = xr.pointer("/spec/resourceRefs").and_then(Value::as_array) else {
            continue;
        };
        for r in refs {
            let Some(api_version) = r.get("apiVersion").and_then(Value::as_str) else {
                continue;
            };
            let Some(kind) = r.get("kind").and_then(Value::as_str) else {
                continue;
            };
            let Some(name) = r.get("name").and_then(Value::as_str) else {
                continue;
            };
            let ns = r
                .get("namespace")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let tuple = (api_version.to_owned(), kind.to_owned(), name.to_owned(), ns);
            if seen.insert(tuple.clone()) {
                out.push(tuple);
            }
        }
    }
    out
}

/// Lists all Crossplane control-plane & dynamic resources in read-only mode.
///
/// Gracefully tolerates `404 Not Found` and `403 Forbidden` per-kind so partial-RBAC clusters
/// still render every Crossplane layer the caller can read.
pub async fn fetch_crossplane_resources(
    client: &Client,
    discovery: Option<&DiscoveryCache>,
    namespace: Option<&str>,
) -> Result<CrossplaneRawSnapshot, AppError> {
    let discovered = discovery
        .map(DiscoveryCache::list_kinds)
        .unwrap_or_default();
    let mut snap = CrossplaneRawSnapshot {
        installed: detect_crossplane_crds(&discovered),
        ..Default::default()
    };

    const CORE_VERS: &[&str] = &["v1", "v2", "v1beta1", "v1alpha1"];

    let (xrds, compositions, providers, functions) = tokio::try_join!(
        list_optional_versioned(
            client,
            CROSSPLANE_APIEXTENSIONS_GROUP,
            CORE_VERS,
            "CompositeResourceDefinition",
            "compositeresourcedefinitions",
            None,
        ),
        list_optional_versioned(
            client,
            CROSSPLANE_APIEXTENSIONS_GROUP,
            CORE_VERS,
            "Composition",
            "compositions",
            None,
        ),
        list_optional_versioned(
            client,
            CROSSPLANE_PKG_GROUP,
            CORE_VERS,
            "Provider",
            "providers",
            None,
        ),
        list_optional_versioned(
            client,
            CROSSPLANE_PKG_GROUP,
            CORE_VERS,
            "Function",
            "functions",
            None,
        ),
    )?;

    if !xrds.is_empty()
        || !compositions.is_empty()
        || !providers.is_empty()
        || !functions.is_empty()
    {
        snap.installed = true;
    }

    let dynamic_gvks = extract_xrd_dynamic_gvks(&xrds);
    snap.xrds = xrds;
    snap.compositions = compositions;
    snap.providers = providers;
    snap.functions = functions;

    // Dynamically list XRs and Claims defined by discovered XRDs.
    for gvk in &dynamic_gvks {
        let xr_items = list_optional_single(
            client,
            &gvk.group,
            &gvk.version,
            &gvk.xr_kind,
            &gvk.xr_plural,
            None,
            None,
        )
        .await?;
        snap.xrs.extend(xr_items);

        if let (Some(claim_kind), Some(claim_plural)) = (&gvk.claim_kind, &gvk.claim_plural) {
            let claim_items = list_optional_single(
                client,
                &gvk.group,
                &gvk.version,
                claim_kind,
                claim_plural,
                namespace,
                None,
            )
            .await?;
            snap.claims.extend(claim_items);
        }
    }

    // Discover ProviderConfigs and Managed Resources referenced by XRs or managed-resource groups.
    let mut provider_config_targets: BTreeMap<(String, String), (String, String, bool)> =
        BTreeMap::new();
    let mut managed_gvk_targets: BTreeMap<(String, String, String), (String, bool)> =
        BTreeMap::new();

    if let Some(cache) = discovery {
        for res in cache.list_discovered_resources() {
            let rk = &res.kind_ref;
            if rk.kind == "ProviderConfig" {
                provider_config_targets
                    .entry((rk.group.clone(), rk.kind.clone()))
                    .or_insert_with(|| (rk.version.clone(), rk.plural.clone(), rk.namespaced));
            }
        }
    }

    // Add exact GVKs from XR spec.resourceRefs[] so we never miss any composed Managed Resource.
    for (api_version, kind, _name, _ns) in extract_xr_resource_refs(&snap.xrs) {
        let (group, version) = split_api_version(&api_version);
        if let Some(cache) = discovery
            && let Some(res) = cache.resolve_api_version_kind(&api_version, &kind)
        {
            managed_gvk_targets
                .entry((group, version, kind))
                .or_insert_with(|| (res.kind_ref.plural.clone(), res.kind_ref.namespaced));
        } else {
            let plural = format!("{}s", kind.to_ascii_lowercase());
            managed_gvk_targets
                .entry((group, version, kind))
                .or_insert((plural, false));
        }
    }

    // Also probe discovered Upbound / Crossplane provider managed-resource kinds with
    // `crossplane.io/composite` label selector to surface orphaned managed resources.
    if let Some(cache) = discovery {
        for res in cache.list_discovered_resources() {
            let rk = &res.kind_ref;
            if is_provider_managed_group(&rk.group)
                && rk.kind != "ProviderConfig"
                && rk.kind != "ProviderConfigUsage"
                && !rk.kind.ends_with("Revision")
                && managed_gvk_targets.len() < 32
            {
                managed_gvk_targets
                    .entry((rk.group.clone(), rk.version.clone(), rk.kind.clone()))
                    .or_insert_with(|| (rk.plural.clone(), rk.namespaced));
            }
        }
    }

    for ((group, kind), (version, plural, namespaced)) in provider_config_targets {
        let items = list_optional_single(
            client,
            &group,
            &version,
            &kind,
            &plural,
            if namespaced { namespace } else { None },
            None,
        )
        .await?;
        snap.provider_configs.extend(items);
    }

    let mut seen_mr_keys = BTreeSet::new();
    for ((group, version, kind), (plural, namespaced)) in managed_gvk_targets {
        let items = list_optional_single(
            client,
            &group,
            &version,
            &kind,
            &plural,
            if namespaced { namespace } else { None },
            None,
        )
        .await?;
        for item in items {
            let uid_or_key = format!(
                "{}/{}/{}/{}",
                group,
                kind,
                item.pointer("/metadata/namespace")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                item.pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            );
            if seen_mr_keys.insert(uid_or_key) {
                snap.managed_resources.push(item);
            }
        }
    }

    // Fetch Events (best-effort) so the drill-down panel shows reconcile warnings.
    if snap.installed {
        snap.events =
            list_optional_single(client, "", "v1", "Event", "events", namespace, None).await?;
    }

    Ok(snap)
}

/// Builds a Kubernetes JSON merge patch payload for Crossplane pause/resume or reconcile trigger.
#[must_use]
pub fn build_crossplane_annotation_patch(
    action: CrossplaneMutationAction,
    timestamp_rfc3339: &str,
) -> Value {
    match action {
        CrossplaneMutationAction::Pause => json!({
            "metadata": {
                "annotations": {
                    CROSSPLANE_PAUSED_ANNOTATION: "true"
                }
            }
        }),
        CrossplaneMutationAction::Resume => json!({
            "metadata": {
                "annotations": {
                    CROSSPLANE_PAUSED_ANNOTATION: Value::Null,
                    CLUSTIVO_RECONCILE_ANNOTATION: timestamp_rfc3339
                }
            }
        }),
        CrossplaneMutationAction::TriggerReconcile => json!({
            "metadata": {
                "annotations": {
                    CLUSTIVO_RECONCILE_ANNOTATION: timestamp_rfc3339
                }
            }
        }),
    }
}

/// Applies a Crossplane pause/resume or reconcile annotation merge patch.
///
/// **Safety Contract:** MUST ONLY be called from `clustivo-core` AFTER `SafetyGuard` checks pass!
pub async fn patch_crossplane_annotation(
    client: &Client,
    key: &ObjectKey,
    action: CrossplaneMutationAction,
    timestamp_rfc3339: &str,
) -> Result<(), AppError> {
    let gvk = GroupVersionKind::gvk(&key.kind.group, &key.kind.version, &key.kind.kind);
    let mut ar = ApiResource::from_gvk(&gvk);
    if !key.kind.plural.is_empty() {
        ar.plural = key.kind.plural.clone();
    }
    let api: Api<DynamicObject> = if key.kind.namespaced {
        let ns = key.namespace.as_deref().unwrap_or("default");
        Api::namespaced_with(client.clone(), ns, &ar)
    } else {
        Api::all_with(client.clone(), &ar)
    };
    let patch_body = build_crossplane_annotation_patch(action, timestamp_rfc3339);
    api.patch(
        &key.name,
        &PatchParams::apply("clustivo"),
        &Patch::Merge(&patch_body),
    )
    .await
    .map_err(|err| map_kube_error("crossplane annotation patch", &err))?;
    Ok(())
}

fn split_api_version(api_version: &str) -> (String, String) {
    if let Some((g, v)) = api_version.split_once('/') {
        (g.to_owned(), v.to_owned())
    } else {
        (String::new(), api_version.to_owned())
    }
}

fn is_provider_managed_group(group: &str) -> bool {
    let g = group.trim().to_ascii_lowercase();
    g.ends_with(".upbound.io")
        || g.ends_with(".jet.crossplane.io")
        || g.ends_with(".aws.crossplane.io")
        || g.ends_with(".gcp.crossplane.io")
        || g.ends_with(".azure.crossplane.io")
}

async fn list_optional_versioned(
    client: &Client,
    group: &str,
    versions: &[&str],
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
) -> Result<Vec<Value>, AppError> {
    for ver in versions {
        let items = list_optional_single(client, group, ver, kind, plural, namespace, None).await?;
        if !items.is_empty() {
            return Ok(items);
        }
    }
    Ok(Vec::new())
}

async fn list_optional_single(
    client: &Client,
    group: &str,
    version: &str,
    kind: &str,
    plural: &str,
    namespace: Option<&str>,
    label_selector: Option<&str>,
) -> Result<Vec<Value>, AppError> {
    let gvk = GroupVersionKind::gvk(group, version, kind);
    let mut ar = ApiResource::from_gvk(&gvk);
    ar.plural = plural.to_owned();
    let api: Api<DynamicObject> = match namespace {
        Some(ns) if !ns.is_empty() => Api::namespaced_with(client.clone(), ns, &ar),
        _ => Api::all_with(client.clone(), &ar),
    };
    let mut lp = ListParams::default();
    if let Some(sel) = label_selector {
        lp = lp.labels(sel);
    }
    match api.list(&lp).await {
        Ok(list) => Ok(list
            .items
            .into_iter()
            .filter_map(|obj| serde_json::to_value(obj).ok())
            .collect()),
        Err(err) => {
            let mapped = map_kube_error(&format!("list crossplane {group}/{version}/{kind}"), &err);
            if matches!(mapped.kind, ErrorKind::NotFound | ErrorKind::Forbidden) {
                Ok(Vec::new())
            } else {
                Err(mapped)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clustivo_types::ResourceCategory;

    fn sample_kind(group: &str, version: &str, kind: &str, plural: &str) -> ResourceKindRef {
        ResourceKindRef {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced: false,
            short_names: Vec::new(),
            category: ResourceCategory::Custom,
        }
    }

    #[test]
    fn detects_crossplane_crds_accurately() {
        assert!(!detect_crossplane_crds(&[ResourceKindRef::pod()]));
        assert!(detect_crossplane_crds(&[sample_kind(
            "apiextensions.crossplane.io",
            "v1",
            "Composition",
            "compositions",
        )]));
        assert!(detect_crossplane_crds(&[sample_kind(
            "pkg.crossplane.io",
            "v1",
            "Function",
            "functions",
        )]));
    }

    #[test]
    fn extracts_dynamic_xrd_xr_and_claim_gvks() {
        let xrd = json!({
            "apiVersion": "apiextensions.crossplane.io/v1",
            "kind": "CompositeResourceDefinition",
            "metadata": { "name": "xpostgresqlinstances.database.acme.io" },
            "spec": {
                "group": "database.acme.io",
                "names": { "kind": "XPostgreSQLInstance", "plural": "xpostgresqlinstances" },
                "claimNames": { "kind": "PostgreSQLInstance", "plural": "postgresqlinstances" },
                "versions": [
                    { "name": "v1alpha1", "served": true, "referenceable": false },
                    { "name": "v1beta1", "served": true, "referenceable": true }
                ]
            }
        });
        let gvks = extract_xrd_dynamic_gvks(&[xrd]);
        assert_eq!(gvks.len(), 1);
        assert_eq!(gvks[0].group, "database.acme.io");
        assert_eq!(gvks[0].version, "v1beta1");
        assert_eq!(gvks[0].xr_kind, "XPostgreSQLInstance");
        assert_eq!(gvks[0].claim_kind.as_deref(), Some("PostgreSQLInstance"));
        assert_eq!(gvks[0].claim_plural.as_deref(), Some("postgresqlinstances"));
    }

    #[test]
    fn builds_pause_resume_and_reconcile_annotation_patches() {
        let pause = build_crossplane_annotation_patch(
            CrossplaneMutationAction::Pause,
            "2026-12-23T18:00:00Z",
        );
        assert_eq!(
            pause.pointer("/metadata/annotations/crossplane.io~1paused"),
            Some(&json!("true"))
        );

        let resume = build_crossplane_annotation_patch(
            CrossplaneMutationAction::Resume,
            "2026-12-23T18:00:00Z",
        );
        assert_eq!(
            resume.pointer("/metadata/annotations/crossplane.io~1paused"),
            Some(&Value::Null)
        );
        assert_eq!(
            resume.pointer("/metadata/annotations/clustivo.io~1reconcile-requested-at"),
            Some(&json!("2026-12-23T18:00:00Z"))
        );
    }
}

//! Resource read/write operations: YAML fetch (`managedFields` stripping), Server-Side Apply
//! (`Patch::Apply` + `dry_run`), scale, rollout restart, cordon/uncordon/PDB-aware drain,
//! delete/force-delete, force-finalize, and in-place Secret Base64 decode/encode patching.

use std::collections::BTreeMap;

use clustivo_types::{AppError, ErrorKind, ObjectKey, ResourceKindRef};
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{
    Api, DeleteParams, DynamicObject, EvictParams, ListParams, Patch, PatchParams, PostParams,
};
use kube::discovery::ApiResource;
use serde_json::Value;

use crate::codec::{
    build_secret_data_patch, decode_secret_data_map, format_rfc3339_utc, json_to_yaml,
    now_epoch_ms, parse_yaml_documents, strip_managed_fields_in_place,
};
use crate::discovery::{DiscoveryCache, split_api_version};
use crate::error::map_kube_error;

/// Field manager name used for all Clustivo Server-Side Apply operations.
pub const SSA_FIELD_MANAGER: &str = "clustivo";

/// Result of a single- or multi-document Server-Side Apply (or dry-run apply).
#[derive(Clone, Debug)]
pub struct ApplyOutcome {
    pub dry_run: bool,
    pub applied_objects: Vec<String>,
    pub resulting_yaml: String,
    pub warnings: Vec<String>,
}

/// Options controlling safe PDB-aware Node draining.
#[derive(Clone, Debug)]
pub struct DrainOptions {
    pub grace_period_seconds: Option<i64>,
    pub ignore_daemonsets: bool,
    pub delete_emptydir_data: bool,
    pub cordon_first: bool,
}

impl Default for DrainOptions {
    fn default() -> Self {
        Self {
            grace_period_seconds: None,
            ignore_daemonsets: true,
            delete_emptydir_data: false,
            cordon_first: true,
        }
    }
}

/// Summary report returned after draining a Node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainReport {
    pub node_name: String,
    pub cordoned: bool,
    pub evicted_pods: Vec<String>,
    pub skipped_pods: Vec<String>,
    pub pdb_blocked_pods: Vec<String>,
}

/// Fetches a Kubernetes object as both clean YAML (optionally stripping `metadata.managedFields`)
/// and raw JSON.
pub async fn fetch_resource_yaml(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    strip_managed_fields: bool,
) -> Result<(String, Value), AppError> {
    let api = dynamic_api_for_key(client, discovery, key)?;
    let obj = api
        .get(&key.name)
        .await
        .map_err(|err| map_kube_error(&format!("get {}", key.display_qualified()), &err))?;

    let mut json = serde_json::to_value(&obj)?;
    if strip_managed_fields {
        strip_managed_fields_in_place(&mut json);
    }
    let yaml = json_to_yaml(&json)?;
    Ok((yaml, json))
}

/// Applies one or more YAML Kubernetes manifests via Server-Side Apply (`Patch::Apply`),
/// supporting server-side dry-run (`dryRun=All`) and optional conflict forcing.
pub async fn apply_yaml(
    client: &Client,
    discovery: &DiscoveryCache,
    yaml: &str,
    dry_run: bool,
    force_conflicts: bool,
) -> Result<ApplyOutcome, AppError> {
    let docs = parse_yaml_documents(yaml)?;
    let mut applied_objects = Vec::with_capacity(docs.len());
    let mut rendered_docs = Vec::with_capacity(docs.len());
    let mut warnings = Vec::new();

    for doc in docs {
        let api_version = doc
            .get("apiVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::validation("manifest is missing `apiVersion`"))?;
        let kind = doc
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::validation("manifest is missing `kind`"))?;
        let name = doc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
            .ok_or_else(|| AppError::validation("manifest is missing `metadata.name`"))?;
        let namespace = doc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let (ar, namespaced) = resolve_manifest_api_resource(discovery, api_version, kind);
        let effective_ns = if namespaced {
            Some(namespace.unwrap_or_else(|| client.default_namespace().to_owned()))
        } else {
            None
        };
        let api: Api<DynamicObject> = match &effective_ns {
            Some(ns) => Api::namespaced_with(client.clone(), ns, &ar),
            None => Api::all_with(client.clone(), &ar),
        };

        let mut pp = PatchParams::apply(SSA_FIELD_MANAGER);
        if dry_run {
            pp = pp.dry_run();
        }
        if force_conflicts {
            pp = pp.force();
        }

        let result = api
            .patch(name, &pp, &Patch::Apply(&doc))
            .await
            .map_err(|err| map_kube_error(&format!("apply {kind}/{name}"), &err))?;

        let mut result_json = serde_json::to_value(&result)?;
        strip_managed_fields_in_place(&mut result_json);
        rendered_docs.push(json_to_yaml(&result_json)?);

        let qualified = match &effective_ns {
            Some(ns) => format!("{kind} {ns}/{name}"),
            None => format!("{kind} {name}"),
        };
        applied_objects.push(qualified);
        if force_conflicts {
            warnings.push(format!("forced field ownership conflicts on {kind}/{name}"));
        }
    }

    Ok(ApplyOutcome {
        dry_run,
        applied_objects,
        resulting_yaml: rendered_docs.join("\n---\n"),
        warnings,
    })
}

/// Scales a workload (`Deployment`, `StatefulSet`, `ReplicaSet`, `ReplicationController`, or CRD
/// with `/scale`) via the Kubernetes `/scale` subresource.
pub async fn scale_workload(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    replicas: i32,
) -> Result<i32, AppError> {
    if replicas < 0 {
        return Err(AppError::validation("replicas must be >= 0"));
    }
    let api = dynamic_api_for_key(client, discovery, key)?;
    let patch = serde_json::json!({
        "spec": { "replicas": replicas }
    });
    let scale = api
        .patch_scale(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| map_kube_error(&format!("scale {}", key.display_qualified()), &err))?;
    Ok(scale.spec.and_then(|s| s.replicas).unwrap_or(replicas))
}

/// Triggers a rolling restart on a Deployment, StatefulSet, or DaemonSet by patching
/// `spec.template.metadata.annotations["kubectl.kubernetes.io/restartedAt"]`.
pub async fn rollout_restart(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<String, AppError> {
    let api = dynamic_api_for_key(client, discovery, key)?;
    let restarted_at = format_rfc3339_utc(now_epoch_ms());
    let patch = serde_json::json!({
        "spec": {
            "template": {
                "metadata": {
                    "annotations": {
                        "kubectl.kubernetes.io/restartedAt": restarted_at
                    }
                }
            }
        }
    });
    api.patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| {
            map_kube_error(
                &format!("rollout restart {}", key.display_qualified()),
                &err,
            )
        })?;
    Ok(restarted_at)
}

/// Cordons (`unschedulable = true`) or uncordons (`unschedulable = false`) a Kubernetes Node.
pub async fn set_node_unschedulable(
    client: &Client,
    discovery: &DiscoveryCache,
    node_name: &str,
    unschedulable: bool,
) -> Result<(), AppError> {
    let (ar, _) = discovery.api_resource_for(&ResourceKindRef::node());
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);
    let patch = serde_json::json!({
        "spec": { "unschedulable": unschedulable }
    });
    let action = if unschedulable { "cordon" } else { "uncordon" };
    api.patch(node_name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| map_kube_error(&format!("{action} node/{node_name}"), &err))?;
    Ok(())
}

/// Cordons a Node so new Pods are no longer scheduled onto it.
pub async fn cordon_node(
    client: &Client,
    discovery: &DiscoveryCache,
    node_name: &str,
) -> Result<(), AppError> {
    set_node_unschedulable(client, discovery, node_name, true).await
}

/// Uncordons a Node so Pods may be scheduled onto it again.
pub async fn uncordon_node(
    client: &Client,
    discovery: &DiscoveryCache,
    node_name: &str,
) -> Result<(), AppError> {
    set_node_unschedulable(client, discovery, node_name, false).await
}

/// Safely drains a Node using PDB-aware Kubernetes `Eviction` (`pods/<name>/eviction`).
/// Mirror pods and DaemonSet-owned pods (when `options.ignore_daemonsets` is true) are skipped;
/// pods using `emptyDir` fail validation unless `options.delete_emptydir_data` is enabled;
/// HTTP `429 TooManyRequests` responses from active PodDisruptionBudgets are recorded in
/// [`DrainReport::pdb_blocked_pods`] rather than force-deleting the pod.
pub async fn drain_node(
    client: &Client,
    discovery: &DiscoveryCache,
    node_name: &str,
    options: &DrainOptions,
) -> Result<DrainReport, AppError> {
    let mut report = DrainReport {
        node_name: node_name.to_owned(),
        ..DrainReport::default()
    };

    if options.cordon_first {
        cordon_node(client, discovery, node_name).await?;
        report.cordoned = true;
    }

    let all_pods: Api<Pod> = Api::all(client.clone());
    let lp = ListParams::default().fields(&format!("spec.nodeName={node_name}"));
    let pod_list = all_pods
        .list(&lp)
        .await
        .map_err(|err| map_kube_error(&format!("list pods on node/{node_name}"), &err))?;

    for pod in pod_list.items {
        let pod_name = pod.metadata.name.clone().unwrap_or_default();
        let pod_ns = pod
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let qualified = format!("{pod_ns}/{pod_name}");

        // Skip static/mirror pods.
        let is_mirror = pod
            .metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key("kubernetes.io/config.mirror"));
        if is_mirror {
            report.skipped_pods.push(qualified);
            continue;
        }

        // Skip DaemonSet pods when requested.
        let is_daemonset = pod
            .metadata
            .owner_references
            .as_ref()
            .is_some_and(|owners| owners.iter().any(|o| o.kind == "DaemonSet"));
        if is_daemonset {
            if options.ignore_daemonsets {
                report.skipped_pods.push(qualified);
                continue;
            }
            return Err(AppError::validation(format!(
                "cannot drain node `{node_name}`: pod `{qualified}` is managed by a DaemonSet (enable ignore_daemonsets)"
            )));
        }

        // Guard emptyDir local data unless explicitly allowed.
        let has_emptydir = pod
            .spec
            .as_ref()
            .and_then(|s| s.volumes.as_ref())
            .is_some_and(|vols| vols.iter().any(|v| v.empty_dir.is_some()));
        if has_emptydir && !options.delete_emptydir_data {
            return Err(AppError::validation(format!(
                "cannot drain node `{node_name}`: pod `{qualified}` uses emptyDir local storage (enable delete_emptydir_data)"
            )));
        }

        let ns_pods: Api<Pod> = Api::namespaced(client.clone(), &pod_ns);
        let mut dp = DeleteParams::default();
        if let Some(grace) = options.grace_period_seconds {
            dp.grace_period_seconds = Some(u32::try_from(grace.max(0)).unwrap_or(0));
        }
        let ep = EvictParams {
            delete_options: Some(dp),
            post_options: PostParams::default(),
        };

        match ns_pods.evict(&pod_name, &ep).await {
            Ok(_) => report.evicted_pods.push(qualified),
            Err(kube::Error::Api(status)) if status.code == 429 => {
                // PodDisruptionBudget blocked this eviction.
                report.pdb_blocked_pods.push(qualified);
            }
            Err(kube::Error::Api(status)) if status.code == 404 => {
                // Pod already terminated concurrently.
                report.skipped_pods.push(qualified);
            }
            Err(err) => {
                return Err(map_kube_error(&format!("evict pod {qualified}"), &err));
            }
        }
    }

    Ok(report)
}

/// Deletes a resource cleanly or forcefully (`grace_period_seconds = 0` when `force = true`).
pub async fn delete_resource(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    force: bool,
) -> Result<(), AppError> {
    let api = dynamic_api_for_key(client, discovery, key)?;
    let dp = if force {
        DeleteParams::foreground().grace_period(0)
    } else {
        DeleteParams::default()
    };
    api.delete(&key.name, &dp)
        .await
        .map_err(|err| map_kube_error(&format!("delete {}", key.display_qualified()), &err))?;
    Ok(())
}

/// Strips `metadata.finalizers` (`[]`) via JSON Merge Patch to unblock stuck terminating objects.
pub async fn force_finalize(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<(), AppError> {
    let api = dynamic_api_for_key(client, discovery, key)?;
    let patch = serde_json::json!({
        "metadata": {
            "finalizers": []
        }
    });
    api.patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| {
            map_kube_error(&format!("force finalize {}", key.display_qualified()), &err)
        })?;
    Ok(())
}

/// Fetches a Kubernetes `Secret` and decodes its `.data` keys from Base64 to UTF-8 strings.
pub async fn reveal_secret(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<BTreeMap<String, String>, AppError> {
    if !(key.kind.group.is_empty() && key.kind.kind == "Secret") {
        return Err(AppError::validation(format!(
            "reveal_secret only supports core v1 Secrets, got {}",
            key.kind.canonical_key()
        )));
    }
    let (_, raw_json) = fetch_resource_yaml(client, discovery, key, true).await?;
    decode_secret_data_map(&raw_json)
}

/// Updates/deletes keys in a Kubernetes `Secret` in place using Base64-encoded JSON Merge Patch.
pub async fn patch_secret_data(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    updates: &BTreeMap<String, String>,
    remove_keys: &[String],
) -> Result<BTreeMap<String, String>, AppError> {
    if !(key.kind.group.is_empty() && key.kind.kind == "Secret") {
        return Err(AppError::validation(format!(
            "patch_secret_data only supports core v1 Secrets, got {}",
            key.kind.canonical_key()
        )));
    }
    let api = dynamic_api_for_key(client, discovery, key)?;
    let patch = build_secret_data_patch(updates, remove_keys);
    let updated = api
        .patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| {
            map_kube_error(&format!("patch secret {}", key.display_qualified()), &err)
        })?;
    let json = serde_json::to_value(&updated)?;
    decode_secret_data_map(&json)
}

fn dynamic_api_for_key(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<Api<DynamicObject>, AppError> {
    let (ar, _) = discovery.api_resource_for(&key.kind);
    if key.kind.namespaced {
        let ns = key
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::new(
                    ErrorKind::Validation,
                    format!(
                        "namespaced resource `{}` requires a namespace",
                        key.kind.kind
                    ),
                )
            })?;
        Ok(Api::namespaced_with(client.clone(), ns, &ar))
    } else {
        Ok(Api::all_with(client.clone(), &ar))
    }
}

fn resolve_manifest_api_resource(
    discovery: &DiscoveryCache,
    api_version: &str,
    kind: &str,
) -> (ApiResource, bool) {
    if let Some(found) = discovery.resolve_api_version_kind(api_version, kind) {
        return (found.api_resource, found.kind_ref.namespaced);
    }
    let (group, version) = split_api_version(api_version);
    let gvk = kube::api::GroupVersionKind::gvk(group, version, kind);
    let ar = ApiResource::from_gvk(&gvk);
    let cluster_scoped = matches!(
        kind,
        "Node"
            | "Namespace"
            | "PersistentVolume"
            | "ClusterRole"
            | "ClusterRoleBinding"
            | "StorageClass"
            | "IngressClass"
            | "PriorityClass"
            | "CustomResourceDefinition"
            | "GatewayClass"
    );
    (ar, !cluster_scoped)
}

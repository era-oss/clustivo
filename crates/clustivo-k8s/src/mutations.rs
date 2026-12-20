//! Resource read/write operations: YAML fetch (`managedFields` stripping), dependency-ordered
//! Server-Side Apply (`Patch::Apply` + `dry_run`), scale, rollout restart/pause/resume/rollback,
//! CronJob trigger/suspend, Pod eviction, safe PVC resize, default IngressClass toggle,
//! cordon/uncordon/PDB-aware drain, Node taints/labels, delete/force-delete, force-finalize,
//! in-place Secret Base64 decode/encode patching, ServiceAccount `TokenRequest` kubeconfig export,
//! and opt-in path-sanitized container file listing/reading.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clustivo_types::{
    AppError, ContainerFileContent, ContainerFileEntry, DrainPdbRisk, ErrorKind, MemoryBytes,
    NodeTaintLabelPatch, ObjectKey, ResourceKindRef,
};
pub use clustivo_types::{DrainOptions, DrainReport};
use http::Request;
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::Resource;
use kube::api::{
    Api, DeleteParams, DynamicObject, EvictParams, ListParams, Patch, PatchParams, PostParams,
};
use kube::discovery::ApiResource;
use serde_json::{Map, Value, json};
use tokio::io::AsyncReadExt;

use crate::codec::{
    base64_encode, build_secret_data_patch, decode_secret_data_map, format_rfc3339_utc,
    json_to_yaml, now_epoch_ms, parse_yaml_documents, strip_managed_fields_in_place,
};
use crate::discovery::{DiscoveryCache, split_api_version};
use crate::error::map_kube_error;
use crate::exec::{PodExecOptions, exec_pod};

/// Field manager name used for all Clustivo Server-Side Apply operations.
pub const SSA_FIELD_MANAGER: &str = "clustivo";

/// Upper cap (1 MiB) for opt-in container file reads via `exec`.
pub const MAX_CONTAINER_FILE_READ_BYTES: usize = 1024 * 1024;
/// Bounded timeout for non-interactive container file listing/reading via `exec` (`SEC-21`).
pub const CONTAINER_FILE_EXEC_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONTAINER_LIST_OUTPUT_BYTES: usize = 512 * 1024;
const DEFAULT_INGRESS_CLASS_ANNOTATION: &str = "ingressclass.kubernetes.io/is-default-class";
const DEFAULT_STORAGE_CLASS_ANNOTATION: &str = "storageclass.kubernetes.io/is-default-class";

/// Result of a single- or multi-document Server-Side Apply (or dry-run apply).
#[derive(Clone, Debug)]
pub struct ApplyOutcome {
    pub dry_run: bool,
    pub applied_objects: Vec<String>,
    pub resulting_yaml: String,
    pub warnings: Vec<String>,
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

/// Returns the topological dependency tier for a Kubernetes manifest `kind` so multi-document
/// applies create prerequisites before dependent objects:
/// `Namespace`/`CRD` -> `ServiceAccount`/RBAC/Classes -> `ConfigMap`/`Secret`/`PVC` ->
/// `Service`/`Ingress`/Network -> Workloads -> `HPA`/`PDB`/Webhooks -> Custom Resources.
#[must_use]
pub fn manifest_dependency_tier(kind: &str) -> u8 {
    match kind {
        "Namespace" | "CustomResourceDefinition" => 0,
        "ServiceAccount" | "ClusterRole" | "Role" | "ClusterRoleBinding" | "RoleBinding"
        | "StorageClass" | "PriorityClass" | "IngressClass" | "GatewayClass" | "DeviceClass" => 1,
        "ConfigMap"
        | "Secret"
        | "ResourceQuota"
        | "LimitRange"
        | "PersistentVolume"
        | "PersistentVolumeClaim" => 2,
        "Service" | "Endpoints" | "EndpointSlice" | "Ingress" | "Gateway" | "HTTPRoute"
        | "GRPCRoute" | "NetworkPolicy" => 3,
        "Deployment"
        | "StatefulSet"
        | "DaemonSet"
        | "ReplicaSet"
        | "ReplicationController"
        | "Pod"
        | "Job"
        | "CronJob" => 4,
        "HorizontalPodAutoscaler"
        | "VerticalPodAutoscaler"
        | "PodDisruptionBudget"
        | "ValidatingWebhookConfiguration"
        | "MutatingWebhookConfiguration" => 5,
        _ => 6,
    }
}

/// Topologically orders multi-document YAML manifests by Kubernetes resource dependency tier,
/// preserving relative declaration order within the same tier.
#[must_use]
pub fn sort_manifests_by_dependency(docs: Vec<Value>) -> Vec<Value> {
    let mut indexed: Vec<(u8, usize, Value)> = docs
        .into_iter()
        .enumerate()
        .map(|(idx, doc)| {
            let kind = doc.get("kind").and_then(Value::as_str).unwrap_or_default();
            (manifest_dependency_tier(kind), idx, doc)
        })
        .collect();
    indexed.sort_by_key(|(tier, idx, _)| (*tier, *idx));
    indexed.into_iter().map(|(_, _, doc)| doc).collect()
}

fn expand_list_documents(docs: Vec<Value>) -> Vec<Value> {
    let mut expanded = Vec::with_capacity(docs.len());
    for doc in docs {
        let is_list = doc
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|k| k == "List" || k.ends_with("List"));
        if is_list && let Some(items) = doc.get("items").and_then(Value::as_array) {
            for item in items {
                if !item.is_null() {
                    expanded.push(item.clone());
                }
            }
            continue;
        }
        expanded.push(doc);
    }
    expanded
}

/// Applies one or more YAML Kubernetes manifests in dependency order via Server-Side Apply
/// (`Patch::Apply`), supporting server-side dry-run (`dryRun=All`) and optional conflict forcing.
pub async fn apply_yaml(
    client: &Client,
    discovery: &DiscoveryCache,
    yaml: &str,
    dry_run: bool,
    force_conflicts: bool,
) -> Result<ApplyOutcome, AppError> {
    let docs = sort_manifests_by_dependency(expand_list_documents(parse_yaml_documents(yaml)?));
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

/// Pauses rollout progression on a Deployment (`spec.paused = true`).
pub async fn rollout_pause(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<(), AppError> {
    set_deployment_paused(client, discovery, key, true).await
}

/// Resumes a paused Deployment rollout (`spec.paused = false`).
pub async fn rollout_resume(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<(), AppError> {
    set_deployment_paused(client, discovery, key, false).await
}

async fn set_deployment_paused(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    paused: bool,
) -> Result<(), AppError> {
    if key.kind.kind != "Deployment" {
        return Err(AppError::validation(format!(
            "rollout pause/resume only supports Deployments, got {}",
            key.kind.kind
        )));
    }
    let api = dynamic_api_for_key(client, discovery, key)?;
    let patch = json!({ "spec": { "paused": paused } });
    let verb = if paused { "pause" } else { "resume" };
    api.patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| {
            map_kube_error(&format!("rollout {verb} {}", key.display_qualified()), &err)
        })?;
    Ok(())
}

/// Rolls a Deployment back to `to_revision` (or the previous ReplicaSet revision when `None`)
/// by copying the target ReplicaSet's `spec.template` (minus `pod-template-hash`) onto the
/// Deployment. Returns the revision number rolled back to.
pub async fn rollout_rollback(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    to_revision: Option<u32>,
) -> Result<u32, AppError> {
    if key.kind.kind != "Deployment" {
        return Err(AppError::validation(format!(
            "rollout rollback only supports Deployments, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("Deployment rollback requires a namespace"))?;

    let deploy_api = dynamic_api_for_key(client, discovery, key)?;
    let deploy = deploy_api
        .get(&key.name)
        .await
        .map_err(|err| map_kube_error(&format!("get {}", key.display_qualified()), &err))?;
    let deploy_uid = deploy.metadata.uid.as_deref();

    let rs_kind = ResourceKindRef {
        group: "apps".to_owned(),
        version: "v1".to_owned(),
        kind: "ReplicaSet".to_owned(),
        plural: "replicasets".to_owned(),
        namespaced: true,
        ..ResourceKindRef::default()
    };
    let (rs_ar, _) = discovery.api_resource_for(&rs_kind);
    let rs_api: Api<DynamicObject> = Api::namespaced_with(client.clone(), ns, &rs_ar);
    let rs_list = rs_api
        .list(&ListParams::default())
        .await
        .map_err(|err| map_kube_error(&format!("list replicasets in {ns}"), &err))?;

    let mut owned_revs: Vec<(u64, DynamicObject)> = Vec::new();
    for rs in rs_list.items {
        let is_owned = rs.metadata.owner_references.as_ref().is_some_and(|refs| {
            refs.iter().any(|owner| {
                owner.kind == "Deployment"
                    && owner.controller.unwrap_or(true)
                    && match deploy_uid {
                        Some(uid) if !uid.is_empty() => owner.uid == uid,
                        _ => owner.name == key.name,
                    }
            })
        });
        if !is_owned {
            continue;
        }
        let rev = rs
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("deployment.kubernetes.io/revision"))
            .and_then(|v| v.parse::<u64>().ok());
        if let Some(r) = rev {
            owned_revs.push((r, rs));
        }
    }
    owned_revs.sort_by_key(|(rev, _)| *rev);

    // Treat `Some(0)` identically to `None` ("previous revision"), matching `kubectl rollout undo`.
    let (target_rev, target_rs) = match to_revision.filter(|&r| r > 0) {
        Some(requested) => owned_revs
            .into_iter()
            .find(|(rev, _)| *rev == u64::from(requested))
            .ok_or_else(|| {
                AppError::not_found(format!(
                    "Deployment `{ns}/{}` has no ReplicaSet for revision {requested}",
                    key.name
                ))
            })?,
        None => {
            if owned_revs.len() < 2 {
                return Err(AppError::validation(format!(
                    "Deployment `{ns}/{}` has no previous revision to roll back to",
                    key.name
                )));
            }
            owned_revs.remove(owned_revs.len() - 2)
        }
    };

    let mut template = target_rs
        .data
        .pointer("/spec/template")
        .cloned()
        .ok_or_else(|| {
            AppError::validation(format!(
                "ReplicaSet for revision {target_rev} is missing spec.template"
            ))
        })?;
    // Strip pod-template-hash just like `kubectl rollout undo`.
    if let Some(labels) = template
        .pointer_mut("/metadata/labels")
        .and_then(Value::as_object_mut)
    {
        labels.remove("pod-template-hash");
    }

    // Use RFC 6902 JSON Patch (`application/json-patch+json`) to replace `/spec/template`
    // wholesale so fields introduced by newer revisions (e.g. broken nodeSelector/annotations)
    // are genuinely removed rather than preserved by RFC 7396 merge semantics.
    let mut ops = Vec::with_capacity(3);
    if deploy.metadata.annotations.is_none() {
        ops.push(json!({
            "op": "add",
            "path": "/metadata/annotations",
            "value": {}
        }));
    }
    ops.push(json!({
        "op": "add",
        "path": "/metadata/annotations/kubernetes.io~1change-cause",
        "value": format!("Rolled back to revision {target_rev} via Clustivo")
    }));
    ops.push(json!({
        "op": "replace",
        "path": "/spec/template",
        "value": template
    }));

    let (deploy_ar, _) = discovery.api_resource_for(&key.kind);
    let url = format!(
        "{}/{}",
        DynamicObject::url_path(&deploy_ar, Some(ns)),
        key.name
    );
    let patch_body = serde_json::to_vec(&ops)?;
    let req = Request::builder()
        .method("PATCH")
        .uri(&url)
        .header(http::header::CONTENT_TYPE, "application/json-patch+json")
        .body(patch_body)
        .map_err(|err| AppError::internal(format!("failed building JSON patch request: {err}")))?;

    client.request::<DynamicObject>(req).await.map_err(|err| {
        map_kube_error(
            &format!("rollout rollback {}", key.display_qualified()),
            &err,
        )
    })?;

    Ok(u32::try_from(target_rev).unwrap_or(u32::MAX))
}

/// Creates a manual `batch/v1` `Job` from a `CronJob`'s `spec.jobTemplate`, preserving labels,
/// annotations (`cronjob.kubernetes.io/instantiate: manual`), and `ownerReferences`.
pub async fn trigger_cronjob(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<String, AppError> {
    if key.kind.kind != "CronJob" {
        return Err(AppError::validation(format!(
            "trigger_cronjob only supports CronJobs, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("CronJob trigger requires a namespace"))?;

    let cj_api = dynamic_api_for_key(client, discovery, key)?;
    let cj = cj_api
        .get(&key.name)
        .await
        .map_err(|err| map_kube_error(&format!("get {}", key.display_qualified()), &err))?;

    let job_template = cj.data.pointer("/spec/jobTemplate").ok_or_else(|| {
        AppError::validation(format!(
            "CronJob `{ns}/{}` is missing spec.jobTemplate",
            key.name
        ))
    })?;
    let job_spec = job_template
        .get("spec")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mut annotations = Map::new();
    if let Some(tpl_ann) = job_template
        .pointer("/metadata/annotations")
        .and_then(Value::as_object)
    {
        for (k, v) in tpl_ann {
            annotations.insert(k.clone(), v.clone());
        }
    }
    annotations.insert(
        "cronjob.kubernetes.io/instantiate".to_owned(),
        Value::String("manual".to_owned()),
    );

    let mut labels = Map::new();
    if let Some(tpl_labels) = job_template
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
    {
        for (k, v) in tpl_labels {
            labels.insert(k.clone(), v.clone());
        }
    }

    let job_name = build_manual_cronjob_name(&key.name);

    let mut metadata = Map::new();
    metadata.insert("name".to_owned(), Value::String(job_name.clone()));
    metadata.insert("namespace".to_owned(), Value::String(ns.to_owned()));
    metadata.insert("labels".to_owned(), Value::Object(labels));
    metadata.insert("annotations".to_owned(), Value::Object(annotations));
    if let Some(cj_uid) = cj.metadata.uid.as_deref().filter(|u| !u.is_empty()) {
        metadata.insert(
            "ownerReferences".to_owned(),
            json!([{
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "name": key.name,
                "uid": cj_uid,
                "controller": true,
                "blockOwnerDeletion": true
            }]),
        );
    }

    let job_val = json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": Value::Object(metadata),
        "spec": job_spec
    });
    let job_obj: DynamicObject = serde_json::from_value(job_val)?;

    let job_kind = ResourceKindRef {
        group: "batch".to_owned(),
        version: "v1".to_owned(),
        kind: "Job".to_owned(),
        plural: "jobs".to_owned(),
        namespaced: true,
        ..ResourceKindRef::default()
    };
    let (job_ar, _) = discovery.api_resource_for(&job_kind);
    let jobs_api: Api<DynamicObject> = Api::namespaced_with(client.clone(), ns, &job_ar);
    let created = jobs_api
        .create(&PostParams::default(), &job_obj)
        .await
        .map_err(|err| {
            map_kube_error(
                &format!("create manual Job for {}", key.display_qualified()),
                &err,
            )
        })?;
    Ok(created.metadata.name.unwrap_or(job_name))
}

/// Suspends (`suspend = true`) or resumes (`suspend = false`) a `batch/v1` `Job` or `CronJob`.
pub async fn suspend_job_or_cronjob(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    suspend: bool,
) -> Result<bool, AppError> {
    if !matches!(key.kind.kind.as_str(), "Job" | "CronJob") {
        return Err(AppError::validation(format!(
            "suspend_job_or_cronjob only supports Job or CronJob, got {}",
            key.kind.kind
        )));
    }
    let api = dynamic_api_for_key(client, discovery, key)?;
    let patch = json!({ "spec": { "suspend": suspend } });
    api.patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| {
            map_kube_error(
                &format!("suspend={} {}", suspend, key.display_qualified()),
                &err,
            )
        })?;
    Ok(suspend)
}

/// Evicts a single Pod via the `policy/v1` `Eviction` subresource, preserving PodDisruptionBudget
/// HTTP `429 TooManyRequests` rejections as [`ErrorKind::Conflict`].
pub async fn evict_pod(
    client: &Client,
    key: &ObjectKey,
    grace_period_seconds: Option<i64>,
) -> Result<(), AppError> {
    if key.kind.kind != "Pod" {
        return Err(AppError::validation(format!(
            "evict_pod only supports Pods, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("evict_pod requires a namespace"))?;

    let pods: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut dp = DeleteParams::default();
    if let Some(grace) = grace_period_seconds {
        dp.grace_period_seconds = Some(u32::try_from(grace.max(0)).unwrap_or(0));
    }
    let ep = EvictParams {
        delete_options: Some(dp),
        post_options: PostParams::default(),
    };

    match pods.evict(&key.name, &ep).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.code == 429 => Err(AppError::new(
            ErrorKind::Conflict,
            format!(
                "eviction of pod {ns}/{} blocked by PodDisruptionBudget (429)",
                key.name
            ),
        )
        .with_detail(status.message)),
        Err(err) => Err(map_kube_error(
            &format!("evict pod {ns}/{}", key.name),
            &err,
        )),
    }
}

/// Safely resizes a `PersistentVolumeClaim` after verifying:
/// 1. `new_size` is a valid positive Kubernetes storage quantity and does not shrink the claim.
/// 2. The PVC's backing `StorageClass` has `allowVolumeExpansion: true`.
pub async fn resize_pvc(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    new_size: &str,
) -> Result<String, AppError> {
    if key.kind.kind != "PersistentVolumeClaim" {
        return Err(AppError::validation(format!(
            "resize_pvc only supports PersistentVolumeClaim, got {}",
            key.kind.kind
        )));
    }
    let trimmed_size = new_size.trim();
    let new_bytes = MemoryBytes::parse_k8s(trimmed_size)
        .map_err(|err| AppError::validation(format!("invalid PVC size `{trimmed_size}`: {err}")))?
        .as_bytes();
    if new_bytes == 0 {
        return Err(AppError::validation("PVC size must be greater than zero"));
    }

    let pvc_api = dynamic_api_for_key(client, discovery, key)?;
    let pvc = pvc_api
        .get(&key.name)
        .await
        .map_err(|err| map_kube_error(&format!("get {}", key.display_qualified()), &err))?;

    if let Some(current_str) = pvc
        .data
        .pointer("/spec/resources/requests/storage")
        .and_then(Value::as_str)
        && let Ok(current_bytes) = MemoryBytes::parse_k8s(current_str).map(MemoryBytes::as_bytes)
        && new_bytes <= current_bytes
    {
        return Err(AppError::validation(format!(
            "PVC `{}` cannot be shrunk or kept equal (requested `{trimmed_size}` <= current `{current_str}`)",
            key.display_qualified()
        )));
    }

    let sc_kind = ResourceKindRef {
        group: "storage.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "StorageClass".to_owned(),
        plural: "storageclasses".to_owned(),
        namespaced: false,
        ..ResourceKindRef::default()
    };
    let (sc_ar, _) = discovery.api_resource_for(&sc_kind);
    let sc_api: Api<DynamicObject> = Api::all_with(client.clone(), &sc_ar);

    let sc_name_opt = pvc
        .data
        .pointer("/spec/storageClassName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let sc_obj = match sc_name_opt {
        Some(sc_name) => sc_api
            .get(&sc_name)
            .await
            .map_err(|err| map_kube_error(&format!("get StorageClass/{sc_name}"), &err))?,
        None => {
            let list = sc_api
                .list(&ListParams::default())
                .await
                .map_err(|err| map_kube_error("list StorageClasses", &err))?;
            list.items
                .into_iter()
                .find(|sc| {
                    sc.metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(DEFAULT_STORAGE_CLASS_ANNOTATION))
                        .is_some_and(|v| v == "true")
                })
                .ok_or_else(|| {
                    AppError::validation(
                        "PVC has no spec.storageClassName and no default StorageClass was found",
                    )
                })?
        }
    };

    let sc_name = sc_obj.metadata.name.as_deref().unwrap_or("<unknown>");
    let allow_expansion = sc_obj
        .data
        .get("allowVolumeExpansion")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !allow_expansion {
        return Err(AppError::validation(format!(
            "cannot resize PVC `{}`: StorageClass `{sc_name}` does not have allowVolumeExpansion: true",
            key.display_qualified()
        )));
    }

    let patch = json!({
        "spec": {
            "resources": {
                "requests": {
                    "storage": trimmed_size
                }
            }
        }
    });
    pvc_api
        .patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| map_kube_error(&format!("resize {}", key.display_qualified()), &err))?;
    Ok(trimmed_size.to_owned())
}

/// Marks `key` as the cluster's default `IngressClass`, clearing
/// `ingressclass.kubernetes.io/is-default-class` on any previously default `IngressClass`.
pub async fn set_default_ingress_class(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<(), AppError> {
    if key.kind.kind != "IngressClass" {
        return Err(AppError::validation(format!(
            "set_default_ingress_class only supports IngressClass, got {}",
            key.kind.kind
        )));
    }
    let ic_kind = ResourceKindRef {
        group: "networking.k8s.io".to_owned(),
        version: "v1".to_owned(),
        kind: "IngressClass".to_owned(),
        plural: "ingressclasses".to_owned(),
        namespaced: false,
        ..ResourceKindRef::default()
    };
    let (ic_ar, _) = discovery.api_resource_for(&ic_kind);
    let ic_api: Api<DynamicObject> = Api::all_with(client.clone(), &ic_ar);

    let list = ic_api
        .list(&ListParams::default())
        .await
        .map_err(|err| map_kube_error("list IngressClasses", &err))?;

    let mut found_target = false;
    for ic in &list.items {
        let name = ic.metadata.name.as_deref().unwrap_or_default();
        if name == key.name {
            found_target = true;
            continue;
        }
        let is_default = ic
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(DEFAULT_INGRESS_CLASS_ANNOTATION))
            .is_some_and(|v| v == "true");
        if is_default {
            let clear_patch = json!({
                "metadata": {
                    "annotations": {
                        DEFAULT_INGRESS_CLASS_ANNOTATION: "false"
                    }
                }
            });
            ic_api
                .patch(name, &PatchParams::default(), &Patch::Merge(&clear_patch))
                .await
                .map_err(|err| {
                    map_kube_error(&format!("clear default IngressClass/{name}"), &err)
                })?;
        }
    }

    if !found_target {
        return Err(AppError::not_found(format!(
            "IngressClass `{}` not found",
            key.name
        )));
    }

    let set_patch = json!({
        "metadata": {
            "annotations": {
                DEFAULT_INGRESS_CLASS_ANNOTATION: "true"
            }
        }
    });
    ic_api
        .patch(
            &key.name,
            &PatchParams::default(),
            &Patch::Merge(&set_patch),
        )
        .await
        .map_err(|err| map_kube_error(&format!("set default IngressClass/{}", key.name), &err))?;
    Ok(())
}

/// Applies batch label additions/removals and taint additions/removals to a Kubernetes `Node`.
pub async fn patch_node_taints_labels(
    client: &Client,
    discovery: &DiscoveryCache,
    node_name: &str,
    patch_spec: &NodeTaintLabelPatch,
) -> Result<(), AppError> {
    let (ar, _) = discovery.api_resource_for(&ResourceKindRef::node());
    let api: Api<DynamicObject> = Api::all_with(client.clone(), &ar);
    let node = api
        .get(node_name)
        .await
        .map_err(|err| map_kube_error(&format!("get node/{node_name}"), &err))?;

    let mut patch_root = Map::new();

    if !patch_spec.add_labels.is_empty() || !patch_spec.remove_labels.is_empty() {
        let mut labels_patch = Map::new();
        for (k, v) in &patch_spec.add_labels {
            labels_patch.insert(k.clone(), Value::String(v.clone()));
        }
        for k in &patch_spec.remove_labels {
            labels_patch.insert(k.clone(), Value::Null);
        }
        patch_root.insert("metadata".to_owned(), json!({ "labels": labels_patch }));
    }

    if !patch_spec.add_taints.is_empty() || !patch_spec.remove_taint_keys.is_empty() {
        let existing_taints = node
            .data
            .pointer("/spec/taints")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut next_taints: Vec<Value> = existing_taints
            .into_iter()
            .filter(|t| {
                let k = t.get("key").and_then(Value::as_str).unwrap_or_default();
                let eff = t.get("effect").and_then(Value::as_str).unwrap_or_default();
                let removed = patch_spec.remove_taint_keys.iter().any(|rk| rk == k);
                let replaced = patch_spec
                    .add_taints
                    .iter()
                    .any(|at| at.key == k && at.effect == eff);
                !removed && !replaced
            })
            .collect();

        for taint in &patch_spec.add_taints {
            let mut obj = Map::new();
            obj.insert("key".to_owned(), Value::String(taint.key.clone()));
            if let Some(val) = &taint.value {
                obj.insert("value".to_owned(), Value::String(val.clone()));
            }
            obj.insert("effect".to_owned(), Value::String(taint.effect.clone()));
            next_taints.push(Value::Object(obj));
        }

        patch_root.insert("spec".to_owned(), json!({ "taints": next_taints }));
    }

    if patch_root.is_empty() {
        return Ok(());
    }

    api.patch(
        node_name,
        &PatchParams::default(),
        &Patch::Merge(&Value::Object(patch_root)),
    )
    .await
    .map_err(|err| map_kube_error(&format!("patch node/{node_name} taints/labels"), &err))?;
    Ok(())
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

/// Safely drains a Node using two-phase preflight validation + PDB-aware Kubernetes `Eviction`.
///
/// Phase 1 validates ALL pods on the node before cordoning or evicting anything:
/// - Mirror pods and already-terminated (`Succeeded`/`Failed`) pods are skipped cleanly.
/// - DaemonSet pods fail preflight unless `options.ignore_daemonsets` is true.
/// - Pods with `emptyDir` volumes fail preflight unless `options.delete_emptydir_data` is true.
/// - Unmanaged standalone pods (no `ownerReferences`) are rejected unless forced via
///   [`drain_node_with_force`].
///
/// Phase 2 cordons the node (when `!dry_run && cordon_first`) and issues Kubernetes `Eviction`
/// requests (using `dryRun=All` when `options.dry_run` is `true` so PDB blocks are surfaced in
/// [`DrainReport::pdb_blocked_pods`] without deleting pods).
pub async fn drain_node(
    client: &Client,
    discovery: &DiscoveryCache,
    node_name: &str,
    options: &DrainOptions,
) -> Result<DrainReport, AppError> {
    drain_node_with_force(client, discovery, node_name, options, false).await
}

/// Same as [`drain_node`], with an explicit `force` toggle allowing eviction of unmanaged
/// standalone pods (matching `kubectl drain --force`).
pub async fn drain_node_with_force(
    client: &Client,
    discovery: &DiscoveryCache,
    node_name: &str,
    options: &DrainOptions,
    force: bool,
) -> Result<DrainReport, AppError> {
    let mut report = DrainReport {
        node_name: node_name.to_owned(),
        dry_run: options.dry_run,
        ..DrainReport::default()
    };

    let all_pods: Api<Pod> = Api::all(client.clone());
    let lp = ListParams::default().fields(&format!("spec.nodeName={node_name}"));
    let pod_list = all_pods
        .list(&lp)
        .await
        .map_err(|err| map_kube_error(&format!("list pods on node/{node_name}"), &err))?;

    // Phase 1: Preflight validation across ALL pods on the node BEFORE cordoning or evicting.
    let mut blockers: Vec<String> = Vec::new();
    let mut evict_candidates: Vec<(String, String, String)> = Vec::new();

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

        // Skip already-terminated Succeeded/Failed pods (e.g. completed Jobs with emptyDir).
        let is_terminated = pod
            .status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .is_some_and(|p| p == "Succeeded" || p == "Failed");
        if is_terminated {
            report.skipped_pods.push(qualified);
            continue;
        }

        // DaemonSet pods.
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
            if options.dry_run {
                report.risks.push(DrainPdbRisk {
                    pod_name: pod_name.clone(),
                    namespace: pod_ns.clone(),
                    pdb_name: None,
                    is_single_replica: false,
                    reason: "DaemonSet-managed pod blocks drain (enable ignore_daemonsets)"
                        .to_owned(),
                });
                report.skipped_pods.push(qualified);
            } else {
                blockers.push(format!(
                    "pod `{qualified}` is managed by a DaemonSet (enable ignore_daemonsets)"
                ));
            }
            continue;
        }

        // Guard emptyDir local data unless explicitly allowed.
        let has_emptydir = pod
            .spec
            .as_ref()
            .and_then(|s| s.volumes.as_ref())
            .is_some_and(|vols| vols.iter().any(|v| v.empty_dir.is_some()));
        let mut pod_blocked = false;
        if has_emptydir && !options.delete_emptydir_data {
            report.risks.push(DrainPdbRisk {
                pod_name: pod_name.clone(),
                namespace: pod_ns.clone(),
                pdb_name: None,
                is_single_replica: false,
                reason: "Pod uses emptyDir local storage".to_owned(),
            });
            if options.dry_run {
                report.skipped_pods.push(qualified.clone());
            } else {
                blockers.push(format!(
                    "pod `{qualified}` uses emptyDir local storage (enable delete_emptydir_data)"
                ));
            }
            pod_blocked = true;
        }

        // Guard unmanaged standalone pods unless forced.
        let is_standalone = pod
            .metadata
            .owner_references
            .as_ref()
            .is_none_or(Vec::is_empty);
        if is_standalone {
            report.risks.push(DrainPdbRisk {
                pod_name: pod_name.clone(),
                namespace: pod_ns.clone(),
                pdb_name: None,
                is_single_replica: true,
                reason: "Standalone pod without controller ownerReference will not be recreated"
                    .to_owned(),
            });
            if !force {
                if options.dry_run {
                    if !pod_blocked {
                        report.skipped_pods.push(qualified.clone());
                    }
                } else {
                    blockers.push(format!(
                        "pod `{qualified}` is not managed by a controller (requires force)"
                    ));
                }
                pod_blocked = true;
            }
        }

        if !pod_blocked {
            evict_candidates.push((pod_ns, pod_name, qualified));
        }
    }

    if !options.dry_run && !blockers.is_empty() {
        return Err(AppError::validation(format!(
            "cannot drain node `{node_name}`: {}",
            blockers.join("; ")
        )));
    }

    // Phase 2: Execution — cordon only after preflight succeeds, then evict (or dry-run evict).
    if options.cordon_first && !options.dry_run {
        cordon_node(client, discovery, node_name).await?;
        report.cordoned = true;
    }

    for (pod_ns, pod_name, qualified) in evict_candidates {
        let ns_pods: Api<Pod> = Api::namespaced(client.clone(), &pod_ns);
        let mut dp = DeleteParams::default();
        if let Some(grace) = options.grace_period_seconds {
            dp.grace_period_seconds = Some(u32::try_from(grace.max(0)).unwrap_or(0));
        }
        if options.dry_run {
            dp.dry_run = true;
        }
        let mut post_params = PostParams::default();
        if options.dry_run {
            post_params.dry_run = true;
        }
        let ep = EvictParams {
            delete_options: Some(dp),
            post_options: post_params,
        };

        match ns_pods.evict(&pod_name, &ep).await {
            Ok(_) => report.evicted_pods.push(qualified),
            Err(kube::Error::Api(status)) if status.code == 429 => {
                // PodDisruptionBudget blocked this eviction (both live and dry-run).
                report.pdb_blocked_pods.push(qualified);
                report.risks.push(DrainPdbRisk {
                    pod_name,
                    namespace: pod_ns,
                    pdb_name: None,
                    is_single_replica: false,
                    reason: format!("Blocked by PodDisruptionBudget: {}", status.message),
                });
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
        DeleteParams::background().grace_period(0)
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

fn is_valid_rfc1123_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

fn validate_rfc1123_dns_label(field: &str, value: &str) -> Result<(), AppError> {
    if !is_valid_rfc1123_dns_label(value) {
        return Err(AppError::validation(format!(
            "invalid {field} `{value}`: must be a valid RFC 1123 DNS label (`[a-z0-9-]`, max 63 chars)"
        )));
    }
    Ok(())
}

fn validate_rfc1123_dns_subdomain(field: &str, value: &str) -> Result<(), AppError> {
    if value.is_empty() || value.len() > 253 || !value.split('.').all(is_valid_rfc1123_dns_label) {
        return Err(AppError::validation(format!(
            "invalid {field} `{value}`: must be a valid RFC 1123 DNS subdomain (`[a-z0-9.-]`, max 253 chars)"
        )));
    }
    Ok(())
}

/// Requests a short-lived ServiceAccount bearer token via `authentication.k8s.io/v1` `TokenRequest`
/// (`POST /api/v1/namespaces/{ns}/serviceaccounts/{sa}/token`) and renders a self-contained
/// read-only kubeconfig YAML targeting `server_url`.
pub async fn export_service_account_kubeconfig(
    client: &Client,
    cluster_name: &str,
    server_url: &str,
    ca_data_base64: Option<&str>,
    namespace: &str,
    service_account: &str,
    expiration_seconds: u64,
) -> Result<String, AppError> {
    validate_rfc1123_dns_label("namespace", namespace)?;
    validate_rfc1123_dns_subdomain("service_account", service_account)?;
    let clamped_exp = expiration_seconds.clamp(600, 31_536_000);
    let uri = format!("/api/v1/namespaces/{namespace}/serviceaccounts/{service_account}/token");
    let body = serde_json::to_vec(&json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": {
            "expirationSeconds": clamped_exp
        }
    }))?;

    let req = Request::builder()
        .method("POST")
        .uri(&uri)
        .header("content-type", "application/json")
        .body(body)
        .map_err(|err| AppError::internal(format!("failed to build TokenRequest: {err}")))?;

    let resp_text = client.request_text(req).await.map_err(|err| {
        map_kube_error(
            &format!("TokenRequest for ServiceAccount {namespace}/{service_account}"),
            &err,
        )
    })?;

    let resp_json: Value = serde_json::from_str(&resp_text)?;
    let token = resp_json
        .pointer("/status/token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            AppError::internal(format!(
                "TokenRequest response for {namespace}/{service_account} contained no status.token"
            ))
        })?;

    let context_name = format!("{service_account}@{cluster_name}");
    let mut cluster_obj = Map::new();
    cluster_obj.insert("server".to_owned(), Value::String(server_url.to_owned()));
    if let Some(ca_b64) = ca_data_base64
        && !ca_b64.trim().is_empty()
    {
        cluster_obj.insert(
            "certificate-authority-data".to_owned(),
            Value::String(ca_b64.trim().to_owned()),
        );
    }

    let kubeconfig_val = json!({
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": context_name,
        "clusters": [{
            "name": cluster_name,
            "cluster": Value::Object(cluster_obj)
        }],
        "contexts": [{
            "name": context_name,
            "context": {
                "cluster": cluster_name,
                "namespace": namespace,
                "user": service_account
            }
        }],
        "users": [{
            "name": service_account,
            "user": {
                "token": token
            }
        }]
    });
    json_to_yaml(&kubeconfig_val)
}

/// Strictly validates and normalizes an absolute container path for opt-in file browser helpers,
/// rejecting traversal (`..`), backslashes (`\`), NUL/control characters, and non-absolute paths.
pub fn sanitize_container_path(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("container path must not be empty"));
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(AppError::validation(
            "container path contains forbidden control characters",
        ));
    }
    if trimmed.contains('\\') {
        return Err(AppError::validation(
            "container path must not contain backslashes (`\\`)",
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(AppError::validation(format!(
            "container path `{trimmed}` must be absolute (start with `/`)"
        )));
    }

    let mut normalized_parts: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                return Err(AppError::validation(format!(
                    "container path `{trimmed}` must not contain `..` traversal segments"
                )));
            }
            part => normalized_parts.push(part),
        }
    }

    if normalized_parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", normalized_parts.join("/")))
    }
}

/// Opt-in helper listing files inside a running Pod container via non-interactive `exec_pod`
/// (`ls -la -- <sanitized_path>`) with strictly bounded output capture and execution timeout.
pub async fn list_container_files(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    path: &str,
) -> Result<Vec<ContainerFileEntry>, AppError> {
    list_container_files_with_timeout(client, key, container, path, CONTAINER_FILE_EXEC_TIMEOUT)
        .await
}

async fn list_container_files_with_timeout(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    path: &str,
    timeout: Duration,
) -> Result<Vec<ContainerFileEntry>, AppError> {
    if key.kind.kind != "Pod" {
        return Err(AppError::validation(format!(
            "list_container_files only supports Pods, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("list_container_files requires a namespace"))?;
    let sanitized = sanitize_container_path(path)?;

    let opts = PodExecOptions {
        namespace: ns.to_owned(),
        pod: key.name.clone(),
        container: if container.trim().is_empty() {
            None
        } else {
            Some(container.to_owned())
        },
        command: vec![
            "ls".to_owned(),
            "-la".to_owned(),
            "--".to_owned(),
            sanitized.clone(),
        ],
        tty: false,
        stdin: false,
        stdout: true,
        stderr: true,
    };

    let (stdout_bytes, stderr_bytes) = tokio::time::timeout(timeout, async {
        let mut session = exec_pod(client, &opts).await?;
        let stdout_bytes = match session.take_stdout() {
            Some(mut reader) => {
                read_stream_bounded(&mut reader, MAX_CONTAINER_LIST_OUTPUT_BYTES).await
            }
            None => Vec::new(),
        };
        let stderr_bytes = match session.take_stderr() {
            Some(mut reader) => read_stream_bounded(&mut reader, 16 * 1024).await,
            None => Vec::new(),
        };
        drop(session.join().await);
        Ok::<(Vec<u8>, Vec<u8>), AppError>((stdout_bytes, stderr_bytes))
    })
    .await
    .map_err(|_| {
        AppError::new(
            ErrorKind::Network,
            format!(
                "container file listing timed out after {}ms for `{sanitized}`",
                timeout.as_millis()
            ),
        )
    })??;

    if stdout_bytes.is_empty() && !stderr_bytes.is_empty() {
        let err_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        if !err_msg.is_empty() {
            return Err(AppError::new(
                ErrorKind::Internal,
                format!("container file listing failed for `{sanitized}`: {err_msg}"),
            ));
        }
    }

    let text = String::from_utf8_lossy(&stdout_bytes);
    Ok(parse_ls_la_output(&sanitized, &text))
}

/// Opt-in helper reading a bounded prefix of a file inside a running Pod container via
/// non-interactive `exec_pod` (`cat -- <sanitized_path>`), strictly capping memory at
/// `max_bytes.clamp(1, MAX_CONTAINER_FILE_READ_BYTES)` and enforcing a bounded execution timeout.
pub async fn read_container_file(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    path: &str,
    max_bytes: usize,
) -> Result<ContainerFileContent, AppError> {
    read_container_file_with_timeout(
        client,
        key,
        container,
        path,
        max_bytes,
        CONTAINER_FILE_EXEC_TIMEOUT,
    )
    .await
}

async fn read_container_file_with_timeout(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    path: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<ContainerFileContent, AppError> {
    if key.kind.kind != "Pod" {
        return Err(AppError::validation(format!(
            "read_container_file only supports Pods, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("read_container_file requires a namespace"))?;
    let sanitized = sanitize_container_path(path)?;
    let limit = max_bytes.clamp(1, MAX_CONTAINER_FILE_READ_BYTES);

    let opts = PodExecOptions {
        namespace: ns.to_owned(),
        pod: key.name.clone(),
        container: if container.trim().is_empty() {
            None
        } else {
            Some(container.to_owned())
        },
        command: vec!["cat".to_owned(), "--".to_owned(), sanitized.clone()],
        tty: false,
        stdin: false,
        stdout: true,
        stderr: true,
    };

    let (raw, stderr_bytes, truncated) = tokio::time::timeout(timeout, async {
        let mut session = exec_pod(client, &opts).await?;
        let mut raw = match session.take_stdout() {
            Some(mut reader) => read_stream_bounded(&mut reader, limit + 1).await,
            None => Vec::new(),
        };
        let stderr_bytes = match session.take_stderr() {
            Some(mut reader) => read_stream_bounded(&mut reader, 16 * 1024).await,
            None => Vec::new(),
        };

        let truncated = raw.len() > limit;
        if truncated {
            raw.truncate(limit);
            session.abort();
        } else {
            drop(session.join().await);
        }
        Ok::<(Vec<u8>, Vec<u8>, bool), AppError>((raw, stderr_bytes, truncated))
    })
    .await
    .map_err(|_| {
        AppError::new(
            ErrorKind::Network,
            format!(
                "container file read timed out after {}ms for `{sanitized}`",
                timeout.as_millis()
            ),
        )
    })??;

    if raw.is_empty() && !stderr_bytes.is_empty() {
        let err_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        if !err_msg.is_empty() {
            return Err(AppError::new(
                ErrorKind::Internal,
                format!("container file read failed for `{sanitized}`: {err_msg}"),
            ));
        }
    }

    let total_bytes = raw.len() as u64;
    let bytes_base64 = base64_encode(&raw);
    let utf8_preview = String::from_utf8(raw).ok();

    Ok(ContainerFileContent {
        path: sanitized,
        bytes_base64,
        utf8_preview,
        truncated,
        total_bytes,
    })
}

async fn read_stream_bounded<R>(reader: &mut R, limit: usize) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while out.len() < limit {
        let to_read = buf.len().min(limit - out.len());
        match reader.read(&mut buf[..to_read]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

/// Parses POSIX / BusyBox `ls -la` directory listing lines into [`ContainerFileEntry`] records.
#[must_use]
pub fn parse_ls_la_output(dir_path: &str, output: &str) -> Vec<ContainerFileEntry> {
    let base = dir_path.trim_end_matches('/');
    let mut entries = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("total ") {
            continue;
        }
        // Standard `ls -la` columns: mode links owner group size mon day time_or_year name...
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 9 {
            continue;
        }
        let mode = parts[0];
        let first_char = mode.chars().next().unwrap_or('-');
        if !matches!(first_char, '-' | 'd' | 'l' | 'b' | 'c' | 'p' | 's') {
            continue;
        }
        let size_bytes = parts[4].parse::<u64>().unwrap_or(0);
        let modified_hint = Some(format!("{} {} {}", parts[5], parts[6], parts[7]));
        let raw_name = parts[8..].join(" ");
        let name = if first_char == 'l' {
            raw_name
                .split_once(" -> ")
                .map_or(raw_name.as_str(), |(n, _)| n)
                .to_owned()
        } else {
            raw_name
        };
        if name == "." || name == ".." || name.is_empty() {
            continue;
        }
        let full_path = if base.is_empty() {
            format!("/{name}")
        } else {
            format!("{base}/{name}")
        };
        entries.push(ContainerFileEntry {
            name,
            path: full_path,
            is_dir: first_char == 'd',
            size_bytes,
            mode: mode.to_owned(),
            modified_hint,
        });
    }
    entries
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

static MANUAL_JOB_SEQ: AtomicU64 = AtomicU64::new(0);

fn build_manual_cronjob_name(cronjob_name: &str) -> String {
    let seq = MANUAL_JOB_SEQ.fetch_add(1, Ordering::Relaxed) % 1_000;
    let ts = now_epoch_ms().unsigned_abs() % 1_000_000;
    let suffix = (ts.wrapping_mul(1_000).wrapping_add(seq)) % 1_000_000;
    let prefix: String = cronjob_name
        .chars()
        .take(45)
        .collect::<String>()
        .trim_matches(|c: char| c == '-' || c == '.')
        .to_owned();
    let safe_prefix = if prefix.is_empty()
        || !prefix
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        "cronjob".to_owned()
    } else {
        prefix
    };
    format!("{safe_prefix}-manual-{suffix:06}")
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
            | "ValidatingWebhookConfiguration"
            | "MutatingWebhookConfiguration"
            | "ValidatingAdmissionPolicy"
            | "ValidatingAdmissionPolicyBinding"
            | "RuntimeClass"
            | "VolumeAttachment"
            | "CSIDriver"
            | "CSINode"
            | "DeviceClass"
            | "ResourceSlice"
            | "APIService"
            | "CertificateSigningRequest"
            | "FlowSchema"
            | "PriorityLevelConfiguration"
            | "VolumeSnapshotClass"
            | "ComponentStatus"
            | "SelfSubjectAccessReview"
            | "SelfSubjectRulesReview"
            | "SubjectAccessReview"
            | "TokenReview"
            | "ClusterTrustBundle"
            | "IPAddress"
            | "ServiceCIDR"
    );
    (ar, !cluster_scoped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_multi_doc_manifests_in_dependency_order() {
        let docs = vec![
            json!({ "apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler", "metadata": { "name": "hpa" } }),
            json!({ "apiVersion": "apps/v1", "kind": "Deployment", "metadata": { "name": "web" } }),
            json!({ "apiVersion": "v1", "kind": "Service", "metadata": { "name": "web-svc" } }),
            json!({ "apiVersion": "v1", "kind": "ConfigMap", "metadata": { "name": "cfg" } }),
            json!({ "apiVersion": "v1", "kind": "ServiceAccount", "metadata": { "name": "sa" } }),
            json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "app-ns" } }),
            json!({ "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": { "name": "crds" } }),
        ];
        let sorted = sort_manifests_by_dependency(docs);
        let kinds: Vec<&str> = sorted
            .iter()
            .filter_map(|v| v.get("kind").and_then(Value::as_str))
            .collect();
        assert_eq!(
            kinds,
            vec![
                "Namespace",
                "CustomResourceDefinition",
                "ServiceAccount",
                "ConfigMap",
                "Service",
                "Deployment",
                "HorizontalPodAutoscaler"
            ]
        );
    }

    #[test]
    fn container_path_sanitization_blocks_traversal_and_control_chars() {
        assert_eq!(
            sanitize_container_path("/etc/nginx/").unwrap(),
            "/etc/nginx"
        );
        assert_eq!(sanitize_container_path("/").unwrap(), "/");
        assert_eq!(
            sanitize_container_path("/var/log//app.log").unwrap(),
            "/var/log/app.log"
        );
        assert!(sanitize_container_path("relative/path").is_err());
        assert!(sanitize_container_path("/etc/../shadow").is_err());
        assert!(sanitize_container_path("/tmp/foo\nbar").is_err());
        assert!(sanitize_container_path("/tmp/foo\0bar").is_err());
    }

    #[test]
    fn parses_ls_la_entries_cleanly() {
        let sample = "\
total 16
drwxr-xr-x 2 root root 4096 Jan 10 12:00 .
drwxr-xr-x 5 root root 4096 Jan 10 12:00 ..
drwxr-xr-x 2 root root 4096 Jan 10 12:01 conf.d
-rw-r--r-- 1 root root  512 Jan 10 12:02 nginx.conf
lrwxrwxrwx 1 root root   11 Jan 10 12:02 current -> nginx.conf
";
        let entries = parse_ls_la_output("/etc/nginx", sample);
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].path, "/etc/nginx/conf.d");
        assert!(!entries[1].is_dir);
        assert_eq!(entries[1].size_bytes, 512);
        assert_eq!(entries[2].name, "current");
    }

    #[tokio::test]
    async fn export_sa_kubeconfig_rejects_path_traversal_in_namespace_or_sa_name() {
        crate::error::ensure_rustls_provider();
        let cfg = kube::Config::new("http://127.0.0.1:1".parse().unwrap());
        let client = Client::try_from(cfg).unwrap();

        for bad in [
            "",
            "../kube-system",
            "default/../../secrets",
            "default\\evil",
            "default?foo=bar",
            "default#frag",
            "default space",
            "default\nnewline",
            "UPPER",
            "-leading-dash",
            "trailing-dash-",
            "a..b",
        ] {
            let err_ns = export_service_account_kubeconfig(
                &client,
                "prod",
                "https://api.example:6443",
                None,
                bad,
                "deployer",
                3600,
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_ns.kind,
                ErrorKind::Validation,
                "expected Validation error for namespace `{bad:?}`"
            );

            let err_sa = export_service_account_kubeconfig(
                &client,
                "prod",
                "https://api.example:6443",
                None,
                "default",
                bad,
                3600,
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_sa.kind,
                ErrorKind::Validation,
                "expected Validation error for service_account `{bad:?}`"
            );
        }
    }

    #[test]
    fn container_path_rejects_backslash_and_traversal() {
        for bad in [
            r"/tmp/..\evil.bat",
            r"/..\..\..\Windows\Startup\evil.bat",
            r"/var/log\app.log",
            "/etc/../shadow",
            "/tmp/a\0b",
            "/tmp/a\nb",
        ] {
            assert!(
                sanitize_container_path(bad).is_err(),
                "expected sanitize_container_path to reject `{bad:?}`"
            );
        }
    }

    #[tokio::test]
    async fn container_file_browser_enforces_exec_timeout() {
        crate::error::ensure_rustls_provider();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Accept TCP connections and stall forever without writing any response.
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let mut cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
        cfg.default_retry = false;
        let client = Client::try_from(cfg).unwrap();
        let key = ObjectKey {
            cluster_id: clustivo_types::ClusterId::from("test"),
            kind: ResourceKindRef::pod(),
            namespace: Some("default".to_owned()),
            name: "app-0".to_owned(),
            uid: clustivo_types::ResourceUid::new("uid-1"),
        };

        let list_err = list_container_files_with_timeout(
            &client,
            &key,
            "app",
            "/etc",
            Duration::from_millis(120),
        )
        .await
        .unwrap_err();
        assert!(
            list_err.message.contains("timed out"),
            "expected timeout error, got: {}",
            list_err.message
        );

        let read_err = read_container_file_with_timeout(
            &client,
            &key,
            "app",
            "/etc/hosts",
            1024,
            Duration::from_millis(120),
        )
        .await
        .unwrap_err();
        assert!(
            read_err.message.contains("timed out"),
            "expected timeout error, got: {}",
            read_err.message
        );

        stall_task.abort();
    }

    #[test]
    fn dom26_manual_cronjob_name_and_cluster_scoped_fallback() {
        // DOM-26: dotted 52-char CronJob name must produce valid RFC 1123 name <= 63 chars
        // with no `.-` sequence.
        let dotted = format!("{}.backup", "a".repeat(44));
        let name = build_manual_cronjob_name(&dotted);
        assert!(name.len() <= 63, "name too long: {name}");
        assert!(
            !name.contains(".-"),
            "invalid RFC 1123 sequence '.-' in {name}"
        );
        assert!(name.chars().next().unwrap().is_ascii_alphanumeric());
        assert!(name.chars().last().unwrap().is_ascii_alphanumeric());

        // Expanded cluster-scoped fallback table.
        let empty_disc = DiscoveryCache::new();
        let (_, vwc_ns) = resolve_manifest_api_resource(
            &empty_disc,
            "admissionregistration.k8s.io/v1",
            "ValidatingWebhookConfiguration",
        );
        assert!(!vwc_ns);
        let (_, rc_ns) =
            resolve_manifest_api_resource(&empty_disc, "node.k8s.io/v1", "RuntimeClass");
        assert!(!rc_ns);
    }

    #[tokio::test]
    async fn dom04_drain_node_preflight_terminated_jobs_standalone_and_dry_run_pdbs() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();
        let discovery = DiscoveryCache::new();
        discovery.refresh(&client).await.unwrap();

        // Add a DaemonSet pod, a normal owned pod, and an emptyDir pod on worker-1.
        server.upsert_object(
            "/api/v1/pods",
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "scratch-pod",
                    "namespace": "default",
                    "ownerReferences": [{ "apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rs-1", "uid": "uid-rs-1", "controller": true }]
                },
                "spec": {
                    "nodeName": "worker-1",
                    "volumes": [{ "name": "tmp", "emptyDir": {} }],
                    "containers": [{ "name": "app", "image": "busybox" }]
                },
                "status": { "phase": "Running" }
            }),
        );

        // (a) Preflight failure on emptyDir MUST NOT cordon node or evict web-0.
        let err = drain_node(&client, &discovery, "worker-1", &DrainOptions::default())
            .await
            .expect_err("drain must fail preflight on emptyDir pod");
        assert_eq!(err.kind, ErrorKind::Validation);
        let node = server.get_object("/api/v1/nodes", "", "worker-1").unwrap();
        assert_eq!(
            node.pointer("/spec/unschedulable").and_then(Value::as_bool),
            Some(false),
            "node must remain uncordoned after preflight failure"
        );
        assert!(
            server
                .get_object("/api/v1/pods", "default", "web-0")
                .is_some(),
            "web-0 must NOT be evicted when preflight fails"
        );

        // Remove running emptyDir pod; add Succeeded Job pod with emptyDir -> must NOT block!
        server.delete_object("/api/v1/pods", "default", "scratch-pod");
        server.upsert_object(
            "/api/v1/pods",
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "done-job-pod",
                    "namespace": "default",
                    "ownerReferences": [{ "apiVersion": "batch/v1", "kind": "Job", "name": "done-job", "uid": "uid-job-1", "controller": true }]
                },
                "spec": {
                    "nodeName": "worker-1",
                    "volumes": [{ "name": "tmp", "emptyDir": {} }],
                    "containers": [{ "name": "job", "image": "busybox" }]
                },
                "status": { "phase": "Succeeded" }
            }),
        );

        // (b) Dry-run evaluates PDBs accurately without cordoning or deleting pods!
        server.mark_pdb_protected("default", "web-0");
        let dry_opts = DrainOptions {
            dry_run: true,
            ..DrainOptions::default()
        };
        let dry_report = drain_node(&client, &discovery, "worker-1", &dry_opts)
            .await
            .unwrap();
        assert!(!dry_report.cordoned);
        assert!(
            dry_report
                .skipped_pods
                .contains(&"default/done-job-pod".to_owned())
        );
        assert!(
            dry_report
                .pdb_blocked_pods
                .contains(&"default/web-0".to_owned()),
            "dry-run must report PDB-blocked pods"
        );

        // (c) Standalone unmanaged pod is rejected unless force == true!
        server.upsert_object(
            "/api/v1/pods",
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "orphan-pod", "namespace": "default" },
                "spec": { "nodeName": "worker-1", "containers": [{ "name": "sh", "image": "busybox" }] },
                "status": { "phase": "Running" }
            }),
        );
        let standalone_err = drain_node(&client, &discovery, "worker-1", &DrainOptions::default())
            .await
            .expect_err("standalone unmanaged pod must be rejected without force");
        assert!(standalone_err.message.contains("orphan-pod"));
        assert!(
            server
                .get_object("/api/v1/pods", "default", "orphan-pod")
                .is_some()
        );

        // With force == true, drain succeeds and evicts orphan-pod while skipping done-job-pod.
        let forced = drain_node_with_force(
            &client,
            &discovery,
            "worker-1",
            &DrainOptions::default(),
            true,
        )
        .await
        .unwrap();
        assert!(forced.cordoned);
        assert!(
            forced
                .evicted_pods
                .contains(&"default/orphan-pod".to_owned())
        );
        assert!(
            forced
                .skipped_pods
                .contains(&"default/done-job-pod".to_owned())
        );
        server.shutdown();
    }

    #[tokio::test]
    async fn dom05_rollout_rollback_uses_rfc6902_patch_removing_rev2_fields() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();
        let discovery = DiscoveryCache::new();
        discovery.refresh(&client).await.unwrap();

        // Seed a fresh Deployment/rollback-app at Revision 2 with broken nodeSelector and bad annotation.
        server.upsert_object(
            "/apis/apps/v1/deployments",
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "rollback-app",
                    "namespace": "default",
                    "uid": "uid-deploy-rollback"
                },
                "spec": {
                    "replicas": 2,
                    "selector": { "matchLabels": { "app": "rollback-app" } },
                    "template": {
                        "metadata": {
                            "labels": { "app": "rollback-app" },
                            "annotations": { "broken.example.io/flag": "bad-v2" }
                        },
                        "spec": {
                            "nodeSelector": { "bad": "true" },
                            "containers": [{ "name": "nginx", "image": "nginx:1.28-broken" }]
                        }
                    }
                }
            }),
        );
        // Orphaned ReplicaSet from a deleted Deployment with the same name but different UID (must be ignored!).
        server.upsert_object(
            "/apis/apps/v1/replicasets",
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "rollback-app-orphan-rs",
                    "namespace": "default",
                    "annotations": { "deployment.kubernetes.io/revision": "99" },
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "rollback-app",
                        "uid": "uid-deleted-old-deploy",
                        "controller": true
                    }]
                },
                "spec": {
                    "template": {
                        "metadata": { "labels": { "app": "rollback-app" } },
                        "spec": { "containers": [{ "name": "nginx", "image": "nginx:stale-orphan" }] }
                    }
                }
            }),
        );
        // Revision 1 ReplicaSet (clean template without nodeSelector or broken annotation).
        server.upsert_object(
            "/apis/apps/v1/replicasets",
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "rollback-app-rs-1",
                    "namespace": "default",
                    "annotations": { "deployment.kubernetes.io/revision": "1" },
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "rollback-app",
                        "uid": "uid-deploy-rollback",
                        "controller": true
                    }]
                },
                "spec": {
                    "template": {
                        "metadata": {
                            "labels": { "app": "rollback-app", "pod-template-hash": "abc123" }
                        },
                        "spec": {
                            "containers": [{ "name": "nginx", "image": "nginx:1.27" }]
                        }
                    }
                }
            }),
        );
        // Revision 2 ReplicaSet.
        server.upsert_object(
            "/apis/apps/v1/replicasets",
            json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": {
                    "name": "rollback-app-rs-2",
                    "namespace": "default",
                    "annotations": { "deployment.kubernetes.io/revision": "2" },
                    "ownerReferences": [{
                        "apiVersion": "apps/v1",
                        "kind": "Deployment",
                        "name": "rollback-app",
                        "uid": "uid-deploy-rollback",
                        "controller": true
                    }]
                },
                "spec": {
                    "template": {
                        "metadata": {
                            "labels": { "app": "rollback-app", "pod-template-hash": "def456" },
                            "annotations": { "broken.example.io/flag": "bad-v2" }
                        },
                        "spec": {
                            "nodeSelector": { "bad": "true" },
                            "containers": [{ "name": "nginx", "image": "nginx:1.28-broken" }]
                        }
                    }
                }
            }),
        );

        let deploy_key = ObjectKey {
            cluster_id: clustivo_types::ClusterId::from("test"),
            kind: ResourceKindRef {
                group: "apps".to_owned(),
                version: "v1".to_owned(),
                kind: "Deployment".to_owned(),
                plural: "deployments".to_owned(),
                namespaced: true,
                ..ResourceKindRef::default()
            },
            namespace: Some("default".to_owned()),
            name: "rollback-app".to_owned(),
            uid: clustivo_types::ResourceUid::new("uid-deploy-rollback"),
        };

        // `Some(0)` must roll back to previous revision (rev 1) identically to `None`.
        let rev = rollout_rollback(&client, &discovery, &deploy_key, Some(0))
            .await
            .unwrap();
        assert_eq!(rev, 1);

        let patched = server
            .get_object("/apis/apps/v1/deployments", "default", "rollback-app")
            .unwrap();
        assert!(
            patched
                .pointer("/spec/template/spec/nodeSelector")
                .is_none(),
            "rev 2 nodeSelector MUST be completely removed by RFC 6902 replace"
        );
        assert!(
            patched
                .pointer("/spec/template/metadata/annotations/broken.example.io~1flag")
                .is_none(),
            "rev 2 broken annotation MUST be completely removed by RFC 6902 replace"
        );
        assert_eq!(
            patched
                .pointer("/spec/template/spec/containers/0/image")
                .and_then(Value::as_str),
            Some("nginx:1.27")
        );
        assert!(
            patched
                .pointer("/metadata/annotations/kubernetes.io~1change-cause")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("revision 1"))
        );
        server.shutdown();
    }

    #[tokio::test]
    async fn dom26_apply_yaml_unpacks_v1_list_documents() {
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();
        let discovery = DiscoveryCache::new();
        discovery.refresh(&client).await.unwrap();

        let list_yaml = r#"
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: cm-from-list-a
      namespace: default
    data:
      k: "v1"
  - apiVersion: v1
    kind: ConfigMap
    metadata:
      name: cm-from-list-b
      namespace: default
    data:
      k: "v2"
"#;
        let outcome = apply_yaml(&client, &discovery, list_yaml, false, false)
            .await
            .unwrap();
        assert_eq!(outcome.applied_objects.len(), 2);
        assert!(
            server
                .get_object("/api/v1/configmaps", "default", "cm-from-list-a")
                .is_some()
        );
        assert!(
            server
                .get_object("/api/v1/configmaps", "default", "cm-from-list-b")
                .is_some()
        );
        server.shutdown();
    }
}

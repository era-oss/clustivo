//! Resource read/write operations: YAML fetch (`managedFields` stripping), dependency-ordered
//! Server-Side Apply (`Patch::Apply` + `dry_run`), scale, rollout restart/pause/resume/rollback,
//! CronJob trigger/suspend, Pod eviction, safe PVC resize, default IngressClass toggle,
//! cordon/uncordon/PDB-aware drain, Node taints/labels, delete/force-delete, force-finalize,
//! in-place Secret Base64 decode/encode patching, ServiceAccount `TokenRequest` kubeconfig export,
//! and opt-in path-sanitized container file listing/reading.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clustivo_types::{
    AppError, ContainerFileContent, ContainerFileEntry, ContainerResizePolicy, ContainerTailChunk,
    CpuMillicores, DrainPdbRisk, ErrorKind, MemoryBytes, NodeTaintLabelPatch, ObjectKey,
    PodContainerResizeSpec, PodResizePreview, PodResizeStatus, ProgressiveDeliveryAction,
    ResourceKindRef,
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
    DecodedSecretEntry, base64_decode, base64_encode, build_secret_data_patch,
    build_secret_data_patch_raw, decode_secret_data_map, decode_secret_entries, format_rfc3339_utc,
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
        "ServiceAccount"
        | "ClusterRole"
        | "Role"
        | "ClusterRoleBinding"
        | "RoleBinding"
        | "StorageClass"
        | "VolumeAttributesClass"
        | "PriorityClass"
        | "IngressClass"
        | "GatewayClass"
        | "DeviceClass" => 1,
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
        | "MutatingWebhookConfiguration"
        | "ValidatingAdmissionPolicy"
        | "ValidatingAdmissionPolicyBinding"
        | "MutatingAdmissionPolicy"
        | "MutatingAdmissionPolicyBinding" => 5,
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

    for mut doc in docs {
        let with_applied_summary = |mut err: AppError, applied: &[String]| -> AppError {
            if !applied.is_empty() {
                let summary = format!(
                    " (partial multi-document apply: {} already applied: {})",
                    applied.len(),
                    applied.join(", ")
                );
                err.message.push_str(&summary);
                let detail = match err.detail.take() {
                    Some(prev) => format!("{prev}; already applied: {}", applied.join(", ")),
                    None => format!("already applied: {}", applied.join(", ")),
                };
                err.detail = Some(detail);
            }
            err
        };

        let api_version = match doc.get("apiVersion").and_then(Value::as_str) {
            Some(v) => v.to_owned(),
            None => {
                return Err(with_applied_summary(
                    AppError::validation("manifest is missing `apiVersion`"),
                    &applied_objects,
                ));
            }
        };
        let kind = match doc.get("kind").and_then(Value::as_str) {
            Some(k) => k.to_owned(),
            None => {
                return Err(with_applied_summary(
                    AppError::validation("manifest is missing `kind`"),
                    &applied_objects,
                ));
            }
        };
        let name = match doc
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        {
            Some(n) => n.to_owned(),
            None => {
                return Err(with_applied_summary(
                    AppError::validation("manifest is missing `metadata.name`"),
                    &applied_objects,
                ));
            }
        };
        let namespace = doc
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let (ar, namespaced) = resolve_manifest_api_resource(discovery, &api_version, &kind);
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
            // Strip stale `metadata.resourceVersion` on forced SSA apply so optimistic-concurrency
            // 409 Conflict checks do not reject "Keep Mine & Force SSA Apply" (`BUG-P2-03`).
            if let Some(meta) = doc.get_mut("metadata").and_then(Value::as_object_mut) {
                meta.remove("resourceVersion");
            }
        }

        // Always strip `metadata.managedFields` right before Server-Side Apply to avoid HTTP 422.
        strip_managed_fields_in_place(&mut doc);

        let result = api
            .patch(&name, &pp, &Patch::Apply(&doc))
            .await
            .map_err(|err| {
                with_applied_summary(
                    map_kube_error(&format!("apply {kind}/{name}"), &err),
                    &applied_objects,
                )
            })?;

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

/// Rolls a `Deployment`, `StatefulSet`, or `DaemonSet` back to `to_revision` (or the previous
/// revision when `None` / `Some(0)`) by copying the target `ReplicaSet` or `ControllerRevision`'s
/// `spec.template` onto the workload. Returns the revision number rolled back to.
pub async fn rollout_rollback(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    to_revision: Option<u32>,
) -> Result<u32, AppError> {
    let kind_name = key.kind.kind.as_str();
    if !matches!(kind_name, "Deployment" | "StatefulSet" | "DaemonSet") {
        return Err(AppError::validation(format!(
            "rollout rollback supports Deployment, StatefulSet, and DaemonSet, got {kind_name}"
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::validation(format!("{kind_name} rollback requires a namespace"))
        })?;

    let workload_api = dynamic_api_for_key(client, discovery, key)?;
    let workload = workload_api
        .get(&key.name)
        .await
        .map_err(|err| map_kube_error(&format!("get {}", key.display_qualified()), &err))?;
    let workload_uid = workload.metadata.uid.as_deref();

    let (target_rev, mut template) = if kind_name == "Deployment" {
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
                        && match workload_uid {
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

        let tpl = target_rs
            .data
            .pointer("/spec/template")
            .cloned()
            .ok_or_else(|| {
                AppError::validation(format!(
                    "ReplicaSet for revision {target_rev} is missing spec.template"
                ))
            })?;
        (target_rev, tpl)
    } else {
        // StatefulSet & DaemonSet history is stored in `apps/v1` `ControllerRevision`.
        let cr_kind = ResourceKindRef {
            group: "apps".to_owned(),
            version: "v1".to_owned(),
            kind: "ControllerRevision".to_owned(),
            plural: "controllerrevisions".to_owned(),
            namespaced: true,
            ..ResourceKindRef::default()
        };
        let (cr_ar, _) = discovery.api_resource_for(&cr_kind);
        let cr_api: Api<DynamicObject> = Api::namespaced_with(client.clone(), ns, &cr_ar);
        let cr_list = cr_api
            .list(&ListParams::default())
            .await
            .map_err(|err| map_kube_error(&format!("list controllerrevisions in {ns}"), &err))?;

        let mut owned_revs: Vec<(u64, DynamicObject)> = Vec::new();
        for cr in cr_list.items {
            let is_owned = cr.metadata.owner_references.as_ref().is_some_and(|refs| {
                refs.iter().any(|owner| {
                    owner.kind == kind_name
                        && owner.controller.unwrap_or(true)
                        && match workload_uid {
                            Some(uid) if !uid.is_empty() => owner.uid == uid,
                            _ => owner.name == key.name,
                        }
                })
            });
            if !is_owned {
                continue;
            }
            let rev = cr.data.get("revision").and_then(Value::as_u64);
            if let Some(r) = rev {
                owned_revs.push((r, cr));
            }
        }
        owned_revs.sort_by_key(|(rev, _)| *rev);

        let (target_rev, target_cr) = match to_revision.filter(|&r| r > 0) {
            Some(requested) => owned_revs
                .into_iter()
                .find(|(rev, _)| *rev == u64::from(requested))
                .ok_or_else(|| {
                    AppError::not_found(format!(
                        "{kind_name} `{ns}/{}` has no ControllerRevision for revision {requested}",
                        key.name
                    ))
                })?,
            None => {
                if owned_revs.len() < 2 {
                    return Err(AppError::validation(format!(
                        "{kind_name} `{ns}/{}` has no previous ControllerRevision to roll back to",
                        key.name
                    )));
                }
                owned_revs.remove(owned_revs.len() - 2)
            }
        };

        let tpl = target_cr
            .data
            .pointer("/data/spec/template")
            .cloned()
            .ok_or_else(|| {
                AppError::validation(format!(
                    "ControllerRevision for {kind_name} `{ns}/{}` revision {target_rev} is missing data.spec.template",
                    key.name
                ))
            })?;
        (target_rev, tpl)
    };

    // Strip revision/hash labels just like `kubectl rollout undo`.
    if let Some(labels) = template
        .pointer_mut("/metadata/labels")
        .and_then(Value::as_object_mut)
    {
        labels.remove("pod-template-hash");
        labels.remove("controller-revision-hash");
    }

    // Use RFC 6902 JSON Patch (`application/json-patch+json`) to replace `/spec/template`
    // wholesale so fields introduced by newer revisions (e.g. broken nodeSelector/annotations)
    // are genuinely removed rather than preserved by RFC 7396 merge semantics.
    let mut ops = Vec::with_capacity(3);
    if workload.metadata.annotations.is_none() {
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

    let pvc_phase = pvc
        .data
        .pointer("/status/phase")
        .and_then(Value::as_str)
        .unwrap_or("Unknown");
    if pvc_phase != "Bound" {
        return Err(AppError::validation(format!(
            "cannot resize PVC `{}`: current status.phase is `{pvc_phase}` (must be `Bound` before volume expansion; also requires StorageClass allowVolumeExpansion: true)",
            key.display_qualified()
        )));
    }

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

/// Previews an in-place vertical Pod resize via `PATCH /api/v1/namespaces/{ns}/pods/{name}/resize?dryRun=All`
/// (`F-20.5`, Kubernetes 1.33–1.35 `InPlacePodVerticalScaling`).
///
/// Validates all requested quantities, inspects each container's `spec.containers[*].resizePolicy`
/// (`NotRequired` vs `RestartContainer`) to determine restart impact, and returns clean `before_yaml`
/// / `after_yaml` (with `metadata.managedFields` stripped). On clusters where the `/resize`
/// subresource is absent or disabled (`404`/`405` or feature-disabled `422`), returns
/// `Ok(PodResizePreview { supported: false, unsupported_reason: Some(...), .. })`.
pub async fn preview_pod_resize(
    client: &Client,
    key: &ObjectKey,
    container_resizes: &[PodContainerResizeSpec],
) -> Result<PodResizePreview, AppError> {
    let (ns, pod_name) = validate_pod_resize_target(key)?;
    validate_pod_container_resizes(container_resizes)?;

    let pod_json = fetch_pod_raw_json(client, ns, pod_name).await?;
    let client_warnings = validate_pod_resize_against_live_pod(&pod_json, container_resizes)?;
    let mut before_clean = pod_json.clone();
    strip_managed_fields_in_place(&mut before_clean);
    let before_yaml = json_to_yaml(&before_clean)?;

    let (will_restart_containers, no_restart_containers) =
        classify_pod_resize_restart_impact(&pod_json, container_resizes);

    let patch_body = build_pod_resize_patch_body(Some(&pod_json), container_resizes)?;
    let uri = format!("/api/v1/namespaces/{ns}/pods/{pod_name}/resize?dryRun=All");
    let req = Request::builder()
        .method("PATCH")
        .uri(&uri)
        .header(
            http::header::CONTENT_TYPE,
            "application/strategic-merge-patch+json",
        )
        .body(patch_body)
        .map_err(|err| {
            AppError::internal(format!("failed to build pod resize preview request: {err}"))
        })?;

    match client.request_text(req).await {
        Ok(resp_text) => {
            let mut after_json: Value = serde_json::from_str(&resp_text)?;
            let mut server_status_resize = extract_pod_status_resize(&after_json);
            if !client_warnings.is_empty() {
                let warn_summary = client_warnings.join("; ");
                tracing::warn!(
                    pod = %key.display_qualified(),
                    warnings = %warn_summary,
                    "in-place pod resize preview client-side warning"
                );
                server_status_resize = Some(match server_status_resize {
                    Some(existing) => format!("{existing} (Warning: {warn_summary})"),
                    None => format!("Warning: {warn_summary}"),
                });
            }
            strip_managed_fields_in_place(&mut after_json);
            let after_yaml = json_to_yaml(&after_json)?;
            Ok(PodResizePreview {
                key: key.clone(),
                supported: true,
                unsupported_reason: None,
                before_yaml,
                after_yaml,
                will_restart_containers,
                no_restart_containers,
                server_status_resize,
            })
        }
        Err(kube::Error::Api(status))
            if status.code == 404
                || status.code == 405
                || (status.code == 422 && is_pod_resize_unsupported_message(&status.message)) =>
        {
            Ok(PodResizePreview {
                key: key.clone(),
                supported: false,
                unsupported_reason: Some(format!(
                    "In-place Pod vertical resize is not supported by this cluster (HTTP {}: {}). Requires Kubernetes >= 1.33 with InPlacePodVerticalScaling enabled.",
                    status.code, status.message
                )),
                before_yaml: before_yaml.clone(),
                after_yaml: before_yaml,
                will_restart_containers,
                no_restart_containers,
                server_status_resize: None,
            })
        }
        Err(err) => Err(map_kube_error(
            &format!("preview pod resize {}", key.display_qualified()),
            &err,
        )),
    }
}

/// Applies an in-place vertical Pod resize via live `PATCH /api/v1/namespaces/{ns}/pods/{name}/resize`
/// (`application/strategic-merge-patch+json`) and extracts `status.resize`, `allocatedResources`,
/// and `PodResize*` conditions from the returned Pod JSON (`F-20.5`).
pub async fn apply_pod_resize(
    client: &Client,
    key: &ObjectKey,
    container_resizes: &[PodContainerResizeSpec],
) -> Result<PodResizeStatus, AppError> {
    let (ns, pod_name) = validate_pod_resize_target(key)?;
    validate_pod_container_resizes(container_resizes)?;

    let existing_pod = fetch_pod_raw_json(client, ns, pod_name).await?;
    let _ = validate_pod_resize_against_live_pod(&existing_pod, container_resizes)?;
    let patch_body = build_pod_resize_patch_body(Some(&existing_pod), container_resizes)?;
    let uri = format!("/api/v1/namespaces/{ns}/pods/{pod_name}/resize");
    let req = Request::builder()
        .method("PATCH")
        .uri(&uri)
        .header(
            http::header::CONTENT_TYPE,
            "application/strategic-merge-patch+json",
        )
        .body(patch_body)
        .map_err(|err| AppError::internal(format!("failed to build pod resize request: {err}")))?;

    let resp_text = client.request_text(req).await.map_err(|err| {
        if let kube::Error::Api(status) = &err
            && (status.code == 404
                || status.code == 405
                || (status.code == 422 && is_pod_resize_unsupported_message(&status.message)))
        {
            return AppError::validation(format!(
                "cluster does not support in-place Pod vertical resize (HTTP {}: {}): requires Kubernetes >= 1.33 with InPlacePodVerticalScaling enabled",
                status.code, status.message
            ));
        }
        map_kube_error(&format!("apply pod resize {}", key.display_qualified()), &err)
    })?;

    let updated_json: Value = serde_json::from_str(&resp_text)?;
    Ok(extract_pod_resize_status(key, &updated_json))
}

/// Updates `spec.volumeAttributesClassName` on a `PersistentVolumeClaim` via JSON Merge Patch
/// (`F-20.5`, Kubernetes 1.34 GA `VolumeAttributesClass`).
///
/// Validates that `class_name` is a non-empty RFC 1123 DNS subdomain (dots allowed, max 253
/// chars per `storage.k8s.io/v1`) and returns clear guidance if the cluster or CSI driver does
/// not support `VolumeAttributesClass`.
pub async fn update_pvc_volume_attributes_class(
    client: &Client,
    key: &ObjectKey,
    class_name: &str,
) -> Result<(), AppError> {
    if key.kind.kind != "PersistentVolumeClaim" {
        return Err(AppError::validation(format!(
            "update_pvc_volume_attributes_class only supports PersistentVolumeClaim, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::validation("update_pvc_volume_attributes_class requires a namespace")
        })?;
    validate_rfc1123_dns_label("namespace", ns)?;
    validate_rfc1123_dns_subdomain("pvc", &key.name)?;

    let trimmed_class = class_name.trim();
    validate_rfc1123_dns_subdomain("volumeAttributesClassName", trimmed_class)?;

    let uri = format!(
        "/api/v1/namespaces/{ns}/persistentvolumeclaims/{}",
        key.name
    );
    let patch_body = serde_json::to_vec(&json!({
        "spec": {
            "volumeAttributesClassName": trimmed_class
        }
    }))?;
    let req = Request::builder()
        .method("PATCH")
        .uri(&uri)
        .header(http::header::CONTENT_TYPE, "application/merge-patch+json")
        .body(patch_body)
        .map_err(|err| {
            AppError::internal(format!(
                "failed to build PVC VolumeAttributesClass patch request: {err}"
            ))
        })?;

    client.request_text(req).await.map_err(|err| {
        if let kube::Error::Api(status) = &err
            && matches!(status.code, 400 | 404 | 422)
            && is_volume_attributes_class_unsupported_message(&status.message)
        {
            return AppError::validation(format!(
                "cluster does not support VolumeAttributesClass updates (HTTP {}: {}): requires Kubernetes >= 1.31 with VolumeAttributesClass enabled and a compatible CSI driver",
                status.code, status.message
            ));
        }
        map_kube_error(
            &format!(
                "update VolumeAttributesClass on {}",
                key.display_qualified()
            ),
            &err,
        )
    })?;
    Ok(())
}

fn validate_pod_resize_target(key: &ObjectKey) -> Result<(&str, &str), AppError> {
    if key.kind.kind != "Pod" {
        return Err(AppError::validation(format!(
            "in-place pod resize only supports Pods, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("in-place pod resize requires a namespace"))?;
    validate_rfc1123_dns_label("namespace", ns)?;
    validate_rfc1123_dns_subdomain("pod", &key.name)?;
    Ok((ns, key.name.as_str()))
}

fn validate_pod_container_resizes(
    container_resizes: &[PodContainerResizeSpec],
) -> Result<(), AppError> {
    if container_resizes.is_empty() {
        return Err(AppError::validation(
            "in-place pod resize requires at least one container resize specification",
        ));
    }
    let mut seen = HashSet::with_capacity(container_resizes.len());
    for spec in container_resizes {
        let name = spec.container_name.trim();
        if name.is_empty() {
            return Err(AppError::validation(
                "container_name in PodContainerResizeSpec must not be empty",
            ));
        }
        if !seen.insert(name.to_owned()) {
            return Err(AppError::validation(format!(
                "duplicate container `{name}` in PodContainerResizeSpec list"
            )));
        }
        let mut any_field = false;
        let mut parsed_cpu_req: Option<u64> = None;
        let mut parsed_cpu_lim: Option<u64> = None;
        let mut parsed_mem_req: Option<u64> = None;
        let mut parsed_mem_lim: Option<u64> = None;
        if let Some(ref cpu_req) = spec.cpu_request {
            let trimmed = cpu_req.trim();
            parsed_cpu_req = Some(
                CpuMillicores::parse_k8s(trimmed)
                    .map_err(|err| {
                        AppError::validation(format!(
                            "invalid cpu_request `{trimmed}` for container `{name}`: {err}"
                        ))
                    })?
                    .as_millicores(),
            );
            any_field = true;
        }
        if let Some(ref cpu_lim) = spec.cpu_limit {
            let trimmed = cpu_lim.trim();
            parsed_cpu_lim = Some(
                CpuMillicores::parse_k8s(trimmed)
                    .map_err(|err| {
                        AppError::validation(format!(
                            "invalid cpu_limit `{trimmed}` for container `{name}`: {err}"
                        ))
                    })?
                    .as_millicores(),
            );
            any_field = true;
        }
        if let Some(ref mem_req) = spec.memory_request {
            let trimmed = mem_req.trim();
            parsed_mem_req = Some(
                MemoryBytes::parse_k8s(trimmed)
                    .map_err(|err| {
                        AppError::validation(format!(
                            "invalid memory_request `{trimmed}` for container `{name}`: {err}"
                        ))
                    })?
                    .as_bytes(),
            );
            any_field = true;
        }
        if let Some(ref mem_lim) = spec.memory_limit {
            let trimmed = mem_lim.trim();
            parsed_mem_lim = Some(
                MemoryBytes::parse_k8s(trimmed)
                    .map_err(|err| {
                        AppError::validation(format!(
                            "invalid memory_limit `{trimmed}` for container `{name}`: {err}"
                        ))
                    })?
                    .as_bytes(),
            );
            any_field = true;
        }
        if let (Some(req_m), Some(lim_m)) = (parsed_cpu_req, parsed_cpu_lim)
            && req_m > lim_m
        {
            return Err(AppError::validation(format!(
                "container `{name}` cpu_request ({req_m}m) cannot exceed cpu_limit ({lim_m}m)"
            )));
        }
        if let (Some(req_b), Some(lim_b)) = (parsed_mem_req, parsed_mem_lim)
            && req_b > lim_b
        {
            return Err(AppError::validation(format!(
                "container `{name}` memory_request ({req_b}B) cannot exceed memory_limit ({lim_b}B)"
            )));
        }
        if !any_field {
            return Err(AppError::validation(format!(
                "container `{name}` must specify at least one CPU or memory request/limit to resize"
            )));
        }
    }
    Ok(())
}

/// Validates requested container resizes against the live Pod spec (`cpu_request <= cpu_limit`,
/// `memory_request <= memory_limit`) and returns client-side warnings if the resize would alter
/// the Pod's QoS class (`Guaranteed` / `Burstable` / `BestEffort`), which Kubernetes forbids
/// during in-place vertical scaling (`F-20.5`).
pub fn validate_pod_resize_against_live_pod(
    pod_json: &Value,
    container_resizes: &[PodContainerResizeSpec],
) -> Result<Vec<String>, AppError> {
    let parse_cpu_opt = |v: Option<&str>| -> Option<u64> {
        v.and_then(|s| CpuMillicores::parse_k8s(s.trim()).ok())
            .map(CpuMillicores::as_millicores)
    };
    let parse_mem_opt = |v: Option<&str>| -> Option<u64> {
        v.and_then(|s| MemoryBytes::parse_k8s(s.trim()).ok())
            .map(MemoryBytes::as_bytes)
    };

    let mut resize_by_name: BTreeMap<&str, &PodContainerResizeSpec> = BTreeMap::new();
    for spec in container_resizes {
        let name = spec.container_name.trim();
        resize_by_name.insert(name, spec);
        if let Some((container, _)) = find_pod_container(pod_json, name) {
            let eff_cpu_req = spec
                .cpu_request
                .as_deref()
                .and_then(|s| parse_cpu_opt(Some(s)))
                .or_else(|| {
                    parse_cpu_opt(
                        container
                            .pointer("/resources/requests/cpu")
                            .and_then(Value::as_str),
                    )
                });
            let eff_cpu_lim = spec
                .cpu_limit
                .as_deref()
                .and_then(|s| parse_cpu_opt(Some(s)))
                .or_else(|| {
                    parse_cpu_opt(
                        container
                            .pointer("/resources/limits/cpu")
                            .and_then(Value::as_str),
                    )
                });
            if let (Some(req_m), Some(lim_m)) = (eff_cpu_req, eff_cpu_lim)
                && req_m > lim_m
            {
                return Err(AppError::validation(format!(
                    "container `{name}` effective cpu_request ({req_m}m) cannot exceed cpu_limit ({lim_m}m)"
                )));
            }

            let eff_mem_req = spec
                .memory_request
                .as_deref()
                .and_then(|s| parse_mem_opt(Some(s)))
                .or_else(|| {
                    parse_mem_opt(
                        container
                            .pointer("/resources/requests/memory")
                            .and_then(Value::as_str),
                    )
                });
            let eff_mem_lim = spec
                .memory_limit
                .as_deref()
                .and_then(|s| parse_mem_opt(Some(s)))
                .or_else(|| {
                    parse_mem_opt(
                        container
                            .pointer("/resources/limits/memory")
                            .and_then(Value::as_str),
                    )
                });
            if let (Some(req_b), Some(lim_b)) = (eff_mem_req, eff_mem_lim)
                && req_b > lim_b
            {
                return Err(AppError::validation(format!(
                    "container `{name}` effective memory_request ({req_b}B) cannot exceed memory_limit ({lim_b}B)"
                )));
            }
        }
    }

    let mut warnings = Vec::new();
    let before_qos = compute_pod_qos_class(pod_json, None);
    let after_qos = compute_pod_qos_class(pod_json, Some(&resize_by_name));
    if let (Some(b), Some(a)) = (before_qos, after_qos)
        && b != a
    {
        warnings.push(format!(
            "Pod QoS class would change from {b} to {a}; Kubernetes forbids changing QoS class via in-place resize"
        ));
    }
    Ok(warnings)
}

fn compute_pod_qos_class(
    pod_json: &Value,
    overrides: Option<&BTreeMap<&str, &PodContainerResizeSpec>>,
) -> Option<&'static str> {
    let mut containers: Vec<&Value> = Vec::new();
    if let Some(arr) = pod_json
        .pointer("/spec/containers")
        .and_then(Value::as_array)
    {
        containers.extend(arr.iter());
    }
    if let Some(arr) = pod_json
        .pointer("/spec/initContainers")
        .and_then(Value::as_array)
    {
        containers.extend(arr.iter());
    }
    if containers.is_empty() {
        return None;
    }

    let mut any_resource = false;
    let mut all_guaranteed = true;

    for c in containers {
        let cname = c.get("name").and_then(Value::as_str).unwrap_or_default();
        let ov = overrides.and_then(|map| map.get(cname).copied());

        let cpu_req = ov
            .and_then(|s| s.cpu_request.as_deref())
            .or_else(|| c.pointer("/resources/requests/cpu").and_then(Value::as_str))
            .and_then(|s| CpuMillicores::parse_k8s(s.trim()).ok())
            .map(CpuMillicores::as_millicores)
            .filter(|&v| v > 0);
        let cpu_lim = ov
            .and_then(|s| s.cpu_limit.as_deref())
            .or_else(|| c.pointer("/resources/limits/cpu").and_then(Value::as_str))
            .and_then(|s| CpuMillicores::parse_k8s(s.trim()).ok())
            .map(CpuMillicores::as_millicores)
            .filter(|&v| v > 0);
        let mem_req = ov
            .and_then(|s| s.memory_request.as_deref())
            .or_else(|| {
                c.pointer("/resources/requests/memory")
                    .and_then(Value::as_str)
            })
            .and_then(|s| MemoryBytes::parse_k8s(s.trim()).ok())
            .map(MemoryBytes::as_bytes)
            .filter(|&v| v > 0);
        let mem_lim = ov
            .and_then(|s| s.memory_limit.as_deref())
            .or_else(|| {
                c.pointer("/resources/limits/memory")
                    .and_then(Value::as_str)
            })
            .and_then(|s| MemoryBytes::parse_k8s(s.trim()).ok())
            .map(MemoryBytes::as_bytes)
            .filter(|&v| v > 0);

        if cpu_req.is_some() || cpu_lim.is_some() || mem_req.is_some() || mem_lim.is_some() {
            any_resource = true;
        }
        // In Kubernetes, if limit is set and request is omitted, request defaults to limit.
        let eff_cpu_req = cpu_req.or(cpu_lim);
        let eff_mem_req = mem_req.or(mem_lim);
        let is_guaranteed = cpu_lim.is_some()
            && mem_lim.is_some()
            && eff_cpu_req == cpu_lim
            && eff_mem_req == mem_lim;
        if !is_guaranteed {
            all_guaranteed = false;
        }
    }

    if !any_resource {
        Some("BestEffort")
    } else if all_guaranteed {
        Some("Guaranteed")
    } else {
        Some("Burstable")
    }
}

async fn fetch_pod_raw_json(
    client: &Client,
    namespace: &str,
    pod_name: &str,
) -> Result<Value, AppError> {
    let uri = format!("/api/v1/namespaces/{namespace}/pods/{pod_name}");
    let req = Request::builder()
        .method("GET")
        .uri(&uri)
        .body(Vec::new())
        .map_err(|err| AppError::internal(format!("failed to build Pod GET request: {err}")))?;
    let body = client
        .request_text(req)
        .await
        .map_err(|err| map_kube_error(&format!("get pod {namespace}/{pod_name}"), &err))?;
    Ok(serde_json::from_str(&body)?)
}

fn find_pod_container<'a>(pod_json: &'a Value, name: &str) -> Option<(&'a Value, bool)> {
    if let Some(containers) = pod_json
        .pointer("/spec/containers")
        .and_then(Value::as_array)
        && let Some(found) = containers
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some(name))
    {
        return Some((found, false));
    }
    if let Some(init_containers) = pod_json
        .pointer("/spec/initContainers")
        .and_then(Value::as_array)
        && let Some(found) = init_containers
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some(name))
    {
        return Some((found, true));
    }
    None
}

fn extract_container_resize_policy(
    container_json: &Value,
    resource_name: &str,
) -> Option<ContainerResizePolicy> {
    let policies = container_json
        .get("resizePolicy")
        .and_then(Value::as_array)?;
    for policy in policies {
        let res = policy.get("resourceName").and_then(Value::as_str)?;
        if res.eq_ignore_ascii_case(resource_name) {
            return match policy.get("restartPolicy").and_then(Value::as_str) {
                Some("RestartContainer") => Some(ContainerResizePolicy::RestartContainer),
                Some(_) => Some(ContainerResizePolicy::NotRequired),
                None => None,
            };
        }
    }
    None
}

fn classify_pod_resize_restart_impact(
    pod_json: &Value,
    container_resizes: &[PodContainerResizeSpec],
) -> (Vec<String>, Vec<String>) {
    let mut will_restart = Vec::new();
    let mut no_restart = Vec::new();

    for spec in container_resizes {
        let name = spec.container_name.trim();
        let container_opt = find_pod_container(pod_json, name).map(|(c, _)| c);
        let cpu_policy = container_opt
            .and_then(|c| extract_container_resize_policy(c, "cpu"))
            .unwrap_or(spec.cpu_restart_policy);
        let mem_policy = container_opt
            .and_then(|c| extract_container_resize_policy(c, "memory"))
            .unwrap_or(spec.memory_restart_policy);

        let changes_cpu = spec.cpu_request.is_some() || spec.cpu_limit.is_some();
        let changes_mem = spec.memory_request.is_some() || spec.memory_limit.is_some();
        let restarts = (changes_cpu && cpu_policy == ContainerResizePolicy::RestartContainer)
            || (changes_mem && mem_policy == ContainerResizePolicy::RestartContainer);

        if restarts {
            will_restart.push(name.to_owned());
        } else {
            no_restart.push(name.to_owned());
        }
    }
    (will_restart, no_restart)
}

fn build_pod_resize_patch_body(
    pod_json: Option<&Value>,
    container_resizes: &[PodContainerResizeSpec],
) -> Result<Vec<u8>, AppError> {
    let mut main_containers = Vec::new();
    let mut init_containers = Vec::new();

    for spec in container_resizes {
        let name = spec.container_name.trim();
        let mut requests = Map::new();
        if let Some(ref cpu) = spec.cpu_request {
            requests.insert("cpu".to_owned(), Value::String(cpu.trim().to_owned()));
        }
        if let Some(ref mem) = spec.memory_request {
            requests.insert("memory".to_owned(), Value::String(mem.trim().to_owned()));
        }

        let mut limits = Map::new();
        if let Some(ref cpu) = spec.cpu_limit {
            limits.insert("cpu".to_owned(), Value::String(cpu.trim().to_owned()));
        }
        if let Some(ref mem) = spec.memory_limit {
            limits.insert("memory".to_owned(), Value::String(mem.trim().to_owned()));
        }

        let mut resources = Map::new();
        if !requests.is_empty() {
            resources.insert("requests".to_owned(), Value::Object(requests));
        }
        if !limits.is_empty() {
            resources.insert("limits".to_owned(), Value::Object(limits));
        }

        let entry = json!({
            "name": name,
            "resources": Value::Object(resources)
        });

        let is_init = pod_json
            .and_then(|pod| find_pod_container(pod, name))
            .is_some_and(|(_, init)| init);
        if is_init {
            init_containers.push(entry);
        } else {
            main_containers.push(entry);
        }
    }

    let mut spec_map = Map::new();
    if !main_containers.is_empty() {
        spec_map.insert("containers".to_owned(), Value::Array(main_containers));
    }
    if !init_containers.is_empty() {
        spec_map.insert("initContainers".to_owned(), Value::Array(init_containers));
    }
    Ok(serde_json::to_vec(
        &json!({ "spec": Value::Object(spec_map) }),
    )?)
}

fn is_pod_resize_unsupported_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("inplacepodverticalscaling")
        || lower.contains("feature gate")
        || (lower.contains("subresource")
            && (lower.contains("not found")
                || lower.contains("not supported")
                || lower.contains("not enabled")
                || lower.contains("disabled")
                || lower.contains("unknown")))
        || (lower.contains("/resize") && lower.contains("not found"))
}

fn is_volume_attributes_class_unsupported_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("volumeattributesclass")
        || lower.contains("unknown field")
        || lower.contains("strict decoding")
        || lower.contains("feature")
        || lower.contains("disabled")
        || lower.contains("not enabled")
        || lower.contains("unsupported")
        || lower.contains("immutable")
}

fn extract_pod_status_resize(pod_json: &Value) -> Option<String> {
    if let Some(s) = pod_json
        .pointer("/status/resize")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return Some(s.trim().to_owned());
    }
    let conditions = pod_json
        .pointer("/status/conditions")
        .and_then(Value::as_array)?;
    for cond in conditions {
        let cond_type = cond.get("type").and_then(Value::as_str).unwrap_or_default();
        let cond_status = cond
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !cond_status.eq_ignore_ascii_case("true") {
            continue;
        }
        if cond_type == "PodResizeInProgress" {
            return Some("InProgress".to_owned());
        }
        if cond_type == "PodResizePending" {
            let reason = cond
                .get("reason")
                .and_then(Value::as_str)
                .filter(|r| !r.trim().is_empty())
                .unwrap_or("Proposed");
            return Some(reason.to_owned());
        }
    }
    None
}

fn extract_pod_resize_status(key: &ObjectKey, pod_json: &Value) -> PodResizeStatus {
    let status_resize = extract_pod_status_resize(pod_json);
    let mut allocated_resources: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    // Handle direct `status.allocatedResources` map (either container->resources or flat resource->qty).
    if let Some(alloc_obj) = pod_json
        .pointer("/status/allocatedResources")
        .and_then(Value::as_object)
    {
        for (k, v) in alloc_obj {
            if let Some(nested) = v.as_object() {
                let entry = allocated_resources.entry(k.clone()).or_default();
                for (rk, rv) in nested {
                    if let Some(qty) = rv.as_str() {
                        entry.insert(rk.clone(), qty.to_owned());
                    }
                }
            } else if let Some(qty) = v.as_str() {
                allocated_resources
                    .entry("_pod".to_owned())
                    .or_default()
                    .insert(k.clone(), qty.to_owned());
            }
        }
    }

    // Extract standard K8s 1.33-1.35 `status.containerStatuses[*].allocatedResources`
    // and `status.initContainerStatuses[*].allocatedResources`.
    for ptr in ["/status/containerStatuses", "/status/initContainerStatuses"] {
        if let Some(statuses) = pod_json.pointer(ptr).and_then(Value::as_array) {
            for st in statuses {
                let Some(cname) = st.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(alloc) = st.get("allocatedResources").and_then(Value::as_object) {
                    let entry = allocated_resources.entry(cname.to_owned()).or_default();
                    for (rk, rv) in alloc {
                        if let Some(qty) = rv.as_str() {
                            entry.insert(rk.clone(), qty.to_owned());
                        }
                    }
                }
            }
        }
    }

    let mut conditions = Vec::new();
    if let Some(cond_list) = pod_json
        .pointer("/status/conditions")
        .and_then(Value::as_array)
    {
        for cond in cond_list {
            let cond_type = cond.get("type").and_then(Value::as_str).unwrap_or_default();
            if !cond_type.starts_with("PodResize") {
                continue;
            }
            let cond_status = cond
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("Unknown");
            let reason = cond
                .get("reason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let message = cond
                .get("message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let formatted = match (reason, message) {
                (Some(r), Some(m)) => format!("{cond_type}={cond_status} ({r}): {m}"),
                (Some(r), None) => format!("{cond_type}={cond_status} ({r})"),
                (None, Some(m)) => format!("{cond_type}={cond_status}: {m}"),
                (None, None) => format!("{cond_type}={cond_status}"),
            };
            conditions.push(formatted);
        }
    }

    PodResizeStatus {
        key: key.clone(),
        status_resize,
        allocated_resources,
        conditions,
    }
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

/// Fetches a Kubernetes `Secret` and decodes its `.data` keys into binary-safe
/// [`DecodedSecretEntry`] records (`BUG-P1-01`).
pub async fn reveal_secret_entries(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
) -> Result<Vec<DecodedSecretEntry>, AppError> {
    if !(key.kind.group.is_empty() && key.kind.kind == "Secret") {
        return Err(AppError::validation(format!(
            "reveal_secret_entries only supports core v1 Secrets, got {}",
            key.kind.canonical_key()
        )));
    }
    let (_, raw_json) = fetch_resource_yaml(client, discovery, key, true).await?;
    Ok(decode_secret_entries(&raw_json))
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

/// Updates/deletes keys in a Kubernetes `Secret` in place using validated raw RFC 4648 Base64
/// payloads without requiring UTF-8 conversion, returning binary-safe [`DecodedSecretEntry`]
/// records (`BUG-P1-01`).
pub async fn patch_secret_data_raw(
    client: &Client,
    discovery: &DiscoveryCache,
    key: &ObjectKey,
    updates_base64: &BTreeMap<String, String>,
    removals: &[String],
) -> Result<Vec<DecodedSecretEntry>, AppError> {
    if !(key.kind.group.is_empty() && key.kind.kind == "Secret") {
        return Err(AppError::validation(format!(
            "patch_secret_data_raw only supports core v1 Secrets, got {}",
            key.kind.canonical_key()
        )));
    }
    let api = dynamic_api_for_key(client, discovery, key)?;
    let patch = build_secret_data_patch_raw(updates_base64, removals)?;
    let updated = api
        .patch(&key.name, &PatchParams::default(), &Patch::Merge(&patch))
        .await
        .map_err(|err| {
            map_kube_error(&format!("patch secret {}", key.display_qualified()), &err)
        })?;
    let json = serde_json::to_value(&updated)?;
    Ok(decode_secret_entries(&json))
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

    let run_ls = |flag: &str| {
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
                flag.to_owned(),
                "--".to_owned(),
                sanitized.clone(),
            ],
            tty: false,
            stdin: false,
            stdout: true,
            stderr: true,
        };
        let sanitized_ref = &sanitized;
        async move {
            tokio::time::timeout(timeout, async {
                let mut session = exec_pod(client, &opts).await?;
                let stdout_opt = session.take_stdout();
                let stderr_opt = session.take_stderr();
                let (stdout_bytes, stderr_bytes) = tokio::join!(
                    async move {
                        match stdout_opt {
                            Some(mut reader) => {
                                read_stream_bounded(&mut reader, MAX_CONTAINER_LIST_OUTPUT_BYTES)
                                    .await
                            }
                            None => Vec::new(),
                        }
                    },
                    async move {
                        match stderr_opt {
                            Some(mut reader) => read_stream_draining(&mut reader, 16 * 1024).await,
                            None => Vec::new(),
                        }
                    }
                );
                drop(session.join().await);
                Ok::<(Vec<u8>, Vec<u8>), AppError>((stdout_bytes, stderr_bytes))
            })
            .await
            .map_err(|_| {
                AppError::new(
                    ErrorKind::Network,
                    format!(
                        "container file listing timed out after {}ms for `{sanitized_ref}`",
                        timeout.as_millis()
                    ),
                )
            })?
        }
    };

    // Prefer `ls -laL` so directory symlinks (e.g. `/var/run`, `/bin`) resolve to `d` entries;
    // fall back to `ls -la` if `-L` produces empty stdout (e.g. directory containing only dangling
    // symlinks or minimal `ls` without `-L`).
    let (mut stdout_bytes, mut stderr_bytes) = run_ls("-laL").await?;
    if stdout_bytes.is_empty() && !stderr_bytes.is_empty() {
        let (fb_stdout, fb_stderr) = run_ls("-la").await?;
        if !fb_stdout.is_empty() || fb_stderr.is_empty() {
            stdout_bytes = fb_stdout;
            stderr_bytes = fb_stderr;
        }
    }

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
        let stdout_opt = session.take_stdout();
        let stderr_opt = session.take_stderr();
        let stdout_truncated = tokio_util::sync::CancellationToken::new();
        let stderr_cancel = stdout_truncated.clone();
        let (mut raw, stderr_bytes) = tokio::join!(
            async move {
                match stdout_opt {
                    Some(mut reader) => {
                        let bytes = read_stream_bounded(&mut reader, limit + 1).await;
                        if bytes.len() > limit {
                            stdout_truncated.cancel();
                        }
                        bytes
                    }
                    None => Vec::new(),
                }
            },
            async move {
                match stderr_opt {
                    Some(mut reader) => {
                        tokio::select! {
                            biased;
                            () = stderr_cancel.cancelled() => Vec::new(),
                            out = read_stream_draining(&mut reader, 16 * 1024) => out,
                        }
                    }
                    None => Vec::new(),
                }
            }
        );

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

/// Maximum tar archive download size for container directory/file export (`64 MiB`, `F-21.6`).
pub const MAX_CONTAINER_TAR_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Maximum upload payload size for container file upload (`16 MiB`, `F-21.6`).
pub const MAX_CONTAINER_FILE_UPLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Creates an on-demand Velero `Backup` (`velero.io/v1`) CR (`F-21.4`).
pub async fn create_velero_backup(
    client: &Client,
    namespace: &str,
    name: &str,
    included_namespaces: &[String],
    ttl: Option<&str>,
) -> Result<DynamicObject, AppError> {
    let ns = namespace.trim();
    let backup_name = name.trim();
    if ns.is_empty() || backup_name.is_empty() {
        return Err(AppError::validation(
            "Velero backup namespace and name must not be empty",
        ));
    }
    let ar = ApiResource {
        group: "velero.io".to_owned(),
        version: "v1".to_owned(),
        api_version: "velero.io/v1".to_owned(),
        kind: "Backup".to_owned(),
        plural: "backups".to_owned(),
    };
    let mut spec = Map::new();
    let cleaned_ns: Vec<Value> = included_namespaces
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_owned()))
        .collect();
    if !cleaned_ns.is_empty() {
        spec.insert("includedNamespaces".to_owned(), Value::Array(cleaned_ns));
    }
    if let Some(ttl_val) = ttl.map(str::trim).filter(|s| !s.is_empty()) {
        spec.insert("ttl".to_owned(), Value::String(ttl_val.to_owned()));
    }
    let manifest = json!({
        "apiVersion": "velero.io/v1",
        "kind": "Backup",
        "metadata": {
            "name": backup_name,
            "namespace": ns,
        },
        "spec": spec,
    });
    let obj: DynamicObject = serde_json::from_value(manifest).map_err(|err| {
        AppError::internal(format!("failed building Velero Backup manifest: {err}"))
    })?;
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), ns, &ar);
    api.create(&PostParams::default(), &obj)
        .await
        .map_err(|err| map_kube_error(&format!("create Velero Backup {ns}/{backup_name}"), &err))
}

/// Applies an RFC 7396 merge patch (`Patch::Merge`) to trigger a Flagger `Canary` progressive
/// delivery action (`F-21.4`).
pub async fn patch_flagger_canary(
    client: &Client,
    key: &ObjectKey,
    action: ProgressiveDeliveryAction,
) -> Result<DynamicObject, AppError> {
    let ns = key
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("patch_flagger_canary requires a namespace"))?;
    let ar = ApiResource {
        group: if key.kind.group.trim().is_empty() {
            "flagger.app".to_owned()
        } else {
            key.kind.group.trim().to_owned()
        },
        version: if key.kind.version.trim().is_empty() {
            "v1beta1".to_owned()
        } else {
            key.kind.version.trim().to_owned()
        },
        api_version: format!(
            "{}/{}",
            if key.kind.group.trim().is_empty() {
                "flagger.app"
            } else {
                key.kind.group.trim()
            },
            if key.kind.version.trim().is_empty() {
                "v1beta1"
            } else {
                key.kind.version.trim()
            }
        ),
        kind: "Canary".to_owned(),
        plural: "canaries".to_owned(),
    };
    let patch_body = match action {
        ProgressiveDeliveryAction::Promote => json!({
            "spec": { "analysis": { "stepWeightPromotion": 100 } },
            "metadata": { "annotations": { "flagger.app/promote": "true" } }
        }),
        ProgressiveDeliveryAction::PromoteFull => json!({
            "spec": { "analysis": { "stepWeight": 100 } },
            "metadata": { "annotations": { "flagger.app/promote": "true", "clustivo.dev/action": "promote-full" } }
        }),
        ProgressiveDeliveryAction::Abort => json!({
            "spec": { "suspend": true },
            "metadata": { "annotations": { "flagger.app/abort": "true" } }
        }),
        ProgressiveDeliveryAction::Retry => json!({
            "spec": { "suspend": false },
            "metadata": { "annotations": { "flagger.app/abort": null, "flagger.app/retry": format!("{}", now_epoch_ms()) } }
        }),
    };
    let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), ns, &ar);
    api.patch(
        &key.name,
        &PatchParams::apply(SSA_FIELD_MANAGER),
        &Patch::Merge(&patch_body),
    )
    .await
    .map_err(|err| {
        map_kube_error(
            &format!("patch Flagger Canary {ns}/{} ({action:?})", key.name),
            &err,
        )
    })
}

/// Streams bounded non-interactive `tail -n <lines> -F -- <sanitized_path>` output from a running
/// Pod container (`F-21.6`), emitting [`ContainerTailChunk`] frames until `cancel` fires or EOF.
pub async fn tail_container_file_lines(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    path: &str,
    lines: usize,
    tx: tokio::sync::mpsc::Sender<ContainerTailChunk>,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<(), AppError> {
    if key.kind.kind != "Pod" {
        return Err(AppError::validation(format!(
            "tail_container_file_lines only supports Pods, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("tail_container_file_lines requires a namespace"))?;
    let sanitized = sanitize_container_path(path)?;
    let clamped_lines = lines.clamp(1, 5_000);

    let opts = PodExecOptions {
        namespace: ns.to_owned(),
        pod: key.name.clone(),
        container: if container.trim().is_empty() {
            None
        } else {
            Some(container.to_owned())
        },
        command: vec![
            "tail".to_owned(),
            "-n".to_owned(),
            clamped_lines.to_string(),
            "-F".to_owned(),
            "--".to_owned(),
            sanitized.clone(),
        ],
        tty: false,
        stdin: false,
        stdout: true,
        stderr: true,
    };

    let mut session = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(()),
        res = exec_pod(client, &opts) => res?,
    };
    let Some(mut stdout) = session.take_stdout() else {
        session.abort();
        return Ok(());
    };

    let mut buf = [0u8; 8192];
    let mut pending = String::new();
    let mut eof = false;

    loop {
        let n = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                session.abort();
                break;
            }
            res = stdout.read(&mut buf) => match res {
                Ok(0) => {
                    eof = true;
                    0
                }
                Ok(n) => n,
                Err(_) => {
                    eof = true;
                    0
                }
            }
        };
        if n > 0 {
            pending.push_str(&String::from_utf8_lossy(&buf[..n]));
            let mut batch = Vec::new();
            while let Some(pos) = pending.find('\n') {
                let line = pending[..pos].trim_end_matches('\r').to_owned();
                pending.drain(..=pos);
                batch.push(line);
                if batch.len() >= 128 {
                    break;
                }
            }
            if !batch.is_empty() {
                let chunk = ContainerTailChunk {
                    key: key.clone(),
                    container: container.to_owned(),
                    path: sanitized.clone(),
                    lines: batch,
                    eof: false,
                };
                if tx.send(chunk).await.is_err() {
                    session.abort();
                    return Ok(());
                }
            }
        }
        if eof {
            let mut final_lines = Vec::new();
            if !pending.is_empty() {
                final_lines.push(pending.trim_end_matches('\r').to_owned());
            }
            drop(
                tx.send(ContainerTailChunk {
                    key: key.clone(),
                    container: container.to_owned(),
                    path: sanitized.clone(),
                    lines: final_lines,
                    eof: true,
                })
                .await,
            );
            drop(session.join().await);
            break;
        }
    }
    Ok(())
}

fn exec_status_failure_error(
    op_label: &str,
    status: &k8s_openapi::apimachinery::pkg::apis::meta::v1::Status,
    stderr_bytes: &[u8],
) -> Option<AppError> {
    let exit_code = status
        .details
        .as_ref()
        .and_then(|d| d.causes.as_ref())
        .and_then(|causes| {
            causes.iter().find(|c| {
                c.reason
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case("ExitCode"))
            })
        })
        .and_then(|c| c.message.as_deref());
    let is_failure = status
        .status
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("Failure"))
        || status
            .reason
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("NonZeroExitCode"))
        || exit_code.is_some_and(|code| code != "0");
    if !is_failure {
        return None;
    }

    let stderr_msg = String::from_utf8_lossy(stderr_bytes).trim().to_owned();
    let status_msg = status
        .message
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let detail = match (exit_code, status_msg, stderr_msg.as_str()) {
        (Some(code), Some(msg), err) if !err.is_empty() => {
            format!("exit code {code}: {msg}; stderr: {err}")
        }
        (Some(code), None, err) if !err.is_empty() => format!("exit code {code}: {err}"),
        (Some(code), Some(msg), _) => format!("exit code {code}: {msg}"),
        (Some(code), None, _) => format!("exit code {code}"),
        (None, Some(msg), err) if !err.is_empty() => format!("{msg}; stderr: {err}"),
        (None, Some(msg), _) => msg.to_owned(),
        (None, None, err) if !err.is_empty() => err.to_owned(),
        (None, None, _) => "remote exec reported failure status".to_owned(),
    };
    Some(AppError::new(
        ErrorKind::Internal,
        format!("{op_label} failed ({detail})"),
    ))
}

async fn exec_pod_attached(
    client: &Client,
    opts: &PodExecOptions,
) -> Result<kube::api::AttachedProcess, AppError> {
    if opts.command.is_empty() {
        return Err(AppError::validation(
            "exec command must contain at least one argument",
        ));
    }
    let pods: Api<Pod> = Api::namespaced(client.clone(), &opts.namespace);
    let ap = kube::api::AttachParams {
        container: opts.container.clone().filter(|c| !c.is_empty()),
        stdin: opts.stdin,
        stdout: opts.stdout,
        stderr: if opts.tty { false } else { opts.stderr },
        tty: opts.tty,
        ..kube::api::AttachParams::default()
    };
    pods.exec(&opts.pod, opts.command.clone(), &ap)
        .await
        .map_err(|err| map_kube_error(&format!("exec {}/{}", opts.namespace, opts.pod), &err))
}

/// Validates, deduplicates, and builds the `tar cf - ...` argv for one or more container paths.
///
/// Returns `(tar_argv, sanitized_paths)`.
/// - Single path uses `tar cf - -C <parent> -- <name>`.
/// - Multiple paths use `tar cf - -C <parent1> <safe_name1> -C <parent2> <safe_name2> ...`
///   (prefixing names that start with `-` with `./`) so `--` never disables subsequent `-C`
///   switches in GNU or BusyBox `tar`.
pub fn build_container_tar_args(paths: &[String]) -> Result<(Vec<String>, Vec<String>), AppError> {
    let mut sanitized_paths = Vec::new();
    let mut seen = HashSet::new();
    for raw in paths {
        if raw.trim().is_empty() {
            continue;
        }
        let sanitized = sanitize_container_path(raw)?;
        if seen.insert(sanitized.clone()) {
            sanitized_paths.push(sanitized);
        }
    }
    if sanitized_paths.is_empty() {
        return Err(AppError::validation(
            "download_container_tar_archive requires at least one path",
        ));
    }

    let mut targets = Vec::with_capacity(sanitized_paths.len());
    for sanitized in &sanitized_paths {
        let (parent_dir, target_name) = if sanitized == "/" {
            ("/".to_owned(), ".".to_owned())
        } else if let Some(idx) = sanitized.rfind('/') {
            let p = if idx == 0 { "/" } else { &sanitized[..idx] };
            (p.to_owned(), sanitized[idx + 1..].to_owned())
        } else {
            ("/".to_owned(), sanitized.clone())
        };
        if target_name.is_empty() || target_name == ".." {
            return Err(AppError::validation(format!(
                "invalid container tar target `{sanitized}`"
            )));
        }
        targets.push((parent_dir, target_name));
    }

    let mut argv = vec!["tar".to_owned(), "cf".to_owned(), "-".to_owned()];
    if targets.len() == 1 {
        let (parent_dir, target_name) = targets.remove(0);
        argv.push("-C".to_owned());
        argv.push(parent_dir);
        argv.push("--".to_owned());
        argv.push(target_name);
    } else {
        for (parent_dir, target_name) in targets {
            let safe_name = if target_name.starts_with('-') {
                format!("./{target_name}")
            } else {
                target_name
            };
            argv.push("-C".to_owned());
            argv.push(parent_dir);
            argv.push(safe_name);
        }
    }
    Ok((argv, sanitized_paths))
}

/// Downloads a bounded tar archive (`tar cf - -C <parent> -- <name>`) up to 64 MiB from a
/// running Pod container over strictly sanitized paths (`F-21.6`).
pub async fn download_container_tar_archive(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    path: &str,
) -> Result<Vec<u8>, AppError> {
    download_container_tar_archive_multi(client, key, container, &[path.to_owned()]).await
}

/// Downloads a bounded tar archive containing one or more strictly sanitized container paths
/// (capped at 64 MiB) from a running Pod container (`F-21.6`, `BUG-04`, `BUG-06`).
///
/// Checks the remote exec join result and Kubernetes `Status` exit code; any non-zero exit
/// status or mid-stream exec error discards partial stdout and returns `Err`.
pub async fn download_container_tar_archive_multi(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    paths: &[String],
) -> Result<Vec<u8>, AppError> {
    if key.kind.kind != "Pod" {
        return Err(AppError::validation(format!(
            "download_container_tar_archive only supports Pods, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::validation("download_container_tar_archive requires a namespace")
        })?;
    let (command, sanitized_paths) = build_container_tar_args(paths)?;
    let label_paths = sanitized_paths.join(", ");

    let opts = PodExecOptions {
        namespace: ns.to_owned(),
        pod: key.name.clone(),
        container: if container.trim().is_empty() {
            None
        } else {
            Some(container.to_owned())
        },
        command,
        tty: false,
        stdin: false,
        stdout: true,
        stderr: true,
    };

    let (raw, stderr_bytes, exceeded, join_err, status) =
        tokio::time::timeout(Duration::from_secs(60), async {
            let mut attached = exec_pod_attached(client, &opts).await?;
            let stdout_opt = attached.stdout();
            let stderr_opt = attached.stderr();
            let stdout_exceeded = tokio_util::sync::CancellationToken::new();
            let stderr_cancel = stdout_exceeded.clone();
            let (raw, stderr_bytes) = tokio::join!(
                async move {
                    match stdout_opt {
                        Some(mut reader) => {
                            let bytes = read_stream_bounded(
                                &mut reader,
                                MAX_CONTAINER_TAR_DOWNLOAD_BYTES + 1,
                            )
                            .await;
                            if bytes.len() > MAX_CONTAINER_TAR_DOWNLOAD_BYTES {
                                stdout_exceeded.cancel();
                            }
                            bytes
                        }
                        None => Vec::new(),
                    }
                },
                async move {
                    match stderr_opt {
                        Some(mut reader) => {
                            tokio::select! {
                                biased;
                                () = stderr_cancel.cancelled() => Vec::new(),
                                out = read_stream_draining(&mut reader, 16 * 1024) => out,
                            }
                        }
                        None => Vec::new(),
                    }
                }
            );
            let exceeded = raw.len() > MAX_CONTAINER_TAR_DOWNLOAD_BYTES;
            if exceeded {
                attached.abort();
                return Ok((raw, stderr_bytes, true, None, None));
            }
            let status_fut = attached.take_status();
            let join_err = attached.join().await.err().map(|e| e.to_string());
            let status = match status_fut {
                Some(fut) => fut.await,
                None => None,
            };
            Ok::<_, AppError>((raw, stderr_bytes, false, join_err, status))
        })
        .await
        .map_err(|_| {
            AppError::new(
                ErrorKind::Network,
                format!("container tar download timed out for `{label_paths}`"),
            )
        })??;

    if exceeded {
        return Err(AppError::validation(format!(
            "container tar archive for `{label_paths}` exceeded 64 MiB limit"
        )));
    }
    let op_label = format!("container tar download for `{label_paths}`");
    if let Some(err) = join_err {
        let stderr_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        let msg = if stderr_msg.is_empty() {
            format!("{op_label} failed: {err}")
        } else {
            format!("{op_label} failed: {err}; stderr: {stderr_msg}")
        };
        return Err(AppError::new(ErrorKind::Internal, msg));
    }
    if let Some(st) = status.as_ref()
        && let Some(err) = exec_status_failure_error(&op_label, st, &stderr_bytes)
    {
        return Err(err);
    }
    if raw.is_empty() && !stderr_bytes.is_empty() {
        let err_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        if !err_msg.is_empty() {
            return Err(AppError::new(
                ErrorKind::Internal,
                format!("{op_label} failed: {err_msg}"),
            ));
        }
    }
    Ok(raw)
}

/// Uploads a base64-encoded file into a running Pod container (capped at 16 MiB) using a
/// strictly sanitized destination path (`F-21.6`, `BUG-06`).
///
/// Checks the remote exec join result and Kubernetes `Status` exit code before reporting success.
pub async fn upload_container_file(
    client: &Client,
    key: &ObjectKey,
    container: &str,
    path: &str,
    content_base64: &str,
) -> Result<u64, AppError> {
    if key.kind.kind != "Pod" {
        return Err(AppError::validation(format!(
            "upload_container_file only supports Pods, got {}",
            key.kind.kind
        )));
    }
    let ns = key
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::validation("upload_container_file requires a namespace"))?;
    let sanitized = sanitize_container_path(path)?;
    if sanitized == "/" {
        return Err(AppError::validation(
            "upload_container_file requires a file path, not `/`",
        ));
    }
    let decoded = base64_decode(content_base64)?;
    if decoded.len() > MAX_CONTAINER_FILE_UPLOAD_BYTES {
        return Err(AppError::validation(format!(
            "upload payload ({} bytes) exceeds 16 MiB limit",
            decoded.len()
        )));
    }

    let opts = PodExecOptions {
        namespace: ns.to_owned(),
        pod: key.name.clone(),
        container: if container.trim().is_empty() {
            None
        } else {
            Some(container.to_owned())
        },
        command: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "cat > \"$1\"".to_owned(),
            "clustivo-upload".to_owned(),
            sanitized.clone(),
        ],
        tty: false,
        stdin: true,
        stdout: false,
        stderr: true,
    };

    let bytes_len = decoded.len() as u64;
    let (stdin_err, stderr_bytes, join_err, status) =
        tokio::time::timeout(Duration::from_secs(60), async {
            use tokio::io::AsyncWriteExt;
            let mut attached = exec_pod_attached(client, &opts).await?;
            let stdin_opt = attached.stdin();
            let stderr_opt = attached.stderr();
            let status_fut = attached.take_status();
            let remote_done = tokio_util::sync::CancellationToken::new();
            let remote_done_writer = remote_done.clone();
            let sanitized_for_write = sanitized.clone();
            // `kube-client`'s `SimplexStream` stdin writer does NOT wake with `BrokenPipe` when
            // `start_message_loop` exits on remote `Status` / EOF; it blocks forever once its
            // 1 KiB buffer fills. Cancel the stdin write when the stderr pipe closes (which
            // `OutputPipes::drop` guarantees on every exit path of `start_message_loop`).
            let (stdin_err, stderr_bytes) = tokio::join!(
                async move {
                    let mut stdin = stdin_opt?;
                    tokio::select! {
                        biased;
                        res = async {
                            if let Err(err) = stdin.write_all(&decoded).await {
                                return Some(format!(
                                    "failed writing upload payload to `{sanitized_for_write}`: {err}"
                                ));
                            }
                            if let Err(err) = stdin.shutdown().await {
                                return Some(format!(
                                    "failed closing upload stdin for `{sanitized_for_write}`: {err}"
                                ));
                            }
                            None
                        } => res,
                        () = remote_done_writer.cancelled() => Some(format!(
                            "remote exec closed before upload completed for `{sanitized_for_write}`"
                        )),
                    }
                },
                async move {
                    match stderr_opt {
                        Some(mut reader) => {
                            let out = read_stream_draining(&mut reader, 16 * 1024).await;
                            remote_done.cancel();
                            out
                        }
                        None => Vec::new(),
                    }
                }
            );
            let join_err = attached.join().await.err().map(|e| e.to_string());
            let status = match status_fut {
                Some(fut) => fut.await,
                None => None,
            };
            Ok::<_, AppError>((stdin_err, stderr_bytes, join_err, status))
        })
        .await
        .map_err(|_| {
            AppError::new(
                ErrorKind::Network,
                format!("container file upload timed out for `{sanitized}`"),
            )
        })??;

    let op_label = format!("container file upload for `{sanitized}`");
    if let Some(st) = status.as_ref()
        && let Some(err) = exec_status_failure_error(&op_label, st, &stderr_bytes)
    {
        return Err(err);
    }
    if !stderr_bytes.is_empty() {
        let err_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        if !err_msg.is_empty() {
            return Err(AppError::new(
                ErrorKind::Internal,
                format!("{op_label} failed: {err_msg}"),
            ));
        }
    }
    if let Some(err) = join_err {
        return Err(AppError::new(
            ErrorKind::Internal,
            format!("{op_label} failed: {err}"),
        ));
    }
    if let Some(err) = stdin_err {
        return Err(AppError::new(ErrorKind::Network, err));
    }
    Ok(bytes_len)
}

async fn read_stream_draining<R>(reader: &mut R, retain_limit: usize) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let rem = retain_limit.saturating_sub(out.len());
                if rem > 0 {
                    out.extend_from_slice(&buf[..n.min(rem)]);
                }
            }
        }
    }
    out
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

fn is_iso_date_token(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_tz_offset_token(token: &str) -> bool {
    let b = token.as_bytes();
    if token == "Z" {
        return true;
    }
    (b.len() == 5 && (b[0] == b'+' || b[0] == b'-') && b[1..5].iter().all(u8::is_ascii_digit))
        || (b.len() == 6
            && (b[0] == b'+' || b[0] == b'-')
            && b[3] == b':'
            && b[1..3].iter().all(u8::is_ascii_digit)
            && b[4..6].iter().all(u8::is_ascii_digit))
}

fn tokenize_with_spans(line: &str) -> Vec<(usize, &str)> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        tokens.push((start, &line[start..i]));
    }
    tokens
}

/// Parses POSIX, GNU (`--time-style=long-iso` / `--full-time`), and BusyBox/Alpine `ls -la` /
/// `ls -laL` directory listing lines into [`ContainerFileEntry`] records (`BUG-P1-05`).
#[must_use]
pub fn parse_ls_la_output(dir_path: &str, output: &str) -> Vec<ContainerFileEntry> {
    let base = dir_path.trim_end_matches('/');
    let mut entries: Vec<ContainerFileEntry> = Vec::new();
    let mut symlink_targets: Vec<(usize, String)> = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("total ") {
            continue;
        }
        let tokens = tokenize_with_spans(trimmed);
        // Minimum valid line is 8-column ISO format:
        // mode links owner group size YYYY-MM-DD HH:MM name...
        if tokens.len() < 8 {
            continue;
        }
        let mode = tokens[0].1;
        let first_char = mode.chars().next().unwrap_or('-');
        if !matches!(first_char, '-' | 'd' | 'l' | 'b' | 'c' | 'p' | 's') {
            continue;
        }

        // Character/block device entries format size as `major, minor` (2 tokens).
        let (size_bytes, date_idx) =
            if matches!(first_char, 'b' | 'c') && tokens[4].1.ends_with(',') && tokens.len() >= 9 {
                (0, 6)
            } else {
                (tokens[4].1.parse::<u64>().unwrap_or(0), 5)
            };

        let (modified_hint, name_idx) =
            if date_idx + 2 < tokens.len() && is_iso_date_token(tokens[date_idx].1) {
                // ISO date: either 2 tokens (`YYYY-MM-DD HH:MM`) or 3 tokens (`YYYY-MM-DD HH:MM:SS.nnn +0000`).
                if date_idx + 3 < tokens.len()
                    && tokens[date_idx + 1].1.contains(':')
                    && is_tz_offset_token(tokens[date_idx + 2].1)
                {
                    (
                        Some(format!(
                            "{} {} {}",
                            tokens[date_idx].1,
                            tokens[date_idx + 1].1,
                            tokens[date_idx + 2].1
                        )),
                        date_idx + 3,
                    )
                } else {
                    (
                        Some(format!("{} {}", tokens[date_idx].1, tokens[date_idx + 1].1)),
                        date_idx + 2,
                    )
                }
            } else if date_idx + 3 < tokens.len() {
                // Standard 9-column POSIX date: `Mon DD HH:MM` or `Mon DD YYYY`.
                (
                    Some(format!(
                        "{} {} {}",
                        tokens[date_idx].1,
                        tokens[date_idx + 1].1,
                        tokens[date_idx + 2].1
                    )),
                    date_idx + 3,
                )
            } else {
                continue;
            };

        // Slice directly from the first filename token byte offset so filenames containing single
        // or multiple consecutive spaces are preserved verbatim.
        let raw_name = &trimmed[tokens[name_idx].0..];
        let (name, symlink_target) = if first_char == 'l' {
            match raw_name.split_once(" -> ") {
                Some((n, target)) => (n.to_owned(), Some(target.to_owned())),
                None => (raw_name.to_owned(), None),
            }
        } else {
            (raw_name.to_owned(), None)
        };
        if name == "." || name == ".." || name.is_empty() {
            continue;
        }
        let full_path = if base.is_empty() {
            format!("/{name}")
        } else {
            format!("{base}/{name}")
        };
        let is_dir = first_char == 'd'
            || symlink_target
                .as_deref()
                .is_some_and(|t| t.ends_with('/') || t == "." || t == "..");
        let idx = entries.len();
        if let Some(target) = symlink_target
            && !is_dir
        {
            symlink_targets.push((idx, target));
        }
        entries.push(ContainerFileEntry {
            name,
            path: full_path,
            is_dir,
            size_bytes,
            mode: mode.to_owned(),
            modified_hint,
        });
    }

    // Second pass: mark symlink entries as directories when their target matches a known sibling
    // directory in the same listing (e.g. `active -> conf.d` or `active -> ./conf.d`).
    if !symlink_targets.is_empty() {
        let dir_names: HashSet<String> = entries
            .iter()
            .filter(|e| e.is_dir)
            .map(|e| e.name.clone())
            .collect();
        let dir_paths: HashSet<String> = entries
            .iter()
            .filter(|e| e.is_dir)
            .map(|e| e.path.clone())
            .collect();
        for (idx, target) in symlink_targets {
            let normalized = target.trim_start_matches("./").trim_end_matches('/');
            if dir_names.contains(normalized) || dir_paths.contains(normalized) {
                entries[idx].is_dir = true;
            }
        }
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
            | "MutatingAdmissionPolicy"
            | "MutatingAdmissionPolicyBinding"
            | "VolumeAttributesClass"
            | "ClusterPolicyReport"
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

    #[test]
    fn parse_ls_la_supports_iso_8col_full_iso_spaces_and_directory_symlinks() {
        // GNU `--time-style=long-iso` / BusyBox / Alpine 8-column ISO output + spaces + symlinks (`BUG-P1-05`).
        let iso_sample = "\
total 32
drwxr-xr-x 2 root root 4096 2026-04-12 10:00 .
drwxr-xr-x 5 root root 4096 2026-04-12 10:00 ..
drwxr-xr-x 2 root root 4096 2026-04-12 10:01 conf.d
-rw-r--r-- 1 root root 1024 2026-04-12 10:02 my  spaced file.conf
lrwxrwxrwx 1 root root    6 2026-04-12 10:03 active-conf -> conf.d
lrwxrwxrwx 1 root root    5 2026-04-12 10:04 run -> /run/
lrwxrwxrwx 1 root root   18 2026-04-12 10:05 latest -> my  spaced file.conf
-rw-r--r-- 1 root root  256 2026-04-12 10:06:05.123456789 +0000 full iso name.log
crw-rw-rw- 1 root root 1, 3 2026-04-12 10:07 null
";
        let entries = parse_ls_la_output("/var", iso_sample);
        assert_eq!(entries.len(), 7);

        assert_eq!(entries[0].name, "conf.d");
        assert!(entries[0].is_dir);
        assert_eq!(
            entries[0].modified_hint.as_deref(),
            Some("2026-04-12 10:01")
        );

        assert_eq!(entries[1].name, "my  spaced file.conf");
        assert_eq!(entries[1].path, "/var/my  spaced file.conf");
        assert!(!entries[1].is_dir);
        assert_eq!(entries[1].size_bytes, 1024);

        assert_eq!(entries[2].name, "active-conf");
        assert!(
            entries[2].is_dir,
            "symlink to sibling directory conf.d should be marked is_dir"
        );

        assert_eq!(entries[3].name, "run");
        assert!(
            entries[3].is_dir,
            "symlink target ending with `/` should be marked is_dir"
        );

        assert_eq!(entries[4].name, "latest");
        assert!(!entries[4].is_dir);

        assert_eq!(entries[5].name, "full iso name.log");
        assert_eq!(
            entries[5].modified_hint.as_deref(),
            Some("2026-04-12 10:06:05.123456789 +0000")
        );

        assert_eq!(entries[6].name, "null");
        assert!(!entries[6].is_dir);

        // POSIX 9-column output with year + spaces + dereferenced `ls -laL` directory symlink.
        let posix_sample = "\
total 8
drwxr-xr-x 3 root root 4096 Jan  5  2025 run
-rw-r--r-- 1 app  app   999 Dec 31 23:59 backup 2025.tar.gz
";
        let posix_entries = parse_ls_la_output("/var", posix_sample);
        assert_eq!(posix_entries.len(), 2);
        assert_eq!(posix_entries[0].name, "run");
        assert!(posix_entries[0].is_dir);
        assert_eq!(posix_entries[0].path, "/var/run");
        assert_eq!(posix_entries[1].name, "backup 2025.tar.gz");
        assert_eq!(posix_entries[1].size_bytes, 999);
    }

    #[tokio::test]
    async fn apply_yaml_force_conflicts_strips_stale_resource_version() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        crate::error::ensure_rustls_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Mock K8s API server that rejects PATCH carrying stale `metadata.resourceVersion` with
        // HTTP 409 Conflict (matching real Kubernetes SSA behavior), and accepts PATCH when
        // `resourceVersion` is stripped and `force=true` (`BUG-P2-03`).
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdrs = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdrs.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                let end = header_end.unwrap_or(buf.len());
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let first_line = head.lines().next().unwrap_or_default().to_owned();
                let body_val: Value =
                    serde_json::from_slice(&buf[end..end + content_len]).unwrap_or(Value::Null);
                let has_rv = body_val.pointer("/metadata/resourceVersion").is_some();

                let (status, resp_body) = if has_rv {
                    (
                        "409 Conflict",
                        json!({
                            "kind": "Status",
                            "apiVersion": "v1",
                            "status": "Failure",
                            "message": "Operation cannot be fulfilled: the object has been modified",
                            "reason": "Conflict",
                            "code": 409
                        })
                        .to_string(),
                    )
                } else {
                    assert!(
                        first_line.contains("force=true"),
                        "expected force=true in query: {first_line}"
                    );
                    (
                        "200 OK",
                        json!({
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": {
                                "name": "app-cfg",
                                "namespace": "default",
                                "resourceVersion": "99"
                            },
                            "data": { "k": "mine" }
                        })
                        .to_string(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = Client::try_from(cfg).unwrap();
        let discovery = DiscoveryCache::new();

        let yaml_with_stale_rv = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
  namespace: default
  resourceVersion: "42"
  managedFields:
    - manager: kubectl
data:
  k: mine
"#;

        // Without force_conflicts, stale resourceVersion triggers 409 Conflict.
        let err = apply_yaml(&client, &discovery, yaml_with_stale_rv, false, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Conflict);

        // With force_conflicts = true, metadata.resourceVersion is stripped so forced SSA succeeds.
        let outcome = apply_yaml(&client, &discovery, yaml_with_stale_rv, false, true)
            .await
            .unwrap();
        assert_eq!(outcome.applied_objects, vec!["ConfigMap default/app-cfg"]);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn patch_secret_data_raw_preserves_binary_p12_and_gzip_payloads() {
        use crate::codec::base64_decode;
        use crate::fakekube::FakeKubeServer;

        let server = FakeKubeServer::start().await.unwrap();
        let client = server.kube_client().unwrap();
        let discovery = DiscoveryCache::new();
        discovery.refresh(&client).await.unwrap();

        let p12_bytes: &[u8] = &[0x30, 0x82, 0x05, 0xA1, 0xFF, 0xFE, 0x00, 0x11];
        let gzip_bytes: &[u8] = &[0x1F, 0x8B, 0x08, 0x00, 0xCA, 0xFE, 0xBA, 0xBE];
        let p12_b64 = base64_encode(p12_bytes);
        let gzip_b64 = base64_encode(gzip_bytes);

        server.upsert_object(
            "/api/v1/secrets",
            json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "bin-secret", "namespace": "default" },
                "data": {
                    "keystore.p12": p12_b64,
                    "password": base64_encode(b"old-pass")
                }
            }),
        );

        let key = ObjectKey {
            cluster_id: clustivo_types::ClusterId::from("test"),
            kind: ResourceKindRef {
                group: String::new(),
                version: "v1".to_owned(),
                kind: "Secret".to_owned(),
                plural: "secrets".to_owned(),
                namespaced: true,
                ..ResourceKindRef::default()
            },
            namespace: Some("default".to_owned()),
            name: "bin-secret".to_owned(),
            uid: clustivo_types::ResourceUid::default(),
        };

        let mut updates = BTreeMap::new();
        updates.insert("archive.gz".to_owned(), gzip_b64.clone());
        updates.insert("password".to_owned(), base64_encode(b"new-pass"));

        let entries = patch_secret_data_raw(&client, &discovery, &key, &updates, &[])
            .await
            .unwrap();

        let ks = entries.iter().find(|e| e.key == "keystore.p12").unwrap();
        assert!(ks.is_binary);
        assert_eq!(ks.utf8_text, None);
        assert_eq!(base64_decode(&ks.raw_base64).unwrap(), p12_bytes);

        let gz = entries.iter().find(|e| e.key == "archive.gz").unwrap();
        assert!(gz.is_binary);
        assert_eq!(gz.utf8_text, None);
        assert_eq!(base64_decode(&gz.raw_base64).unwrap(), gzip_bytes);

        let pw = entries.iter().find(|e| e.key == "password").unwrap();
        assert!(!pw.is_binary);
        assert_eq!(pw.utf8_text.as_deref(), Some("new-pass"));

        server.shutdown();
    }
}

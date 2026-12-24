//! Pure-Rust Orphaned & Unused Resource Sweeper (`F-20.2`, `kor`-equivalent).
//!
//! Cross-references 25 Kubernetes resource kinds in memory to detect unreferenced, dangling,
//! scaled-to-zero, or stale resources while skipping Kubernetes system-reserved defaults and
//! honoring `kor/used: "true"` / `clustivo.dev/keep: "true"` annotations.

use std::collections::{BTreeMap, HashMap, HashSet};

use clustivo_types::{
    ClusterSnapshot, MemoryBytes, OrphanSweepReport, OrphanedResourceEntry, ResourceRecord,
};
use serde_json::Value;

use crate::helpers::{
    extract_pod_spec, extract_workload_selector, json_at, json_bool, json_i64, json_str,
    owner_ref_tuples, resources_of_kind,
};

/// Scans a [`ClusterSnapshot`] for orphaned or unused Kubernetes resources across 25 kinds
/// (`F-20.2`).
///
/// CustomResourceDefinitions are NOT flagged by default because a partial `ClusterSnapshot`
/// cannot prove a CRD has zero live instances. Use [`scan_orphaned_resources_with_verified_crds`]
/// when the caller has explicitly verified zero-instance CRDs via cluster discovery/list probes.
#[must_use]
pub fn scan_orphaned_resources(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    include_kinds: &[String],
    now_ms: i64,
) -> OrphanSweepReport {
    scan_orphaned_resources_with_verified_crds(snapshot, namespace, include_kinds, None, now_ms)
}

/// Scans a [`ClusterSnapshot`] for orphaned or unused Kubernetes resources (`F-20.2`),
/// optionally gating Rule #24 (CustomResourceDefinitions) behind `verified_zero_instance_crds`
/// containing CRD names or kinds confirmed to have zero live instances on the cluster.
#[must_use]
pub fn scan_orphaned_resources_with_verified_crds(
    snapshot: &ClusterSnapshot,
    namespace: Option<&str>,
    include_kinds: &[String],
    verified_zero_instance_crds: Option<&HashSet<String>>,
    now_ms: i64,
) -> OrphanSweepReport {
    let ns_filter = namespace.map(str::trim).filter(|s| !s.is_empty());
    let kind_filter: HashSet<String> = include_kinds
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();

    let ctx = UsageIndex::build(snapshot);
    let mut entries: Vec<OrphanedResourceEntry> = Vec::new();

    // 1. ConfigMaps (requires Pod inventory so partial/RBAC-403 snapshots do not false-positive)
    if kind_allowed("ConfigMap", &kind_filter) && ctx.has_kind("Pod") {
        for rec in resources_of_kind(snapshot, "ConfigMap") {
            if !matches_ns_filter(rec, ns_filter) || is_system_configmap(rec) {
                continue;
            }
            let ns = rec_ns(rec);
            if !ctx.used_configmaps.contains(&(ns, rec.key.name.clone())) {
                push_orphan(
                    &mut entries,
                    rec,
                    "Config",
                    "Not mounted or env-referenced by any Pod or workload",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 2. Secrets (requires Pod inventory plus type-specific consumer inventories)
    if kind_allowed("Secret", &kind_filter) && ctx.has_kind("Pod") {
        for rec in resources_of_kind(snapshot, "Secret") {
            if !matches_ns_filter(rec, ns_filter) || is_system_secret(rec, &ctx) {
                continue;
            }
            let secret_type = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["type"]))
                .unwrap_or("");
            if secret_type == "kubernetes.io/tls"
                && !ctx.has_kind("Ingress")
                && !ctx.has_kind("Gateway")
            {
                continue;
            }
            if matches!(
                secret_type,
                "kubernetes.io/dockerconfigjson" | "kubernetes.io/dockercfg"
            ) && !ctx.has_kind("ServiceAccount")
            {
                continue;
            }
            let ns = rec_ns(rec);
            if !ctx.used_secrets.contains(&(ns, rec.key.name.clone())) {
                push_orphan(
                    &mut entries,
                    rec,
                    "Config",
                    "Not referenced by any Pod, workload, ServiceAccount, Ingress, Gateway, or PV",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 3. PersistentVolumeClaims (requires Pod inventory; StatefulSet-owned PVCs require StatefulSet inventory)
    if kind_allowed("PersistentVolumeClaim", &kind_filter) && ctx.has_kind("Pod") {
        for rec in resources_of_kind(snapshot, "PersistentVolumeClaim") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let owned_by_sts_kind = owner_ref_tuples(rec)
                .iter()
                .any(|(_, kind, _)| kind == "StatefulSet");
            if owned_by_sts_kind && !ctx.has_kind("StatefulSet") {
                continue;
            }
            let ns = rec_ns(rec);
            let mounted = ctx.used_pvcs.contains(&(ns.clone(), rec.key.name.clone()));
            let owned_by_active_sts = is_owned_by_active_statefulset(rec, &ctx);
            if !mounted && !owned_by_active_sts {
                let bytes = extract_pvc_storage_bytes(rec);
                push_orphan(
                    &mut entries,
                    rec,
                    "Storage",
                    "PersistentVolumeClaim is not mounted by any Pod or active workload",
                    bytes,
                    now_ms,
                );
            }
        }
    }

    // 4. PersistentVolumes (cluster-scoped)
    if ns_filter.is_none() && kind_allowed("PersistentVolume", &kind_filter) {
        for rec in resources_of_kind(snapshot, "PersistentVolume") {
            let phase = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["status", "phase"]))
                .unwrap_or(rec.status_phase.as_str());
            let is_released_or_avail = phase.eq_ignore_ascii_case("Released")
                || phase.eq_ignore_ascii_case("Available")
                || phase.eq_ignore_ascii_case("Failed");
            let dangling_claim = rec
                .summary_json
                .as_ref()
                .and_then(|j| {
                    let c_ns = json_str(j, &["spec", "claimRef", "namespace"])?;
                    let c_name = json_str(j, &["spec", "claimRef", "name"])?;
                    Some((c_ns.to_owned(), c_name.to_owned()))
                })
                .is_some_and(|pair| {
                    ctx.has_kind("PersistentVolumeClaim") && !ctx.existing_pvcs.contains(&pair)
                });

            if is_released_or_avail || dangling_claim {
                let bytes = extract_pv_storage_bytes(rec);
                let reason = if is_released_or_avail {
                    format!("PersistentVolume is in '{phase}' phase and unattached")
                } else {
                    "PersistentVolume claimRef points to a non-existent PVC".to_owned()
                };
                push_orphan(&mut entries, rec, "Storage", &reason, bytes, now_ms);
            }
        }
    }

    // 5. StorageClasses (cluster-scoped; requires both PVC and PV inventories)
    if ns_filter.is_none()
        && kind_allowed("StorageClass", &kind_filter)
        && ctx.has_kind("PersistentVolumeClaim")
        && ctx.has_kind("PersistentVolume")
    {
        for rec in resources_of_kind(snapshot, "StorageClass") {
            if is_default_storage_class(rec) {
                continue;
            }
            if !ctx.used_storage_classes.contains(&rec.key.name) {
                push_orphan(
                    &mut entries,
                    rec,
                    "Storage",
                    "StorageClass is not default and is not referenced by any PVC or PV",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 6. Services
    if kind_allowed("Service", &kind_filter) {
        for rec in resources_of_kind(snapshot, "Service") {
            if !matches_ns_filter(rec, ns_filter) || is_system_service(rec) {
                continue;
            }
            let svc_type = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["spec", "type"]))
                .unwrap_or("ClusterIP");
            if svc_type.eq_ignore_ascii_case("ExternalName") {
                continue;
            }
            let ns = rec_ns(rec);
            let has_ready_ep = ctx
                .services_with_ready_endpoints
                .contains(&(ns.clone(), rec.key.name.clone()));
            if has_ready_ep {
                continue;
            }
            let matched_pods = match extract_workload_selector(rec) {
                Some(sel) if !sel.is_empty() => {
                    if !ctx.has_kind("Pod") {
                        continue;
                    }
                    count_matching_pods(&ctx.pods_by_ns, &ns, &sel)
                }
                _ => {
                    // Selector-less Services (e.g. external DBs with manual Endpoints) cannot be
                    // proven orphaned unless Endpoints or EndpointSlice inventory is loaded.
                    if !ctx.has_endpoint_inventory {
                        continue;
                    }
                    0
                }
            };
            if matched_pods == 0 {
                push_orphan(
                    &mut entries,
                    rec,
                    "Networking",
                    "Service matches 0 Pods and has 0 ready endpoints",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 7. Ingresses (missing-Service check gated on Service inventory)
    if kind_allowed("Ingress", &kind_filter) {
        for rec in resources_of_kind(snapshot, "Ingress") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let ns = rec_ns(rec);
            let backends = extract_ingress_backend_services(rec);
            if backends.is_empty() {
                push_orphan(
                    &mut entries,
                    rec,
                    "Networking",
                    "Ingress defines no backend Services",
                    None,
                    now_ms,
                );
                continue;
            }
            if !ctx.has_kind("Service") {
                continue;
            }
            let any_exists = backends
                .iter()
                .any(|svc| ctx.existing_services.contains(&(ns.clone(), svc.clone())));
            if !any_exists {
                push_orphan(
                    &mut entries,
                    rec,
                    "Networking",
                    "All Ingress backend Services are missing",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 8. HTTPRoutes (Gateway API; missing-Service check gated on Service inventory)
    if kind_allowed("HTTPRoute", &kind_filter) {
        for rec in resources_of_kind(snapshot, "HTTPRoute") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let ns = rec_ns(rec);
            let info = inspect_httproute_backends(rec, &ns);
            if info.has_redirect_or_direct_response || info.has_non_service_backend_ref {
                continue;
            }
            if info.service_backends.is_empty() {
                push_orphan(
                    &mut entries,
                    rec,
                    "Networking",
                    "HTTPRoute defines no backendRefs",
                    None,
                    now_ms,
                );
                continue;
            }
            if !ctx.has_kind("Service") {
                continue;
            }
            let any_exists = info
                .service_backends
                .iter()
                .any(|(b_ns, svc)| ctx.existing_services.contains(&(b_ns.clone(), svc.clone())));
            if !any_exists {
                push_orphan(
                    &mut entries,
                    rec,
                    "Networking",
                    "All HTTPRoute backendRef Services are missing",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 9. ReplicaSets (0-replica old ReplicaSets)
    if kind_allowed("ReplicaSet", &kind_filter) {
        for rec in resources_of_kind(snapshot, "ReplicaSet") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let spec_rep = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["spec", "replicas"]))
                .or_else(|| rec.ready_ratio.map(|(_, d)| i64::from(d)));
            let status_rep = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["status", "replicas"]))
                .or_else(|| rec.ready_ratio.map(|(r, _)| i64::from(r)))
                .unwrap_or(0);
            let has_owned_pods = !rec.key.uid.as_str().is_empty()
                && ctx.pod_owner_uids.contains(rec.key.uid.as_str());
            if spec_rep == Some(0) && status_rep == 0 && !has_owned_pods {
                push_orphan(
                    &mut entries,
                    rec,
                    "Workloads",
                    "Scaled-down ReplicaSet with 0 desired and 0 running replicas",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 10. Jobs (completed or failed stale Jobs)
    if kind_allowed("Job", &kind_filter) {
        for rec in resources_of_kind(snapshot, "Job") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let active = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["status", "active"]))
                .unwrap_or(0);
            let succeeded = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["status", "succeeded"]))
                .unwrap_or(0);
            let failed = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["status", "failed"]))
                .unwrap_or(0);
            let phase_done = matches!(
                rec.status_phase.as_str(),
                "Complete" | "Completed" | "Succeeded" | "Failed"
            );
            if active == 0 && (succeeded > 0 || failed > 0 || phase_done) {
                let reason = if failed > 0 || rec.status_phase == "Failed" {
                    "Failed stale Job with 0 active pods"
                } else {
                    "Completed stale Job with 0 active pods"
                };
                push_orphan(&mut entries, rec, "Workloads", reason, None, now_ms);
            }
        }
    }

    // 11. Pods (completed / failed / evicted pods not owned by an active Job)
    if kind_allowed("Pod", &kind_filter) {
        for rec in resources_of_kind(snapshot, "Pod") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let phase = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["status", "phase"]))
                .unwrap_or(rec.status_phase.as_str());
            let status_reason = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["status", "reason"]))
                .unwrap_or("");
            let is_evicted = status_reason.eq_ignore_ascii_case("Evicted");
            let is_finished =
                phase.eq_ignore_ascii_case("Succeeded") || phase.eq_ignore_ascii_case("Failed");
            let owners = owner_ref_tuples(rec);
            let has_job_owner = owners.iter().any(|(_, kind, _)| kind == "Job");
            if has_job_owner && !ctx.has_kind("Job") {
                continue;
            }
            let owned_by_active_job = owners
                .iter()
                .any(|(uid, kind, _)| kind == "Job" && ctx.active_job_uids.contains(uid));
            if (is_evicted || is_finished) && !owned_by_active_job {
                let reason = if is_evicted {
                    "Evicted Pod left behind on cluster"
                } else {
                    "Completed or Failed Pod no longer running"
                };
                push_orphan(&mut entries, rec, "Workloads", reason, None, now_ms);
            }
        }
    }

    // 12. Deployments & StatefulSets (0 replicas)
    for wl_kind in ["Deployment", "StatefulSet"] {
        if !kind_allowed(wl_kind, &kind_filter) {
            continue;
        }
        for rec in resources_of_kind(snapshot, wl_kind) {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let spec_rep = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["spec", "replicas"]))
                .or_else(|| rec.ready_ratio.map(|(_, d)| i64::from(d)));
            let status_rep = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["status", "replicas"]))
                .or_else(|| rec.ready_ratio.map(|(r, _)| i64::from(r)))
                .unwrap_or(0);
            if spec_rep == Some(0) && status_rep == 0 {
                push_orphan(
                    &mut entries,
                    rec,
                    "Workloads",
                    &format!("{wl_kind} is scaled to 0 replicas"),
                    None,
                    now_ms,
                );
            }
        }
    }

    // 13. DaemonSets (0 scheduled nodes)
    if kind_allowed("DaemonSet", &kind_filter) {
        for rec in resources_of_kind(snapshot, "DaemonSet") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let desired = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["status", "desiredNumberScheduled"]))
                .or_else(|| rec.ready_ratio.map(|(_, d)| i64::from(d)));
            let current = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_i64(j, &["status", "currentNumberScheduled"]))
                .or_else(|| rec.ready_ratio.map(|(r, _)| i64::from(r)))
                .unwrap_or(0);
            if desired == Some(0) && current == 0 {
                push_orphan(
                    &mut entries,
                    rec,
                    "Workloads",
                    "DaemonSet schedules 0 Pods on any Node",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 14. CronJobs (suspended with no active jobs)
    if kind_allowed("CronJob", &kind_filter) {
        for rec in resources_of_kind(snapshot, "CronJob") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let suspended = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_bool(j, &["spec", "suspend"]))
                .unwrap_or(false);
            let active_count = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["status", "active"]))
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if suspended && active_count == 0 {
                push_orphan(
                    &mut entries,
                    rec,
                    "Workloads",
                    "CronJob is suspended with 0 active Jobs",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 15. HorizontalPodAutoscalers
    // Skip CRD-backed targets (non-built-in scaleTargetRef.apiVersion groups such as
    // `argoproj.io/v1alpha1` `Rollout`) and gate built-in targets on that workload kind being
    // present in `snapshot.resources_by_kind` (`DR-12`).
    if kind_allowed("HorizontalPodAutoscaler", &kind_filter) {
        for rec in resources_of_kind(snapshot, "HorizontalPodAutoscaler") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let ns = rec_ns(rec);
            let target = rec.summary_json.as_ref().and_then(|j| {
                let api_version =
                    json_str(j, &["spec", "scaleTargetRef", "apiVersion"]).unwrap_or("");
                let kind = json_str(j, &["spec", "scaleTargetRef", "kind"])?;
                let name = json_str(j, &["spec", "scaleTargetRef", "name"])?;
                Some((api_version, kind, name))
            });
            let missing_target = match target {
                Some((api_version, t_kind, t_name)) => {
                    if !is_builtin_hpa_scale_target(api_version, t_kind) {
                        continue;
                    }
                    let t_kind_lower = t_kind.to_ascii_lowercase();
                    if !ctx.has_kind(&t_kind_lower) {
                        continue;
                    }
                    !ctx.existing_workloads
                        .contains(&(ns.clone(), t_kind_lower, t_name.to_owned()))
                }
                None => true,
            };
            if missing_target {
                push_orphan(
                    &mut entries,
                    rec,
                    "Workloads",
                    "HorizontalPodAutoscaler scaleTargetRef targets a missing workload",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 16. PodDisruptionBudgets (requires Pod inventory)
    if kind_allowed("PodDisruptionBudget", &kind_filter) && ctx.has_kind("Pod") {
        for rec in resources_of_kind(snapshot, "PodDisruptionBudget") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let ns = rec_ns(rec);
            let matched = match extract_workload_selector(rec) {
                Some(sel) if !sel.is_empty() => count_matching_pods(&ctx.pods_by_ns, &ns, &sel),
                Some(_) => ctx.pods_by_ns.get(&ns).map_or(0, Vec::len),
                None => 0,
            };
            if matched == 0 {
                push_orphan(
                    &mut entries,
                    rec,
                    "Workloads",
                    "PodDisruptionBudget selector matches 0 Pods",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 17. NetworkPolicies (requires Pod inventory)
    if kind_allowed("NetworkPolicy", &kind_filter) && ctx.has_kind("Pod") {
        for rec in resources_of_kind(snapshot, "NetworkPolicy") {
            if !matches_ns_filter(rec, ns_filter) {
                continue;
            }
            let ns = rec_ns(rec);
            let matched = match extract_workload_selector(rec) {
                Some(sel) if !sel.is_empty() => count_matching_pods(&ctx.pods_by_ns, &ns, &sel),
                Some(_) => ctx.pods_by_ns.get(&ns).map_or(0, Vec::len),
                None => 0,
            };
            if matched == 0 {
                push_orphan(
                    &mut entries,
                    rec,
                    "Networking",
                    "NetworkPolicy podSelector matches 0 Pods",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 18. ServiceAccounts (requires Pod, RoleBinding, and ClusterRoleBinding inventories)
    if kind_allowed("ServiceAccount", &kind_filter)
        && ctx.has_kind("Pod")
        && ctx.has_kind("RoleBinding")
        && ctx.has_kind("ClusterRoleBinding")
    {
        for rec in resources_of_kind(snapshot, "ServiceAccount") {
            if !matches_ns_filter(rec, ns_filter) || rec.key.name == "default" {
                continue;
            }
            let ns = rec_ns(rec);
            let key = (ns, rec.key.name.clone());
            if !ctx.used_service_accounts.contains(&key) {
                push_orphan(
                    &mut entries,
                    rec,
                    "RBAC",
                    "ServiceAccount is not referenced by any Pod, workload, or RBAC binding",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 19. Roles (requires RoleBinding inventory)
    if kind_allowed("Role", &kind_filter) && ctx.has_kind("RoleBinding") {
        for rec in resources_of_kind(snapshot, "Role") {
            if !matches_ns_filter(rec, ns_filter) || is_system_rbac_name(&rec.key.name) {
                continue;
            }
            let ns = rec_ns(rec);
            if !ctx.used_roles.contains(&(ns, rec.key.name.clone())) {
                push_orphan(
                    &mut entries,
                    rec,
                    "RBAC",
                    "Role is not referenced by any RoleBinding",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 20. ClusterRoles (cluster-scoped; requires RoleBinding and ClusterRoleBinding inventories)
    if ns_filter.is_none()
        && kind_allowed("ClusterRole", &kind_filter)
        && ctx.has_kind("RoleBinding")
        && ctx.has_kind("ClusterRoleBinding")
    {
        for rec in resources_of_kind(snapshot, "ClusterRole") {
            if is_system_cluster_role(rec) {
                continue;
            }
            if !ctx.used_cluster_roles.contains(&rec.key.name) {
                push_orphan(
                    &mut entries,
                    rec,
                    "RBAC",
                    "ClusterRole is not referenced by any RoleBinding or ClusterRoleBinding",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 21. RoleBindings
    if kind_allowed("RoleBinding", &kind_filter) {
        for rec in resources_of_kind(snapshot, "RoleBinding") {
            if !matches_ns_filter(rec, ns_filter) || is_system_rbac_name(&rec.key.name) {
                continue;
            }
            if let Some(reason) = check_binding_orphan_reason(rec, false, &ctx) {
                push_orphan(&mut entries, rec, "RBAC", &reason, None, now_ms);
            }
        }
    }

    // 22. ClusterRoleBindings (cluster-scoped)
    if ns_filter.is_none() && kind_allowed("ClusterRoleBinding", &kind_filter) {
        for rec in resources_of_kind(snapshot, "ClusterRoleBinding") {
            if is_system_rbac_name(&rec.key.name) {
                continue;
            }
            if let Some(reason) = check_binding_orphan_reason(rec, true, &ctx) {
                push_orphan(&mut entries, rec, "RBAC", &reason, None, now_ms);
            }
        }
    }

    // 23. PriorityClasses (cluster-scoped; requires Pod inventory)
    if ns_filter.is_none() && kind_allowed("PriorityClass", &kind_filter) && ctx.has_kind("Pod") {
        for rec in resources_of_kind(snapshot, "PriorityClass") {
            let is_global_default = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_bool(j, &["globalDefault"]))
                .unwrap_or(false);
            if rec.key.name.starts_with("system-") || is_global_default {
                continue;
            }
            if !ctx.used_priority_classes.contains(&rec.key.name) {
                push_orphan(
                    &mut entries,
                    rec,
                    "Cluster",
                    "PriorityClass is not referenced by any Pod or workload",
                    None,
                    now_ms,
                );
            }
        }
    }

    // 24. CustomResourceDefinitions (cluster-scoped)
    // Strictly gated behind `verified_zero_instance_crds` so partial snapshots never flag live CRDs,
    // and keyed by `(group, kind)` so same-kind CRDs in different API groups never collide (`DR-12`).
    if ns_filter.is_none()
        && kind_allowed("CustomResourceDefinition", &kind_filter)
        && let Some(verified_crds) = verified_zero_instance_crds
    {
        for rec in resources_of_kind(snapshot, "CustomResourceDefinition") {
            let crd_kind = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["spec", "names", "kind"]))
                .unwrap_or("");
            if crd_kind.is_empty() {
                continue;
            }
            let crd_group = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["spec", "group"]))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| rec.key.name.split_once('.').map(|(_, g)| g))
                .unwrap_or("");
            let crd_group_lower = crd_group.to_ascii_lowercase();
            let crd_kind_lower = crd_kind.to_ascii_lowercase();
            let verified_zero = verified_crds.contains(&rec.key.name)
                || verified_crds.contains(&rec.key.name.to_ascii_lowercase())
                || verified_crds.contains(crd_kind)
                || verified_crds.contains(&crd_kind_lower);
            if verified_zero
                && !ctx
                    .present_resource_group_kinds
                    .contains(&(crd_group_lower, crd_kind_lower))
            {
                push_orphan(
                    &mut entries,
                    rec,
                    "Cluster",
                    &format!("CustomResourceDefinition '{crd_kind}' has 0 verified instances"),
                    None,
                    now_ms,
                );
            }
        }
    }

    // Sort deterministically: active orphans first, largest reclaimable bytes first, then kind/ns/name.
    entries.sort_by(|a, b| {
        a.suppressed_by_annotation
            .cmp(&b.suppressed_by_annotation)
            .then_with(|| {
                b.reclaimable_storage_bytes
                    .unwrap_or(0)
                    .cmp(&a.reclaimable_storage_bytes.unwrap_or(0))
            })
            .then_with(|| a.key.kind.kind.cmp(&b.key.kind.kind))
            .then_with(|| a.key.namespace.cmp(&b.key.namespace))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });

    let mut counts_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_reclaimable_bytes = 0u64;
    for entry in &entries {
        if entry.suppressed_by_annotation {
            continue;
        }
        *counts_by_kind
            .entry(entry.key.kind.kind.clone())
            .or_insert(0) += 1;
        if let Some(bytes) = entry.reclaimable_storage_bytes {
            total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(bytes);
        }
    }

    OrphanSweepReport {
        cluster_id: snapshot.cluster_id.clone(),
        entries,
        counts_by_kind,
        total_reclaimable_bytes,
        scanned_at_epoch_ms: now_ms,
    }
}

struct UsageIndex<'a> {
    used_configmaps: HashSet<(String, String)>,
    used_secrets: HashSet<(String, String)>,
    used_pvcs: HashSet<(String, String)>,
    used_storage_classes: HashSet<String>,
    used_service_accounts: HashSet<(String, String)>,
    used_roles: HashSet<(String, String)>,
    used_cluster_roles: HashSet<String>,
    used_priority_classes: HashSet<String>,
    existing_services: HashSet<(String, String)>,
    existing_pvcs: HashSet<(String, String)>,
    existing_sas: HashSet<(String, String)>,
    existing_roles: HashSet<(String, String)>,
    existing_cluster_roles: HashSet<String>,
    existing_workloads: HashSet<(String, String, String)>,
    active_statefulsets: HashMap<(String, String), Vec<String>>,
    active_sts_prefixes_by_ns: HashMap<String, Vec<String>>,
    active_job_uids: HashSet<String>,
    pod_owner_uids: HashSet<String>,
    services_with_ready_endpoints: HashSet<(String, String)>,
    has_endpoint_inventory: bool,
    pods_by_ns: HashMap<String, Vec<&'a ResourceRecord>>,
    loaded_kinds: HashSet<String>,
    present_resource_group_kinds: HashSet<(String, String)>,
}

impl<'a> UsageIndex<'a> {
    fn has_kind(&self, kind: &str) -> bool {
        self.loaded_kinds.contains(&kind.to_ascii_lowercase())
    }

    fn build(snapshot: &'a ClusterSnapshot) -> Self {
        let mut idx = Self {
            used_configmaps: HashSet::new(),
            used_secrets: HashSet::new(),
            used_pvcs: HashSet::new(),
            used_storage_classes: HashSet::new(),
            used_service_accounts: HashSet::new(),
            used_roles: HashSet::new(),
            used_cluster_roles: HashSet::new(),
            used_priority_classes: HashSet::new(),
            existing_services: HashSet::new(),
            existing_pvcs: HashSet::new(),
            existing_sas: HashSet::new(),
            existing_roles: HashSet::new(),
            existing_cluster_roles: HashSet::new(),
            existing_workloads: HashSet::new(),
            active_statefulsets: HashMap::new(),
            active_sts_prefixes_by_ns: HashMap::new(),
            active_job_uids: HashSet::new(),
            pod_owner_uids: HashSet::new(),
            services_with_ready_endpoints: HashSet::new(),
            has_endpoint_inventory: false,
            pods_by_ns: HashMap::new(),
            loaded_kinds: HashSet::new(),
            present_resource_group_kinds: HashSet::new(),
        };

        for (kind_key, records) in &snapshot.resources_by_kind {
            if let Some(kind_name) = kind_key.rsplit('/').next().filter(|s| !s.is_empty()) {
                idx.loaded_kinds.insert(kind_name.to_ascii_lowercase());
            }
            if let Some(first) = records.first() {
                let kind_lower = first.key.kind.kind.to_ascii_lowercase();
                if !kind_lower.is_empty() {
                    idx.loaded_kinds.insert(kind_lower.clone());
                }
                if !first
                    .key
                    .kind
                    .kind
                    .eq_ignore_ascii_case("CustomResourceDefinition")
                {
                    idx.present_resource_group_kinds
                        .insert((first.key.kind.group.to_ascii_lowercase(), kind_lower));
                }
            }
        }

        // Index Services, PVCs, SAs, Roles, ClusterRoles
        for rec in resources_of_kind(snapshot, "Service") {
            idx.existing_services
                .insert((rec_ns(rec), rec.key.name.clone()));
        }
        for rec in resources_of_kind(snapshot, "PersistentVolumeClaim") {
            let ns = rec_ns(rec);
            idx.existing_pvcs.insert((ns, rec.key.name.clone()));
            if let Some(sc) = rec
                .summary_json
                .as_ref()
                .and_then(|j| json_str(j, &["spec", "storageClassName"]))
                .filter(|s| !s.is_empty())
            {
                idx.used_storage_classes.insert(sc.to_owned());
            }
        }
        for rec in resources_of_kind(snapshot, "PersistentVolume") {
            if let Some(j) = rec.summary_json.as_ref() {
                if let Some(sc) =
                    json_str(j, &["spec", "storageClassName"]).filter(|s| !s.is_empty())
                {
                    idx.used_storage_classes.insert(sc.to_owned());
                }
                for secret_path in [
                    &["spec", "csi", "nodePublishSecretRef"][..],
                    &["spec", "csi", "controllerPublishSecretRef"][..],
                    &["spec", "csi", "nodeStageSecretRef"][..],
                    &["spec", "csi", "controllerExpandSecretRef"][..],
                ] {
                    if let Some(s_name) = json_at(j, secret_path)
                        .and_then(|v| v.get("name"))
                        .and_then(Value::as_str)
                    {
                        let s_ns = json_at(j, secret_path)
                            .and_then(|v| v.get("namespace"))
                            .and_then(Value::as_str)
                            .unwrap_or("default");
                        idx.used_secrets
                            .insert((s_ns.to_owned(), s_name.to_owned()));
                    }
                }
            }
        }
        for rec in resources_of_kind(snapshot, "ServiceAccount") {
            let ns = rec_ns(rec);
            idx.existing_sas.insert((ns.clone(), rec.key.name.clone()));
            if let Some(j) = rec.summary_json.as_ref() {
                for field in ["secrets", "imagePullSecrets"] {
                    if let Some(arr) = j.get(field).and_then(Value::as_array) {
                        for item in arr {
                            if let Some(s_name) = item.get("name").and_then(Value::as_str) {
                                idx.used_secrets.insert((ns.clone(), s_name.to_owned()));
                            }
                        }
                    }
                }
            }
        }
        for rec in resources_of_kind(snapshot, "Role") {
            idx.existing_roles
                .insert((rec_ns(rec), rec.key.name.clone()));
        }
        for rec in resources_of_kind(snapshot, "ClusterRole") {
            idx.existing_cluster_roles.insert(rec.key.name.clone());
        }

        // Index Endpoints & EndpointSlices for Service readiness
        let endpoint_slices = resources_of_kind(snapshot, "EndpointSlice");
        let legacy_endpoints = resources_of_kind(snapshot, "Endpoints");
        idx.has_endpoint_inventory = idx.has_kind("EndpointSlice") || idx.has_kind("Endpoints");

        for ep in endpoint_slices {
            let ns = rec_ns(ep);
            let Some(j) = ep.summary_json.as_ref() else {
                continue;
            };
            let svc_name = ep
                .labels
                .get("kubernetes.io/service-name")
                .map(String::as_str)
                .or_else(|| json_str(j, &["metadata", "labels", "kubernetes.io/service-name"]));
            let Some(svc_name) = svc_name else {
                continue;
            };
            let has_ready = j
                .get("endpoints")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|e| {
                        json_at(e, &["conditions", "ready"])
                            .and_then(Value::as_bool)
                            .unwrap_or(true)
                    })
                });
            if has_ready {
                idx.services_with_ready_endpoints
                    .insert((ns, svc_name.to_owned()));
            }
        }
        for ep in legacy_endpoints {
            let ns = rec_ns(ep);
            let has_ready = ep
                .summary_json
                .as_ref()
                .and_then(|j| j.get("subsets"))
                .and_then(Value::as_array)
                .is_some_and(|subsets| {
                    subsets.iter().any(|s| {
                        s.get("addresses")
                            .and_then(Value::as_array)
                            .is_some_and(|addrs| !addrs.is_empty())
                    })
                });
            if has_ready {
                idx.services_with_ready_endpoints
                    .insert((ns, ep.key.name.clone()));
            }
        }

        // Index Ingress & Gateway TLS Secrets
        for ing in resources_of_kind(snapshot, "Ingress") {
            let ns = rec_ns(ing);
            if let Some(tls_arr) = ing
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["spec", "tls"]))
                .and_then(Value::as_array)
            {
                for tls in tls_arr {
                    if let Some(s_name) = tls.get("secretName").and_then(Value::as_str) {
                        idx.used_secrets.insert((ns.clone(), s_name.to_owned()));
                    }
                }
            }
        }
        for gw in resources_of_kind(snapshot, "Gateway") {
            let ns = rec_ns(gw);
            if let Some(listeners) = gw
                .summary_json
                .as_ref()
                .and_then(|j| json_at(j, &["spec", "listeners"]))
                .and_then(Value::as_array)
            {
                for l in listeners {
                    if let Some(refs) =
                        json_at(l, &["tls", "certificateRefs"]).and_then(Value::as_array)
                    {
                        for r in refs {
                            if let Some(s_name) = r.get("name").and_then(Value::as_str) {
                                let r_ns = r
                                    .get("namespace")
                                    .and_then(Value::as_str)
                                    .unwrap_or(ns.as_str());
                                idx.used_secrets
                                    .insert((r_ns.to_owned(), s_name.to_owned()));
                            }
                        }
                    }
                }
            }
        }

        // Index Pods and Workloads (references to ConfigMaps, Secrets, PVCs, SAs, PriorityClasses)
        for pod in resources_of_kind(snapshot, "Pod") {
            let ns = rec_ns(pod);
            idx.pods_by_ns.entry(ns.clone()).or_default().push(pod);
            for uid in &pod.owner_uids {
                idx.pod_owner_uids.insert(uid.as_str().to_owned());
            }
            for (uid, _, _) in owner_ref_tuples(pod) {
                if !uid.is_empty() {
                    idx.pod_owner_uids.insert(uid);
                }
            }
            if let Some(spec) = extract_pod_spec(pod) {
                idx.index_pod_spec(&ns, spec);
            }
        }

        for wl_kind in [
            "Deployment",
            "StatefulSet",
            "DaemonSet",
            "ReplicaSet",
            "ReplicationController",
            "Job",
            "CronJob",
        ] {
            for rec in resources_of_kind(snapshot, wl_kind) {
                let is_builtin_group = rec.key.kind.group.is_empty()
                    || rec.key.kind.group.eq_ignore_ascii_case("apps")
                    || rec.key.kind.group.eq_ignore_ascii_case("extensions")
                    || rec.key.kind.group.eq_ignore_ascii_case("batch");
                if !is_builtin_group {
                    continue;
                }
                let ns = rec_ns(rec);
                idx.existing_workloads.insert((
                    ns.clone(),
                    wl_kind.to_ascii_lowercase(),
                    rec.key.name.clone(),
                ));

                if wl_kind == "StatefulSet" {
                    let replicas = rec
                        .summary_json
                        .as_ref()
                        .and_then(|j| json_i64(j, &["spec", "replicas"]))
                        .unwrap_or(1);
                    if replicas > 0 {
                        let vct_names: Vec<String> = rec
                            .summary_json
                            .as_ref()
                            .and_then(|j| json_at(j, &["spec", "volumeClaimTemplates"]))
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| json_str(v, &["metadata", "name"]))
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let prefixes = idx.active_sts_prefixes_by_ns.entry(ns.clone()).or_default();
                        for vct in &vct_names {
                            prefixes.push(format!("{vct}-{}-", rec.key.name));
                        }
                        idx.active_statefulsets
                            .insert((ns.clone(), rec.key.name.clone()), vct_names);
                    }
                }

                if wl_kind == "Job" {
                    let active = rec
                        .summary_json
                        .as_ref()
                        .and_then(|j| json_i64(j, &["status", "active"]))
                        .unwrap_or(0);
                    if active > 0 && !rec.key.uid.as_str().is_empty() {
                        idx.active_job_uids.insert(rec.key.uid.as_str().to_owned());
                    }
                }

                if let Some(spec) = extract_pod_spec(rec) {
                    idx.index_pod_spec(&ns, spec);
                }
            }
        }

        // Index RoleBindings & ClusterRoleBindings
        for rb in resources_of_kind(snapshot, "RoleBinding") {
            let ns = rec_ns(rb);
            if let Some(j) = rb.summary_json.as_ref() {
                let role_kind = json_str(j, &["roleRef", "kind"]).unwrap_or("");
                let role_name = json_str(j, &["roleRef", "name"]).unwrap_or("");
                if !role_name.is_empty() {
                    if role_kind == "ClusterRole" {
                        idx.used_cluster_roles.insert(role_name.to_owned());
                    } else {
                        idx.used_roles.insert((ns.clone(), role_name.to_owned()));
                    }
                }
                idx.index_binding_subjects(j, Some(&ns));
            }
        }
        for crb in resources_of_kind(snapshot, "ClusterRoleBinding") {
            if let Some(j) = crb.summary_json.as_ref() {
                if let Some(role_name) = json_str(j, &["roleRef", "name"]).filter(|s| !s.is_empty())
                {
                    idx.used_cluster_roles.insert(role_name.to_owned());
                }
                idx.index_binding_subjects(j, None);
            }
        }

        idx
    }

    fn index_pod_spec(&mut self, ns: &str, spec: &Value) {
        if let Some(sa) = spec
            .get("serviceAccountName")
            .or_else(|| spec.get("serviceAccount"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.used_service_accounts
                .insert((ns.to_owned(), sa.to_owned()));
        }

        if let Some(pc) = spec
            .get("priorityClassName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.used_priority_classes.insert(pc.to_owned());
        }

        if let Some(pull_secrets) = spec.get("imagePullSecrets").and_then(Value::as_array) {
            for item in pull_secrets {
                if let Some(s_name) = item.get("name").and_then(Value::as_str) {
                    self.used_secrets.insert((ns.to_owned(), s_name.to_owned()));
                }
            }
        }

        if let Some(volumes) = spec.get("volumes").and_then(Value::as_array) {
            for vol in volumes {
                if let Some(cm) = json_str(vol, &["configMap", "name"]) {
                    self.used_configmaps.insert((ns.to_owned(), cm.to_owned()));
                }
                if let Some(sec) = json_str(vol, &["secret", "secretName"]) {
                    self.used_secrets.insert((ns.to_owned(), sec.to_owned()));
                }
                if let Some(pvc) = json_str(vol, &["persistentVolumeClaim", "claimName"]) {
                    self.used_pvcs.insert((ns.to_owned(), pvc.to_owned()));
                }
                if let Some(sources) =
                    json_at(vol, &["projected", "sources"]).and_then(Value::as_array)
                {
                    for src in sources {
                        if let Some(cm) = json_str(src, &["configMap", "name"]) {
                            self.used_configmaps.insert((ns.to_owned(), cm.to_owned()));
                        }
                        if let Some(sec) = json_str(src, &["secret", "name"]) {
                            self.used_secrets.insert((ns.to_owned(), sec.to_owned()));
                        }
                    }
                }
            }
        }

        for list_field in ["containers", "initContainers", "ephemeralContainers"] {
            if let Some(containers) = spec.get(list_field).and_then(Value::as_array) {
                for c in containers {
                    if let Some(env_from) = c.get("envFrom").and_then(Value::as_array) {
                        for ef in env_from {
                            if let Some(cm) = json_str(ef, &["configMapRef", "name"]) {
                                self.used_configmaps.insert((ns.to_owned(), cm.to_owned()));
                            }
                            if let Some(sec) = json_str(ef, &["secretRef", "name"]) {
                                self.used_secrets.insert((ns.to_owned(), sec.to_owned()));
                            }
                        }
                    }
                    if let Some(envs) = c.get("env").and_then(Value::as_array) {
                        for env in envs {
                            if let Some(cm) =
                                json_str(env, &["valueFrom", "configMapKeyRef", "name"])
                            {
                                self.used_configmaps.insert((ns.to_owned(), cm.to_owned()));
                            }
                            if let Some(sec) = json_str(env, &["valueFrom", "secretKeyRef", "name"])
                            {
                                self.used_secrets.insert((ns.to_owned(), sec.to_owned()));
                            }
                        }
                    }
                }
            }
        }
    }

    fn index_binding_subjects(&mut self, j: &Value, default_ns: Option<&str>) {
        let Some(subjects) = j.get("subjects").and_then(Value::as_array) else {
            return;
        };
        for subj in subjects {
            if subj.get("kind").and_then(Value::as_str) == Some("ServiceAccount")
                && let Some(name) = subj.get("name").and_then(Value::as_str)
            {
                let ns = subj
                    .get("namespace")
                    .and_then(Value::as_str)
                    .or(default_ns)
                    .unwrap_or("default");
                self.used_service_accounts
                    .insert((ns.to_owned(), name.to_owned()));
            }
        }
    }
}

fn push_orphan(
    entries: &mut Vec<OrphanedResourceEntry>,
    rec: &ResourceRecord,
    category: &str,
    reason: &str,
    reclaimable_storage_bytes: Option<u64>,
    now_ms: i64,
) {
    let suppressed = is_suppressed_by_annotation(rec);
    let age_ms = (rec.created_at_epoch_ms > 0)
        .then(|| now_ms.saturating_sub(rec.created_at_epoch_ms).max(0));
    entries.push(OrphanedResourceEntry {
        key: rec.key.clone(),
        category: category.to_owned(),
        reason: reason.to_owned(),
        reclaimable_storage_bytes,
        age_ms,
        suppressed_by_annotation: suppressed,
    });
}

fn is_suppressed_by_annotation(rec: &ResourceRecord) -> bool {
    for key in ["kor/used", "clustivo.dev/keep"] {
        if rec
            .annotations
            .get(key)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        {
            return true;
        }
        if rec
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["metadata", "annotations", key]))
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        {
            return true;
        }
    }
    false
}

fn kind_allowed(kind: &str, filter: &HashSet<String>) -> bool {
    filter.is_empty() || filter.contains(&kind.to_ascii_lowercase())
}

fn matches_ns_filter(rec: &ResourceRecord, ns_filter: Option<&str>) -> bool {
    match ns_filter {
        Some(target) => rec.key.namespace.as_deref() == Some(target),
        None => true,
    }
}

fn rec_ns(rec: &ResourceRecord) -> String {
    rec.key
        .namespace
        .clone()
        .unwrap_or_else(|| "default".to_owned())
}

fn is_system_configmap(rec: &ResourceRecord) -> bool {
    matches!(
        rec.key.name.as_str(),
        "kube-root-ca.crt"
            | "istio-ca-root-cert"
            | "openshift-service-ca.crt"
            | "extension-apiserver-authentication"
            | "kubeadm-config"
            | "cluster-info"
    )
}

fn is_system_secret(rec: &ResourceRecord, ctx: &UsageIndex<'_>) -> bool {
    let secret_type = rec
        .summary_json
        .as_ref()
        .and_then(|j| json_str(j, &["type"]))
        .unwrap_or("");
    if matches!(
        secret_type,
        "helm.sh/release.v1" | "bootstrap.kubernetes.io/token"
    ) {
        return true;
    }
    if secret_type == "kubernetes.io/service-account-token" {
        if !ctx.has_kind("ServiceAccount") {
            return true;
        }
        let sa_name = rec
            .annotations
            .get("kubernetes.io/service-account.name")
            .map(String::as_str)
            .or_else(|| {
                rec.summary_json.as_ref().and_then(|j| {
                    json_str(
                        j,
                        &[
                            "metadata",
                            "annotations",
                            "kubernetes.io/service-account.name",
                        ],
                    )
                })
            });
        if let Some(sa) = sa_name {
            let ns = rec_ns(rec);
            if sa == "default" || ctx.existing_sas.contains(&(ns, sa.to_owned())) {
                return true;
            }
        }
    }
    false
}

fn is_system_service(rec: &ResourceRecord) -> bool {
    rec.key.name == "kubernetes" && rec.key.namespace.as_deref() == Some("default")
}

fn is_system_rbac_name(name: &str) -> bool {
    name.starts_with("system:")
}

fn is_system_cluster_role(rec: &ResourceRecord) -> bool {
    if is_system_rbac_name(&rec.key.name)
        || matches!(
            rec.key.name.as_str(),
            "cluster-admin" | "admin" | "edit" | "view"
        )
    {
        return true;
    }
    if rec
        .summary_json
        .as_ref()
        .and_then(|j| j.get("aggregationRule"))
        .is_some()
    {
        return true;
    }
    if rec
        .labels
        .keys()
        .any(|k| k.starts_with("rbac.authorization.k8s.io/aggregate-to-"))
    {
        return true;
    }
    false
}

fn is_default_storage_class(rec: &ResourceRecord) -> bool {
    for key in [
        "storageclass.kubernetes.io/is-default-class",
        "storageclass.beta.kubernetes.io/is-default-class",
    ] {
        if rec
            .annotations
            .get(key)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        {
            return true;
        }
        if rec
            .summary_json
            .as_ref()
            .and_then(|j| json_str(j, &["metadata", "annotations", key]))
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        {
            return true;
        }
    }
    false
}

fn is_owned_by_active_statefulset(pvc: &ResourceRecord, ctx: &UsageIndex<'_>) -> bool {
    let ns = rec_ns(pvc);
    for (_, kind, name) in owner_ref_tuples(pvc) {
        if kind == "StatefulSet" && ctx.active_statefulsets.contains_key(&(ns.clone(), name)) {
            return true;
        }
    }
    if let Some(prefixes) = ctx.active_sts_prefixes_by_ns.get(&ns) {
        for prefix in prefixes {
            if pvc.key.name.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

fn extract_pvc_storage_bytes(rec: &ResourceRecord) -> Option<u64> {
    let j = rec.summary_json.as_ref()?;
    let raw = json_str(j, &["status", "capacity", "storage"])
        .or_else(|| json_str(j, &["spec", "resources", "requests", "storage"]))?;
    MemoryBytes::parse_k8s(raw).ok().map(MemoryBytes::as_bytes)
}

fn extract_pv_storage_bytes(rec: &ResourceRecord) -> Option<u64> {
    let j = rec.summary_json.as_ref()?;
    let raw = json_str(j, &["spec", "capacity", "storage"])?;
    MemoryBytes::parse_k8s(raw).ok().map(MemoryBytes::as_bytes)
}

fn count_matching_pods(
    pods_by_ns: &HashMap<String, Vec<&ResourceRecord>>,
    ns: &str,
    sel: &crate::helpers::LabelSelectorSpec,
) -> usize {
    pods_by_ns.get(ns).map_or(0, |pods| {
        pods.iter().filter(|p| sel.matches(&p.labels)).count()
    })
}

fn extract_ingress_backend_services(rec: &ResourceRecord) -> Vec<String> {
    let mut svcs = Vec::new();
    let Some(j) = rec.summary_json.as_ref() else {
        return svcs;
    };
    if let Some(def) = json_str(j, &["spec", "defaultBackend", "service", "name"])
        .or_else(|| json_str(j, &["spec", "backend", "serviceName"]))
    {
        svcs.push(def.to_owned());
    }
    if let Some(rules) = json_at(j, &["spec", "rules"]).and_then(Value::as_array) {
        for rule in rules {
            if let Some(paths) = json_at(rule, &["http", "paths"]).and_then(Value::as_array) {
                for p in paths {
                    if let Some(s) = json_str(p, &["backend", "service", "name"])
                        .or_else(|| json_str(p, &["backend", "serviceName"]))
                    {
                        svcs.push(s.to_owned());
                    }
                }
            }
        }
    }
    svcs
}

struct HttpRouteBackendInfo {
    service_backends: Vec<(String, String)>,
    has_redirect_or_direct_response: bool,
    has_non_service_backend_ref: bool,
}

fn inspect_httproute_backends(rec: &ResourceRecord, default_ns: &str) -> HttpRouteBackendInfo {
    let mut info = HttpRouteBackendInfo {
        service_backends: Vec::new(),
        has_redirect_or_direct_response: false,
        has_non_service_backend_ref: false,
    };
    let Some(j) = rec.summary_json.as_ref() else {
        return info;
    };
    if let Some(rules) = json_at(j, &["spec", "rules"]).and_then(Value::as_array) {
        for rule in rules {
            if let Some(filters) = rule.get("filters").and_then(Value::as_array) {
                for f in filters {
                    if let Some(ty) = f.get("type").and_then(Value::as_str)
                        && (ty.eq_ignore_ascii_case("RequestRedirect")
                            || ty.eq_ignore_ascii_case("DirectResponse"))
                    {
                        info.has_redirect_or_direct_response = true;
                    }
                }
            }
            if let Some(backends) = rule.get("backendRefs").and_then(Value::as_array) {
                for b in backends {
                    let kind = b.get("kind").and_then(Value::as_str).unwrap_or("Service");
                    if !kind.is_empty() && !kind.eq_ignore_ascii_case("Service") {
                        info.has_non_service_backend_ref = true;
                        continue;
                    }
                    if let Some(name) = b.get("name").and_then(Value::as_str) {
                        let ns = b
                            .get("namespace")
                            .and_then(Value::as_str)
                            .unwrap_or(default_ns);
                        info.service_backends.push((ns.to_owned(), name.to_owned()));
                    }
                }
            }
        }
    }
    info
}

fn is_builtin_hpa_scale_target(api_version: &str, kind: &str) -> bool {
    let group = match api_version.trim().split_once('/') {
        Some((g, _)) => g.trim(),
        None => "",
    };
    let is_builtin_group = group.is_empty()
        || group.eq_ignore_ascii_case("apps")
        || group.eq_ignore_ascii_case("extensions")
        || group.eq_ignore_ascii_case("batch");
    if !is_builtin_group {
        return false;
    }
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "deployment"
            | "statefulset"
            | "daemonset"
            | "replicaset"
            | "replicationcontroller"
            | "job"
            | "cronjob"
    )
}

fn check_binding_orphan_reason(
    rec: &ResourceRecord,
    is_cluster: bool,
    ctx: &UsageIndex<'_>,
) -> Option<String> {
    let j = rec.summary_json.as_ref()?;
    let subjects = j.get("subjects").and_then(Value::as_array);
    if subjects.is_none_or(Vec::is_empty) {
        return Some("Binding defines no subjects".to_owned());
    }

    let role_kind = json_str(j, &["roleRef", "kind"]).unwrap_or("");
    let role_name = json_str(j, &["roleRef", "name"]).unwrap_or("");
    if role_name.is_empty() {
        return Some("Binding has an empty roleRef".to_owned());
    }

    if role_kind == "Role" && !is_cluster {
        let ns = rec_ns(rec);
        if ctx.has_kind("Role") && !ctx.existing_roles.contains(&(ns, role_name.to_owned())) {
            return Some(format!("RoleBinding targets missing Role '{role_name}'"));
        }
    } else if role_kind == "ClusterRole"
        && !is_system_rbac_name(role_name)
        && !matches!(role_name, "cluster-admin" | "admin" | "edit" | "view")
        && ctx.has_kind("ClusterRole")
        && !ctx.existing_cluster_roles.contains(role_name)
    {
        return Some(format!("Binding targets missing ClusterRole '{role_name}'"));
    }

    // If all subjects are ServiceAccounts and SAs were captured in snapshot, check if any exists.
    if let Some(subjs) = subjects
        && ctx.has_kind("ServiceAccount")
        && subjs
            .iter()
            .all(|s| s.get("kind").and_then(Value::as_str) == Some("ServiceAccount"))
    {
        let binding_ns = rec.key.namespace.as_deref().unwrap_or("default");
        let any_sa_exists = subjs.iter().any(|s| {
            let Some(name) = s.get("name").and_then(Value::as_str) else {
                return false;
            };
            let ns = s
                .get("namespace")
                .and_then(Value::as_str)
                .unwrap_or(binding_ns);
            name == "default" || ctx.existing_sas.contains(&(ns.to_owned(), name.to_owned()))
        });
        if !any_sa_exists {
            return Some("All ServiceAccount subjects in binding no longer exist".to_owned());
        }
    }

    None
}

//! Pure-Rust Device Resources analysis engine combining multi-vendor extended accelerator
//! resources (`nvidia.com/gpu`, `amd.com/gpu`, `intel.com/gpu`, `habana.ai/gaudi`,
//! `aws.amazon.com/neuron`, `google.com/tpu`, `nvidia.com/mig-*`) with Kubernetes DRA
//! (`resource.k8s.io/*` `ResourceSlice`, `ResourceClaim`, `ResourceClaimTemplate`, `DeviceClass`).
//!
//! Zero I/O, zero `tokio`, zero external crates beyond `clustivo-types` and `serde_json`.

use std::collections::{BTreeMap, BTreeSet};

use clustivo_types::{
    AcceleratorKindCount, ClusterId, ClusterSnapshot, DeviceResourcesReport, DraClaimConsumer,
    DraClaimState, DraClaimSummary, DraClaimTemplateSummary, DraClassSummary, DraDeviceEntry,
    DraDeviceHealth, DraDeviceTaint, DraMigPartitionSummary, DraSliceSummary, HealthLevel,
    NamespaceScope, NodeAcceleratorRow, ObjectKey, ResourceCategory, ResourceKindRef, ResourceUid,
};
use serde_json::Value;

use crate::helpers::{json_at, json_bool, json_str};

pub(crate) const KNOWN_ACCELERATOR_RESOURCES: &[&str] = &[
    "nvidia.com/gpu",
    "amd.com/gpu",
    "intel.com/gpu",
    "habana.ai/gaudi",
    "aws.amazon.com/neuron",
    "google.com/tpu",
];

/// Returns `true` if `resource_name` is a recognized extended accelerator resource.
pub(crate) fn is_accelerator_resource_name(resource_name: &str) -> bool {
    let lower = resource_name.trim().to_ascii_lowercase();
    KNOWN_ACCELERATOR_RESOURCES.iter().any(|k| lower == *k) || lower.starts_with("nvidia.com/mig-")
}

/// Analyzes multi-vendor GPU and DRA resources from a [`ClusterSnapshot`].
#[must_use]
pub fn analyze_device_resources(
    snapshot: &ClusterSnapshot,
    ns_scope: &NamespaceScope,
) -> DeviceResourcesReport {
    let mut nodes = Vec::new();
    let mut pods = Vec::new();
    let mut claims = Vec::new();
    let mut templates = Vec::new();
    let mut classes = Vec::new();
    let mut slices = Vec::new();
    let mut dra_api_version: Option<String> = None;

    for kind_ref in &snapshot.discovered_kinds {
        if kind_ref.group.eq_ignore_ascii_case("resource.k8s.io") && dra_api_version.is_none() {
            dra_api_version = Some(kind_ref.version.clone());
        }
    }

    for records in snapshot.resources_by_kind.values() {
        for rec in records.iter() {
            let Some(json) = rec.summary_json.as_deref() else {
                continue;
            };
            if rec.key.kind.group.eq_ignore_ascii_case("resource.k8s.io")
                && dra_api_version.is_none()
            {
                dra_api_version = Some(rec.key.kind.version.clone());
            }
            match rec.key.kind.kind.as_str() {
                "Node" => nodes.push(json),
                "Pod" => pods.push(json),
                "ResourceClaim" => claims.push(json),
                "ResourceClaimTemplate" => templates.push(json),
                "DeviceClass" => classes.push(json),
                "ResourceSlice" => slices.push(json),
                _ => {}
            }
        }
    }

    let namespace = match ns_scope {
        NamespaceScope::Named(n) => Some(n.as_str()),
        NamespaceScope::All | NamespaceScope::Multiple(_) => None,
    };
    let extra_ns_filter = if matches!(ns_scope, NamespaceScope::Multiple(_)) {
        Some(ns_scope)
    } else {
        None
    };

    analyze_device_resources_impl(
        &snapshot.cluster_id,
        namespace,
        dra_api_version,
        &nodes,
        &pods,
        &claims,
        &templates,
        &classes,
        &slices,
        extra_ns_filter,
    )
}

/// Analyzes multi-vendor GPU and DRA resources directly from raw Kubernetes JSON lists.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn analyze_device_resources_raw(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    dra_api_version: Option<String>,
    nodes: &[Value],
    pods: &[Value],
    claims: &[Value],
    templates: &[Value],
    classes: &[Value],
    slices: &[Value],
) -> DeviceResourcesReport {
    let node_refs: Vec<&Value> = nodes.iter().collect();
    let pod_refs: Vec<&Value> = pods.iter().collect();
    let claim_refs: Vec<&Value> = claims.iter().collect();
    let template_refs: Vec<&Value> = templates.iter().collect();
    let class_refs: Vec<&Value> = classes.iter().collect();
    let slice_refs: Vec<&Value> = slices.iter().collect();
    analyze_device_resources_impl(
        cluster_id,
        namespace,
        dra_api_version,
        &node_refs,
        &pod_refs,
        &claim_refs,
        &template_refs,
        &class_refs,
        &slice_refs,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn analyze_device_resources_impl(
    cluster_id: &ClusterId,
    namespace: Option<&str>,
    dra_api_version: Option<String>,
    nodes: &[&Value],
    pods: &[&Value],
    claims: &[&Value],
    templates: &[&Value],
    classes: &[&Value],
    slices: &[&Value],
    extra_ns_filter: Option<&NamespaceScope>,
) -> DeviceResourcesReport {
    let matches_ns = |ns: Option<&str>| -> bool {
        if let Some(target) = namespace
            && ns != Some(target)
        {
            return false;
        }
        if let Some(scope) = extra_ns_filter {
            return scope.matches(ns);
        }
        true
    };

    let effective_version = dra_api_version
        .clone()
        .or_else(|| detect_dra_version(claims, templates, classes, slices));
    let ver_str = effective_version.as_deref().unwrap_or("v1");

    // Index pods by (namespace, name) for consumer key lookup, aggregate requested GPUs per node,
    // and capture K8s 1.35–1.36 `allocatedResourcesStatus` DRA device health signals.
    let mut pod_uid_index: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut pod_uid_set: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut requested_by_node: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut device_health_index: BTreeMap<
        (String, String, String),
        (DraDeviceHealth, Option<String>),
    > = BTreeMap::new();

    for &pod in pods {
        let pod_ns = json_str(pod, &["metadata", "namespace"]).unwrap_or("default");
        let pod_name = json_str(pod, &["metadata", "name"]).unwrap_or("");
        let pod_uid = json_str(pod, &["metadata", "uid"]).unwrap_or("");
        if !pod_name.is_empty() {
            pod_uid_index.insert((pod_ns.to_owned(), pod_name.to_owned()), pod_uid.to_owned());
        }
        if !pod_uid.is_empty() {
            pod_uid_set.insert(pod_uid.to_owned(), (pod_ns.to_owned(), pod_name.to_owned()));
        }

        collect_pod_dra_health(pod, &mut device_health_index);

        let phase = json_str(pod, &["status", "phase"]).unwrap_or("");
        if matches!(phase, "Succeeded" | "Failed" | "Completed") {
            continue;
        }
        let Some(node_name) = json_str(pod, &["spec", "nodeName"]).filter(|s| !s.is_empty()) else {
            continue;
        };

        let mut pod_reqs: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(containers) = json_at(pod, &["spec", "containers"]).and_then(Value::as_array) {
            for c in containers {
                collect_container_accelerator_requests(c, &mut pod_reqs);
            }
        }
        if let Some(inits) = json_at(pod, &["spec", "initContainers"]).and_then(Value::as_array) {
            let mut init_max: BTreeMap<String, u64> = BTreeMap::new();
            for c in inits {
                let mut single = BTreeMap::new();
                collect_container_accelerator_requests(c, &mut single);
                for (k, v) in single {
                    let entry = init_max.entry(k).or_insert(0);
                    *entry = (*entry).max(v);
                }
            }
            for (k, v) in init_max {
                let entry = pod_reqs.entry(k).or_insert(0);
                *entry = (*entry).max(v);
            }
        }
        let node_reqs = requested_by_node.entry(node_name.to_owned()).or_default();
        for (k, v) in pod_reqs {
            let entry = node_reqs.entry(k).or_insert(0);
            *entry = entry.saturating_add(v);
        }
    }

    // Parse all claims to build the authoritative (driver, pool, device) -> claim allocation index.
    let mut allocated_index: BTreeMap<(String, String, String), (String, String, ObjectKey)> =
        BTreeMap::new();
    let mut claim_summaries = Vec::new();
    let mut pending_claims_count = 0usize;
    let mut orphaned_claims_count = 0usize;

    for &claim in claims {
        let name = json_str(claim, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let ns = json_str(claim, &["metadata", "namespace"])
            .unwrap_or("default")
            .to_owned();
        let uid = json_str(claim, &["metadata", "uid"]).unwrap_or("");
        let claim_key = make_dra_key(
            cluster_id,
            ver_str,
            "ResourceClaim",
            "resourceclaims",
            true,
            Some(ns.clone()),
            &name,
            uid,
        );

        let alloc_results = json_at(claim, &["status", "allocation", "devices", "results"])
            .and_then(Value::as_array);
        let is_allocated = json_at(claim, &["status", "allocation"]).is_some_and(|v| !v.is_null());

        let mut primary_driver: Option<String> = None;
        let mut primary_pool: Option<String> = None;
        if let Some(results) = alloc_results {
            for r in results {
                let driver = r.get("driver").and_then(Value::as_str).unwrap_or("");
                let pool = r.get("pool").and_then(Value::as_str).unwrap_or("");
                let device = r.get("device").and_then(Value::as_str).unwrap_or("");
                if primary_driver.is_none() && !driver.is_empty() {
                    primary_driver = Some(driver.to_owned());
                }
                if primary_pool.is_none() && !pool.is_empty() {
                    primary_pool = Some(pool.to_owned());
                }
                if !driver.is_empty() && !pool.is_empty() && !device.is_empty() {
                    allocated_index.insert(
                        (driver.to_owned(), pool.to_owned(), device.to_owned()),
                        (name.clone(), ns.clone(), claim_key.clone()),
                    );
                }
            }
        }
        collect_claim_dra_health(claim, &mut device_health_index);

        if !matches_ns(Some(&ns)) {
            continue;
        }

        let consumers: Vec<DraClaimConsumer> = json_at(claim, &["status", "reservedFor"])
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|item| {
                        let resource = item
                            .get("resource")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let cname = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let cuid = item.get("uid").and_then(Value::as_str).map(str::to_owned);
                        let pod_key = if resource.eq_ignore_ascii_case("pods") {
                            let resolved_uid = cuid
                                .clone()
                                .or_else(|| {
                                    pod_uid_index
                                        .get(&(ns.clone(), cname.clone()))
                                        .cloned()
                                        .filter(|s| !s.is_empty())
                                })
                                .unwrap_or_default();
                            Some(ObjectKey {
                                cluster_id: cluster_id.clone(),
                                kind: ResourceKindRef::pod(),
                                namespace: Some(
                                    cuid.as_deref()
                                        .and_then(|u| pod_uid_set.get(u))
                                        .map_or_else(|| ns.clone(), |(pns, _)| pns.clone()),
                                ),
                                name: cname.clone(),
                                uid: ResourceUid::from(resolved_uid),
                            })
                        } else {
                            None
                        };
                        DraClaimConsumer {
                            resource,
                            name: cname,
                            uid: cuid,
                            pod_key,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let state = if !is_allocated {
            pending_claims_count += 1;
            DraClaimState::Pending
        } else if consumers.is_empty() {
            orphaned_claims_count += 1;
            DraClaimState::Orphaned
        } else {
            DraClaimState::AllocatedInUse
        };

        let device_class = extract_claim_device_class(claim);
        let device_count = alloc_results.map_or_else(
            || {
                json_at(claim, &["spec", "devices", "requests"])
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
            },
            Vec::len,
        );

        claim_summaries.push(DraClaimSummary {
            key: claim_key,
            name,
            namespace: ns,
            state,
            driver: primary_driver,
            pool: primary_pool,
            device_class,
            device_count,
            consumers,
        });
    }

    claim_summaries.sort_by(|a, b| {
        claim_state_rank(b.state)
            .cmp(&claim_state_rank(a.state))
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.name.cmp(&b.name))
    });

    // Join ResourceSlices <-> allocated ResourceClaims, plus K8s 1.35–1.36 health/taints/MIG counters.
    let mut slice_summaries = Vec::with_capacity(slices.len());
    let mut dra_by_node: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new(); // (slices, alloc, total)
    let mut unhealthy_nodes: BTreeSet<String> = BTreeSet::new();
    let mut total_dra_devices = 0usize;
    let mut total_dra_allocated = 0usize;
    let mut total_unhealthy_devices = 0usize;
    let mut total_tainted_devices = 0usize;
    let mut total_mig_partitions = 0usize;

    for &slice in slices {
        let name = json_str(slice, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let uid = json_str(slice, &["metadata", "uid"]).unwrap_or("");
        let driver = json_str(slice, &["spec", "driver"])
            .unwrap_or("")
            .to_owned();
        let pool_name = json_str(slice, &["spec", "pool", "name"])
            .unwrap_or("")
            .to_owned();
        let node_name = json_str(slice, &["spec", "nodeName"])
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let all_nodes = json_bool(slice, &["spec", "allNodes"]).unwrap_or(false);

        let shared_counter_names: BTreeSet<String> = json_at(slice, &["spec", "sharedCounters"])
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|cs| cs.get("name").and_then(Value::as_str))
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let shared_counter_sets = shared_counter_names.len();
        let default_counter_set = shared_counter_names.iter().next().cloned();

        let mut devices = Vec::new();
        let mut allocated_count = 0usize;
        let mut slice_unhealthy_count = 0usize;
        let mut slice_tainted_count = 0usize;
        let mut mig_rollup: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();

        if let Some(arr) = json_at(slice, &["spec", "devices"]).and_then(Value::as_array) {
            for dev in arr {
                let dev_name = dev
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let lookup_key = (driver.clone(), pool_name.clone(), dev_name.clone());
                let (allocated_by_claim, allocated_by_namespace, allocated_claim_key) =
                    if let Some((cname, cns, ckey)) = allocated_index.get(&lookup_key) {
                        allocated_count += 1;
                        (Some(cname.clone()), Some(cns.clone()), Some(ckey.clone()))
                    } else {
                        (None, None, None)
                    };
                let is_allocated = allocated_by_claim.is_some();

                let (health, health_message) = resolve_device_health(
                    dev,
                    &lookup_key,
                    node_name.as_deref(),
                    &device_health_index,
                );
                if health == DraDeviceHealth::Unhealthy {
                    slice_unhealthy_count += 1;
                    if let Some(nn) = &node_name {
                        unhealthy_nodes.insert(nn.clone());
                    }
                }

                let taints = extract_device_taints(dev);
                if !taints.is_empty() {
                    slice_tainted_count += 1;
                }

                let mig_profile = extract_device_mig_profile(dev);
                let consumes_counter_set = dev
                    .get("consumesCounters")
                    .and_then(Value::as_array)
                    .and_then(|cs| cs.first())
                    .and_then(|c| c.get("counterSet").and_then(Value::as_str))
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);

                if let Some(profile) = &mig_profile {
                    let cs_name = consumes_counter_set
                        .or_else(|| default_counter_set.clone())
                        .unwrap_or_else(|| "default".to_owned());
                    let entry = mig_rollup
                        .entry((profile.clone(), cs_name))
                        .or_insert((0, 0));
                    entry.1 += 1;
                    if is_allocated {
                        entry.0 += 1;
                    }
                } else if let Some(cs_name) = consumes_counter_set {
                    let entry = mig_rollup
                        .entry(("partition".to_owned(), cs_name))
                        .or_insert((0, 0));
                    entry.1 += 1;
                    if is_allocated {
                        entry.0 += 1;
                    }
                }

                devices.push(DraDeviceEntry {
                    name: dev_name,
                    allocated_by_claim,
                    allocated_by_namespace,
                    allocated_claim_key,
                    health,
                    health_message,
                    taints,
                    mig_profile,
                });
            }
        }

        let mig_partitions: Vec<DraMigPartitionSummary> = mig_rollup
            .into_iter()
            .map(
                |((profile, counter_set_name), (alloc, total))| DraMigPartitionSummary {
                    profile,
                    counter_set_name,
                    node_name: node_name.clone(),
                    allocated_count: alloc,
                    total_count: total,
                },
            )
            .collect();

        let dev_total = devices.len();
        total_dra_devices += dev_total;
        total_dra_allocated += allocated_count;
        total_unhealthy_devices += slice_unhealthy_count;
        total_tainted_devices += slice_tainted_count;
        total_mig_partitions += mig_partitions.len();

        if let Some(nn) = &node_name {
            let entry = dra_by_node.entry(nn.clone()).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += allocated_count;
            entry.2 += dev_total;
        }

        slice_summaries.push(DraSliceSummary {
            key: make_dra_key(
                cluster_id,
                ver_str,
                "ResourceSlice",
                "resourceslices",
                false,
                None,
                &name,
                uid,
            ),
            name,
            driver,
            pool_name,
            node_name,
            all_nodes,
            devices_total: dev_total,
            devices_allocated: allocated_count,
            devices,
            unhealthy_devices_count: slice_unhealthy_count,
            tainted_devices_count: slice_tainted_count,
            shared_counter_sets,
            mig_partitions,
        });
    }
    slice_summaries.sort_by(|a, b| a.name.cmp(&b.name));

    // Build Node Accelerator & DRA matrix.
    let mut node_rows = Vec::new();
    let mut total_gpu_allocatable = 0u64;
    let mut total_gpu_requested = 0u64;

    for &node in nodes {
        let node_name = json_str(node, &["metadata", "name"])
            .unwrap_or("unknown")
            .to_owned();
        let node_uid = json_str(node, &["metadata", "uid"]).unwrap_or("");
        let mut accel_keys = BTreeSet::new();
        let cap_obj = json_at(node, &["status", "capacity"]).and_then(Value::as_object);
        let alloc_obj = json_at(node, &["status", "allocatable"]).and_then(Value::as_object);

        if let Some(cap) = cap_obj {
            for k in cap.keys() {
                if is_accelerator_resource_name(k) {
                    accel_keys.insert(k.clone());
                }
            }
        }
        if let Some(alloc) = alloc_obj {
            for k in alloc.keys() {
                if is_accelerator_resource_name(k) {
                    accel_keys.insert(k.clone());
                }
            }
        }

        let node_reqs = requested_by_node.get(&node_name);
        let mut accelerators = Vec::new();
        let mut overcommitted = false;

        for k in accel_keys {
            let capacity = cap_obj
                .and_then(|m| m.get(&k))
                .and_then(parse_quantity_u64)
                .unwrap_or(0);
            let allocatable = alloc_obj
                .and_then(|m| m.get(&k))
                .and_then(parse_quantity_u64)
                .unwrap_or(0);
            let requested = node_reqs.and_then(|m| m.get(&k)).copied().unwrap_or(0);
            if capacity == 0 && allocatable == 0 && requested == 0 {
                continue;
            }
            if requested > allocatable {
                overcommitted = true;
            }
            total_gpu_allocatable = total_gpu_allocatable.saturating_add(allocatable);
            total_gpu_requested = total_gpu_requested.saturating_add(requested);
            accelerators.push(AcceleratorKindCount {
                resource_name: k,
                capacity,
                allocatable,
                requested,
            });
        }

        let (dra_slice_count, dra_devices_allocated, dra_devices_total) =
            dra_by_node.get(&node_name).copied().unwrap_or((0, 0, 0));

        if accelerators.is_empty() && dra_slice_count == 0 {
            continue;
        }

        let ready_status = json_at(node, &["status", "conditions"])
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
                    .and_then(|c| c.get("status").and_then(Value::as_str))
            });
        let health = if ready_status == Some("False") || unhealthy_nodes.contains(&node_name) {
            HealthLevel::Error
        } else if overcommitted {
            HealthLevel::Warning
        } else {
            HealthLevel::Healthy
        };

        node_rows.push(NodeAcceleratorRow {
            node_name: node_name.clone(),
            node_key: Some(ObjectKey {
                cluster_id: cluster_id.clone(),
                kind: ResourceKindRef::node(),
                namespace: None,
                name: node_name,
                uid: ResourceUid::from(node_uid),
            }),
            accelerators,
            dra_slice_count,
            dra_devices_allocated,
            dra_devices_total,
            health,
        });
    }
    node_rows.sort_by(|a, b| a.node_name.cmp(&b.node_name));

    // DeviceClass summaries
    let mut class_summaries: Vec<DraClassSummary> = classes
        .iter()
        .map(|cls| {
            let name = json_str(cls, &["metadata", "name"])
                .unwrap_or("unknown")
                .to_owned();
            let uid = json_str(cls, &["metadata", "uid"]).unwrap_or("");
            let selectors = json_at(cls, &["spec", "selectors"]).and_then(Value::as_array);
            let selector_count = selectors.map_or(0, Vec::len);
            let mut drivers = BTreeSet::new();
            if let Some(arr) = selectors {
                for sel in arr {
                    if let Some(expr) = json_str(sel, &["cel", "expression"]) {
                        for d in extract_cel_drivers(expr) {
                            drivers.insert(d);
                        }
                    }
                }
            }
            DraClassSummary {
                key: make_dra_key(
                    cluster_id,
                    ver_str,
                    "DeviceClass",
                    "deviceclasses",
                    false,
                    None,
                    &name,
                    uid,
                ),
                name,
                drivers: drivers.into_iter().collect(),
                selector_count,
            }
        })
        .collect();
    class_summaries.sort_by(|a, b| a.name.cmp(&b.name));

    // ResourceClaimTemplate summaries
    let mut template_summaries: Vec<DraClaimTemplateSummary> = templates
        .iter()
        .filter_map(|tpl| {
            let ns = json_str(tpl, &["metadata", "namespace"]).unwrap_or("default");
            if !matches_ns(Some(ns)) {
                return None;
            }
            let name = json_str(tpl, &["metadata", "name"])
                .unwrap_or("unknown")
                .to_owned();
            let uid = json_str(tpl, &["metadata", "uid"]).unwrap_or("");
            let requests =
                json_at(tpl, &["spec", "spec", "devices", "requests"]).and_then(Value::as_array);
            let request_count = requests.map_or(0, Vec::len);
            let mut device_classes = BTreeSet::new();
            let mut allocation_mode: Option<String> = None;

            if let Some(arr) = requests {
                for req in arr {
                    if let Some(dc) = req.get("deviceClassName").and_then(Value::as_str)
                        && !dc.is_empty()
                    {
                        device_classes.insert(dc.to_owned());
                    }
                    if allocation_mode.is_none()
                        && let Some(mode) = req.get("allocationMode").and_then(Value::as_str)
                        && !mode.is_empty()
                    {
                        allocation_mode = Some(mode.to_owned());
                    }
                    if let Some(first_avail) = req.get("firstAvailable").and_then(Value::as_array) {
                        for item in first_avail {
                            if let Some(dc) = item.get("deviceClassName").and_then(Value::as_str)
                                && !dc.is_empty()
                            {
                                device_classes.insert(dc.to_owned());
                            }
                        }
                    }
                }
            }

            Some(DraClaimTemplateSummary {
                key: make_dra_key(
                    cluster_id,
                    ver_str,
                    "ResourceClaimTemplate",
                    "resourceclaimtemplates",
                    true,
                    Some(ns.to_owned()),
                    &name,
                    uid,
                ),
                name,
                namespace: ns.to_owned(),
                device_classes: device_classes.into_iter().collect(),
                request_count,
                allocation_mode,
            })
        })
        .collect();
    template_summaries.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.name.cmp(&b.name))
    });

    DeviceResourcesReport {
        cluster_id: cluster_id.clone(),
        namespace: namespace.map(str::to_owned),
        dra_api_version: effective_version,
        total_gpu_allocatable,
        total_gpu_requested,
        total_dra_devices,
        total_dra_allocated,
        pending_claims_count,
        orphaned_claims_count,
        nodes: node_rows,
        claims: claim_summaries,
        templates: template_summaries,
        classes: class_summaries,
        slices: slice_summaries,
        unhealthy_devices_count: total_unhealthy_devices,
        tainted_devices_count: total_tainted_devices,
        mig_partition_count: total_mig_partitions,
    }
}

fn collect_container_accelerator_requests(container: &Value, out: &mut BTreeMap<String, u64>) {
    let reqs = json_at(container, &["resources", "requests"]).and_then(Value::as_object);
    let lims = json_at(container, &["resources", "limits"]).and_then(Value::as_object);

    let mut seen = BTreeSet::new();
    if let Some(m) = reqs {
        for (k, v) in m {
            if is_accelerator_resource_name(k)
                && let Some(n) = parse_quantity_u64(v)
            {
                *out.entry(k.clone()).or_insert(0) += n;
                seen.insert(k.clone());
            }
        }
    }
    if let Some(m) = lims {
        for (k, v) in m {
            if is_accelerator_resource_name(k)
                && !seen.contains(k)
                && let Some(n) = parse_quantity_u64(v)
            {
                *out.entry(k.clone()).or_insert(0) += n;
            }
        }
    }
}

pub(crate) fn parse_quantity_u64(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if let Ok(n) = t.parse::<u64>() {
            return Some(n);
        }
        if let Ok(f) = t.parse::<f64>()
            && f.is_finite()
            && f >= 0.0
        {
            return Some(f.round() as u64);
        }
    }
    None
}

fn extract_claim_device_class(claim: &Value) -> Option<String> {
    let requests = json_at(claim, &["spec", "devices", "requests"]).and_then(Value::as_array)?;
    for req in requests {
        if let Some(dc) = req.get("deviceClassName").and_then(Value::as_str)
            && !dc.is_empty()
        {
            return Some(dc.to_owned());
        }
        if let Some(first_avail) = req.get("firstAvailable").and_then(Value::as_array) {
            for item in first_avail {
                if let Some(dc) = item.get("deviceClassName").and_then(Value::as_str)
                    && !dc.is_empty()
                {
                    return Some(dc.to_owned());
                }
            }
        }
    }
    None
}

fn extract_cel_drivers(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = expr;
    let needle = "device.driver";
    while let Some(pos) = rest.find(needle) {
        let after = rest[pos + needle.len()..].trim_start();
        if let Some(after_eq) = after.strip_prefix("==") {
            let rhs = after_eq.trim_start();
            if let Some(quote) = rhs.chars().next().filter(|c| *c == '"' || *c == '\'') {
                let inner = &rhs[quote.len_utf8()..];
                if let Some(end) = inner.find(quote) {
                    let driver = inner[..end].trim();
                    if !driver.is_empty() {
                        out.push(driver.to_owned());
                    }
                    rest = &inner[end + quote.len_utf8()..];
                    continue;
                }
            }
        }
        rest = &rest[pos + needle.len()..];
    }
    out
}

fn detect_dra_version(
    claims: &[&Value],
    templates: &[&Value],
    classes: &[&Value],
    slices: &[&Value],
) -> Option<String> {
    for list in [slices, claims, classes, templates] {
        for &obj in list {
            if let Some(av) = json_str(obj, &["apiVersion"])
                && let Some((_, v)) = av.split_once('/')
                && !v.is_empty()
            {
                return Some(v.to_owned());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn make_dra_key(
    cluster_id: &ClusterId,
    version: &str,
    kind: &str,
    plural: &str,
    namespaced: bool,
    namespace: Option<String>,
    name: &str,
    uid: &str,
) -> ObjectKey {
    ObjectKey {
        cluster_id: cluster_id.clone(),
        kind: ResourceKindRef {
            group: "resource.k8s.io".to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
            plural: plural.to_owned(),
            namespaced,
            short_names: Vec::new(),
            category: ResourceCategory::Dra,
        },
        namespace,
        name: name.to_owned(),
        uid: ResourceUid::from(uid),
    }
}

fn claim_state_rank(state: DraClaimState) -> u8 {
    match state {
        DraClaimState::Orphaned => 3,
        DraClaimState::Pending => 2,
        DraClaimState::Allocated => 1,
        DraClaimState::AllocatedInUse => 0,
    }
}

fn parse_dra_health_str(raw: &str) -> DraDeviceHealth {
    match raw.trim().to_ascii_lowercase().as_str() {
        "healthy" | "true" | "ok" => DraDeviceHealth::Healthy,
        "unhealthy" | "false" | "error" | "failed" => DraDeviceHealth::Unhealthy,
        _ => DraDeviceHealth::Unknown,
    }
}

fn insert_device_health(
    index: &mut BTreeMap<(String, String, String), (DraDeviceHealth, Option<String>)>,
    key: (String, String, String),
    health: DraDeviceHealth,
    message: Option<String>,
) {
    if health == DraDeviceHealth::Unknown && message.is_none() {
        return;
    }
    let replace = match index.get(&key) {
        None => true,
        Some((existing, _)) => {
            matches!(
                (existing, health),
                (DraDeviceHealth::Unknown, _) | (_, DraDeviceHealth::Unhealthy)
            )
        }
    };
    if replace {
        index.insert(key, (health, message));
    }
}

fn collect_pod_dra_health(
    pod: &Value,
    index: &mut BTreeMap<(String, String, String), (DraDeviceHealth, Option<String>)>,
) {
    let pod_node = json_str(pod, &["spec", "nodeName"])
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    for section in [
        "containerStatuses",
        "initContainerStatuses",
        "ephemeralContainerStatuses",
    ] {
        let Some(statuses) = json_at(pod, &["status", section]).and_then(Value::as_array) else {
            continue;
        };
        for cs in statuses {
            let Some(alloc_statuses) = cs.get("allocatedResourcesStatus").and_then(Value::as_array)
            else {
                continue;
            };
            for st in alloc_statuses {
                let res_name = st.get("name").and_then(Value::as_str).unwrap_or("");
                let Some(resources) = st.get("resources").and_then(Value::as_array) else {
                    continue;
                };
                for r in resources {
                    let res_id = r
                        .get("resourceID")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let health_raw = r.get("health").and_then(Value::as_str).unwrap_or("");
                    if res_id.is_empty() {
                        continue;
                    }
                    let health = parse_dra_health_str(health_raw);
                    let msg = if health == DraDeviceHealth::Unhealthy {
                        Some(format!(
                            "Pod {} reports {res_name} resourceID={res_id} as {health_raw}",
                            json_str(pod, &["metadata", "name"]).unwrap_or("unknown")
                        ))
                    } else {
                        None
                    };
                    // Support `<driver>/<pool>/<device>` as well as bare `<device>` resourceIDs
                    // (scoped to `pod.spec.nodeName` so one node never contaminates another).
                    let mut parts = res_id.splitn(3, '/');
                    match (parts.next(), parts.next(), parts.next()) {
                        (Some(d), Some(p), Some(dev)) if !d.is_empty() && !p.is_empty() => {
                            insert_device_health(
                                index,
                                (d.to_owned(), p.to_owned(), dev.to_owned()),
                                health,
                                msg,
                            );
                        }
                        _ if !pod_node.is_empty() => {
                            insert_device_health(
                                index,
                                (String::new(), pod_node.to_owned(), res_id.to_owned()),
                                health,
                                msg,
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn collect_claim_dra_health(
    claim: &Value,
    index: &mut BTreeMap<(String, String, String), (DraDeviceHealth, Option<String>)>,
) {
    let Some(devices) = json_at(claim, &["status", "devices"]).and_then(Value::as_array) else {
        return;
    };
    for dev in devices {
        let driver = dev.get("driver").and_then(Value::as_str).unwrap_or("");
        let pool = dev.get("pool").and_then(Value::as_str).unwrap_or("");
        let device = dev.get("device").and_then(Value::as_str).unwrap_or("");
        if driver.is_empty() || pool.is_empty() || device.is_empty() {
            continue;
        }
        let Some(conds) = dev.get("conditions").and_then(Value::as_array) else {
            continue;
        };
        for c in conds {
            let ctype = c.get("type").and_then(Value::as_str).unwrap_or("");
            if !ctype.eq_ignore_ascii_case("Healthy")
                && !ctype.eq_ignore_ascii_case("DeviceHealthy")
            {
                continue;
            }
            let status = c.get("status").and_then(Value::as_str).unwrap_or("");
            let health = parse_dra_health_str(status);
            let msg = c
                .get("message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            insert_device_health(
                index,
                (driver.to_owned(), pool.to_owned(), device.to_owned()),
                health,
                msg,
            );
        }
    }
}

fn resolve_device_health(
    dev: &Value,
    lookup_key: &(String, String, String),
    slice_node_name: Option<&str>,
    index: &BTreeMap<(String, String, String), (DraDeviceHealth, Option<String>)>,
) -> (DraDeviceHealth, Option<String>) {
    // 1. Direct ResourceSlice device health attribute/field if present.
    if let Some(raw_h) = dev
        .get("health")
        .and_then(Value::as_str)
        .or_else(|| json_str(dev, &["attributes", "health", "string"]))
        .or_else(|| json_str(dev, &["attributes", "resourceHealth", "string"]))
    {
        let h = parse_dra_health_str(raw_h);
        if h != DraDeviceHealth::Unknown {
            let msg = (h == DraDeviceHealth::Unhealthy).then(|| format!("device health: {raw_h}"));
            return (h, msg);
        }
    }
    // 2. Claim status.devices[*].conditions / Pod allocatedResourcesStatus exact match.
    if let Some((h, msg)) = index.get(lookup_key) {
        return (*h, msg.clone());
    }
    // 3. Fallback match by bare device name scoped to the same node.
    if let Some(nn) = slice_node_name
        && !nn.is_empty()
        && let Some((h, msg)) = index.get(&(String::new(), nn.to_owned(), lookup_key.2.clone()))
    {
        return (*h, msg.clone());
    }
    (DraDeviceHealth::Unknown, None)
}

fn extract_device_taints(dev: &Value) -> Vec<DraDeviceTaint> {
    let Some(arr) = dev.get("taints").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|t| {
            let key = t.get("key").and_then(Value::as_str)?.trim().to_owned();
            if key.is_empty() {
                return None;
            }
            let value = t
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let effect = t
                .get("effect")
                .and_then(Value::as_str)
                .unwrap_or("NoSchedule")
                .to_owned();
            let time_added = t
                .get("timeAdded")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Some(DraDeviceTaint {
                key,
                value,
                effect,
                time_added,
            })
        })
        .collect()
}

fn extract_device_mig_profile(dev: &Value) -> Option<String> {
    let attrs = dev.get("attributes").and_then(Value::as_object)?;
    for key in ["migProfile", "profile", "nvidia.com/mig.profile"] {
        if let Some(val) = attrs.get(key) {
            let s = val
                .get("string")
                .and_then(Value::as_str)
                .or_else(|| val.as_str());
            if let Some(profile) = s.map(str::trim).filter(|s| !s.is_empty()) {
                return Some(profile.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn init_container_gpu_max_is_computed_per_pod_not_node_wide() {
        let cid = ClusterId::new("c1");
        let nodes = vec![json!({
            "metadata": { "name": "gpu-node-1", "uid": "n1" },
            "status": {
                "capacity": { "nvidia.com/gpu": "4" },
                "allocatable": { "nvidia.com/gpu": "4" },
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        })];
        let pods = vec![
            json!({
                "metadata": { "name": "pod-a", "namespace": "ml", "uid": "p1" },
                "spec": {
                    "nodeName": "gpu-node-1",
                    "containers": [{ "name": "main", "resources": { "requests": { "nvidia.com/gpu": "2" } } }]
                },
                "status": { "phase": "Running" }
            }),
            json!({
                "metadata": { "name": "pod-b", "namespace": "ml", "uid": "p2" },
                "spec": {
                    "nodeName": "gpu-node-1",
                    "initContainers": [{ "name": "init", "resources": { "requests": { "nvidia.com/gpu": "1" } } }],
                    "containers": [{ "name": "main", "resources": { "requests": { "nvidia.com/gpu": "1" } } }]
                },
                "status": { "phase": "Running" }
            }),
        ];
        let report =
            analyze_device_resources_raw(&cid, None, None, &nodes, &pods, &[], &[], &[], &[]);
        assert_eq!(report.total_gpu_requested, 3);
    }

    #[test]
    fn bare_dra_resource_id_is_scoped_to_pod_node() {
        let cid = ClusterId::new("c1");
        let nodes = vec![
            json!({
                "metadata": { "name": "node-a", "uid": "na" },
                "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
            }),
            json!({
                "metadata": { "name": "node-b", "uid": "nb" },
                "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
            }),
        ];
        let slices = vec![
            json!({
                "metadata": { "name": "slice-a", "uid": "sa" },
                "spec": {
                    "driver": "gpu.nvidia.com",
                    "pool": { "name": "pool-a" },
                    "nodeName": "node-a",
                    "devices": [{ "name": "gpu-0" }]
                }
            }),
            json!({
                "metadata": { "name": "slice-b", "uid": "sb" },
                "spec": {
                    "driver": "gpu.nvidia.com",
                    "pool": { "name": "pool-b" },
                    "nodeName": "node-b",
                    "devices": [{ "name": "gpu-0" }]
                }
            }),
        ];
        let pods = vec![json!({
            "metadata": { "name": "bad-pod", "namespace": "ml", "uid": "p1" },
            "spec": { "nodeName": "node-a" },
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "allocatedResourcesStatus": [{
                        "name": "nvidia.com/gpu",
                        "resources": [{ "resourceID": "gpu-0", "health": "Unhealthy" }]
                    }]
                }]
            }
        })];
        let report =
            analyze_device_resources_raw(&cid, None, None, &nodes, &pods, &[], &[], &[], &slices);
        assert_eq!(report.unhealthy_devices_count, 1);
        let node_a = report
            .nodes
            .iter()
            .find(|n| n.node_name == "node-a")
            .unwrap();
        let node_b = report
            .nodes
            .iter()
            .find(|n| n.node_name == "node-b")
            .unwrap();
        assert_eq!(node_a.health, HealthLevel::Error);
        assert_eq!(node_b.health, HealthLevel::Healthy);
    }
}
